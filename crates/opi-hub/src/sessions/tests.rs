use opi_protocol::{
    AccessWidth, ControlHow, FlashProgressStage, FlashRegion, IdentityConfidence, IdentityWarning,
    RttReadBytes, RttScan, RttWriteData, SemihostingPiece, TargetProvenance, TargetTransport,
    WatchAccess,
};

use super::rtt::{RTT_DRAIN_BYTES_PER_TICK, RTT_REATTACH_INTERVAL, RTT_RING_BYTES, RttSubscribe};
use super::scripted::WorkerScript;
use super::test_driver::TestHub;
use super::*;
use crate::worker::VoltageFailure;
use opi_protocol::HubBounds;
use std::time::Instant;

fn attach_command() -> WorkerCommand {
    WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    }
}

// Facts of the scripted Echo attach on probe a
fn echo_facts() -> SessionFacts {
    SessionFacts {
        chip_erase_step_ms: None,
        erase_all_regions: Vec::new(),
        target: "STM32F072RB".into(),
        transport: opi_protocol::TargetTransport::Swd,
        cortex_m: true,
        under_reset: false,
        probe_serial: Some("A".into()),
        capabilities: None,
        hardware_breakpoint_count: None,
        watchpoint_count: None,
        max_memory_block_bytes: None,
        // Scripted worker default flash step
        flash_step_ms: Some(4000),
        // Scripted worker default RAM (one 16 KiB region)
        ram_regions: vec![opi_protocol::RamRegion {
            start: 0x2000_0000,
            end: 0x2000_4000,
        }],
        speed_khz: None,
        erase_sequence: false,
    }
}

#[test]
fn facts_are_frozen_at_attach_and_exposed_in_the_snapshot() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let snapshot = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap();
    assert_eq!(snapshot.facts, Some(echo_facts()));
    // Replacement with same facts reconnects session
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(hub.detach_reason(session).unwrap(), None);
}

fn attachment(facts: Option<SessionFacts>) -> Attachment {
    Attachment {
        target: Some(selected_target()),
        command: Some(attach_command()),
        facts,
        reported: Some(CoreExecution::Running),
    }
}

fn selected_target() -> TargetIdentity {
    TargetIdentity {
        probe_rs_target: "STM32F072RB".into(),
        transport: TargetTransport::Swd.into(),
        provenance: TargetProvenance::Builtin,
        identity_confidence: Some(IdentityConfidence::Resolved),
        identity_warning: None,
    }
}

fn probe(selector: &str, serial: Option<&str>) -> ProbeRecord {
    ProbeRecord {
        selector: selector.into(),
        serial: serial.map(str::to_owned),
        firmware: None,
        capabilities: vec!["cmsis-dap".into()],
        connection_state: ConnectionState::Available,
    }
}

// Discovery record for selector
fn discovered<F: SessionWorkerFactory>(
    hub: &TestHub<ScriptedDiscoverySource, F>,
    selector: &str,
) -> ProbeRecord {
    select_probe(hub.discovery.discover().unwrap(), selector).unwrap()
}

// Unread subscription (keeps later events stored for inspection)
// Taken before any session it observes none
fn recording(hub: &mut SessionHub<ScriptedWorker>) -> Subscription {
    hub.subscribe(&ConnectionCredential::issue()).1
}

// Session status of stored event (only state change holds one)
fn stored_status(event: &SessionEvent) -> Option<&SessionStatus> {
    match &event.kind {
        SessionEventKind::StateChanged { status }
        | SessionEventKind::FlashMarkChanged { status } => Some(status),
        _ => None,
    }
}

fn kind_and_execution(event: SessionEvent) -> (SessionEventKind, Option<CoreExecution>) {
    let execution = stored_status(&event).map(|status| status.execution);
    (event.kind, execution)
}

fn test_hub(probes: Vec<ProbeRecord>) -> TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory> {
    TestHub::new(
        ScriptedDiscoverySource::probes(probes),
        ScriptedWorkerFactory::default(),
    )
    .with_session_ids(Box::new(crate::coordinator::SequentialSessionIds::default()))
}

#[test]
fn discovery_handles_zero_one_and_multiple_generic_probes() {
    assert!(
        test_driver::discover(&mut test_hub(Vec::new()))
            .unwrap()
            .is_empty()
    );
    let generic = probe("generic", None);
    let one = test_driver::discover(&mut test_hub(vec![probe("one", None)])).unwrap();
    assert_eq!(one.len(), 1);
    let other = probe("other", Some("DAP-0123"));
    let records = test_driver::discover(&mut test_hub(vec![generic, other])).unwrap();
    assert_eq!(records.len(), 2);
}

#[test]
fn discovery_failures_and_ambiguous_selection_remain_distinct() {
    let failures = [
        DiscoveryFailure::Permission("udev".into()),
        DiscoveryFailure::Busy("claimed".into()),
        DiscoveryFailure::Backend("driver".into()),
    ];
    for failure in failures {
        assert_eq!(
            ScriptedDiscoverySource::failure(failure.clone()).discover(),
            Err(failure)
        );
    }
    let mut hub = test_hub(vec![probe("a", Some("same")), probe("b", Some("same"))]);
    let owner = ConnectionCredential::issue();
    assert_eq!(
        test_driver::attach(&mut hub, "same", &owner),
        Err(SessionError::Discovery(
            DiscoveryFailure::AmbiguousSelection {
                name: "same".into(),
                candidates: vec!["a".into(), "b".into()],
            }
        ))
    );
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "same"),
        Err(SessionError::Discovery(
            DiscoveryFailure::AmbiguousSelection {
                name: "same".into(),
                candidates: vec!["a".into(), "b".into()],
            }
        ))
    );
    assert!(matches!(
        test_driver::attach(&mut hub, "missing", &owner),
        Err(SessionError::Discovery(DiscoveryFailure::NoDevice))
    ));
    assert_eq!(hub.workers.starts(), 0);
    assert!(hub.coordinator.check_free("a").is_ok());
    assert!(hub.coordinator.check_free("b").is_ok());
}

// Boxed source answers as inner source (probes, failure and voltage)
#[test]
fn a_boxed_discovery_source_answers_as_its_inner_source() {
    let probes = vec![probe("b", Some("B")), probe("a", Some("A"))];
    let boxed: Box<dyn DiscoverySource> = Box::new(ScriptedDiscoverySource::probes(probes.clone()));
    assert_eq!(DiscoverySource::discover(&boxed), Ok(probes));
    let failure = DiscoveryFailure::Busy("claimed".into());
    let boxed: Box<dyn DiscoverySource> =
        Box::new(ScriptedDiscoverySource::failure(failure.clone()));
    assert_eq!(DiscoverySource::discover(&boxed), Err(failure));
    let record = probe("a", Some("A"));
    let boxed: Box<dyn DiscoverySource> =
        Box::new(ScriptedDiscoverySource::probes(Vec::new()).with_voltage(Ok(Some(3300))));
    let voltage = DiscoverySource::target_voltage(&boxed, &record, Instant::now());
    assert!(matches!(voltage, Ok(Some(3300))), "{voltage:?}");
    let boxed: Box<dyn DiscoverySource> = Box::new(
        ScriptedDiscoverySource::probes(Vec::new()).with_voltage(Err(VoltageFailure::NoTimeLeft)),
    );
    let voltage = DiscoverySource::target_voltage(&boxed, &record, Instant::now());
    assert!(
        matches!(voltage, Err(VoltageFailure::NoTimeLeft)),
        "{voltage:?}"
    );
}

// Source that only discovers reads no target voltage
#[test]
fn a_source_that_only_discovers_reads_no_target_voltage() {
    #[derive(Debug)]
    struct DiscoverOnly;

    impl DiscoverySource for DiscoverOnly {
        fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
            Ok(Vec::new())
        }
    }

    let voltage = DiscoverOnly.target_voltage(&probe("a", Some("A")), Instant::now());
    assert!(matches!(voltage, Ok(None)), "{voltage:?}");
}

// Worker plain discovery skips nothing (start failure same both ways)
// Production worker sought beside test binary (cargo deps, none built)
#[test]
fn worker_discovery_reports_a_worker_that_cannot_start() {
    let beside = std::env::current_exe().unwrap().with_file_name(format!(
        "opi-probe-rs-worker{}",
        std::env::consts::EXE_SUFFIX
    ));
    assert!(!beside.exists(), "{}", beside.display());
    let source =
        WorkerDiscoverySource::new(WorkerProgram::production().unwrap(), Duration::from_secs(2));
    let failed = source.discover();
    assert!(
        matches!(failed, Err(DiscoveryFailure::Backend(_))),
        "{failed:?}"
    );
    if let Err(DiscoveryFailure::Backend(text)) = &failed {
        assert!(text.contains(&beside.display().to_string()), "{text}");
    }
    assert_eq!(failed, source.discover());
}

#[test]
fn a_blocked_probe_is_refused_before_a_worker_starts() {
    let listed = |selector: &str, connection_state| ProbeRecord {
        connection_state,
        ..probe(selector, None)
    };
    let mut hub = test_hub(vec![
        listed("denied", ConnectionState::PermissionDenied),
        probe("free", None),
    ]);
    let owner = ConnectionCredential::issue();
    let denied = || SessionError::Discovery(DiscoveryFailure::Permission("denied".into()));
    assert_eq!(
        test_driver::attach(&mut hub, "denied", &owner),
        Err(denied())
    );
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "denied"),
        Err(denied())
    );
    assert!(hub.coordinator.check_free("denied").is_ok());
    assert_eq!(hub.workers.starts(), 0);
    assert_eq!(
        select_probe(test_driver::discover(&mut hub).unwrap(), "free").map(|probe| probe.selector),
        Ok("free".into())
    );
}

#[test]
fn a_selector_or_serial_reserves_the_one_canonical_probe() {
    // y is one probe selector and another serial (selector wins)
    let mut hub = test_hub(vec![
        probe("a", Some("A")),
        probe("x", Some("y")),
        probe("y", None),
    ]);
    let owner = ConnectionCredential::issue();
    let by_serial = test_driver::reserve_probe(&mut hub, "A").unwrap();
    assert_eq!(by_serial.selector(), "a");
    for name in ["a", "A"] {
        assert_eq!(
            test_driver::reserve_probe(&mut hub, name),
            Err(SessionError::Coordination(CoordinationError::Reserved))
        );
        assert_eq!(
            test_driver::attach(&mut hub, name, &owner),
            Err(SessionError::Coordination(CoordinationError::Reserved))
        );
    }
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "y")
            .unwrap()
            .selector(),
        "y"
    );
    assert!(hub.release_probe(by_serial));
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    for name in ["a", "A"] {
        assert_eq!(
            test_driver::reserve_probe(&mut hub, name),
            Err(SessionError::Coordination(
                CoordinationError::AlreadyAttached
            ))
        );
    }
    hub.close_session(session).unwrap();
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "a")
            .unwrap()
            .selector(),
        "a"
    );
}

#[test]
fn a_mismatched_reservation_cannot_start_install_or_release_a_worker() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let first = test_driver::reserve_probe(&mut hub, "a").unwrap();
    let stale = ProbeReservation::forged("a", 1);
    assert!(hub.release_probe(first));
    let current = test_driver::reserve_probe(&mut hub, "A").unwrap();
    // Neither stale token nor other probe record starts worker
    for (reservation, selector) in [(&stale, "a"), (&current, "b")] {
        let probe = discovered(&hub, selector);
        assert_eq!(
            test_driver::start_reserved_worker(&mut hub, reservation, &probe).err(),
            Some(SessionError::Coordination(
                CoordinationError::StaleReservation
            ))
        );
    }
    assert_eq!(hub.workers.starts(), 0);
    let record = discovered(&hub, current.selector());
    let worker = test_driver::start_reserved_worker(&mut hub, &current, &record).unwrap();
    let (error, worker) = hub
        .install_reserved(
            stale,
            record.clone(),
            attachment(None),
            worker,
            &owner,
            true,
        )
        .unwrap_err();
    assert_eq!(
        error,
        SessionError::Coordination(CoordinationError::StaleReservation)
    );
    assert!(!hub.release_probe(ProbeReservation::forged("a", 1)));
    assert!(hub.snapshots().is_empty());
    assert!(hub.coordinator.holds(&current));
    // Other probe record does not install (its reservation ends)
    let other = test_driver::reserve_probe(&mut hub, "b").unwrap();
    let (error, _) = hub
        .install_reserved(
            other,
            record.clone(),
            attachment(None),
            worker,
            &owner,
            true,
        )
        .unwrap_err();
    assert_eq!(
        error,
        SessionError::Coordination(CoordinationError::StaleReservation)
    );
    assert!(hub.snapshots().is_empty());
    assert!(hub.coordinator.check_free("b").is_ok());
    // Current holder still installs, exactly once
    let record = discovered(&hub, current.selector());
    let worker = test_driver::start_reserved_worker(&mut hub, &current, &record).unwrap();
    hub.install_reserved(current, record, attachment(None), worker, &owner, true)
        .unwrap();
    assert_eq!(hub.snapshots().len(), 1);
    assert!(!hub.release_probe(ProbeReservation::forged("a", 2)));
    assert_eq!(hub.snapshots().len(), 1);
}

#[test]
fn two_probes_have_independent_authoritative_sessions_workers_and_queues() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let first = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let a = test_driver::attach(&mut hub, "a", &first).unwrap();
    let b = test_driver::attach(&mut hub, "b", &second).unwrap();
    assert_ne!(a, b);
    assert_eq!(
        test_driver::attach(&mut hub, "a", &first),
        Err(SessionError::Coordination(
            CoordinationError::AlreadyAttached
        ))
    );
    hub.queue_operation(
        a,
        &first,
        Method::DebugHalt,
        command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
    )
    .unwrap();
    hub.queue_operation(
        b,
        &second,
        Method::DebugRun,
        command_policy(&WorkerCommand::Run),
    )
    .unwrap();
    assert_eq!(hub.queued_len(a).unwrap(), 1);
    assert_eq!(hub.queued_len(b).unwrap(), 1);
}

#[test]
fn closing_every_session_returns_each_worker() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let first = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let a = attached_on(&mut hub, "a", &first);
    let b = attached_on(&mut hub, "b", &second);
    let mut closed: Vec<SessionId> = hub
        .close_all_sessions()
        .into_iter()
        .map(|(session, _)| session)
        .collect();
    closed.sort();
    let mut expected = vec![a, b];
    expected.sort();
    assert_eq!(closed, expected);
    assert!(hub.snapshots().is_empty());
    // Both probes free again
    assert!(test_driver::reserve_probe(&mut hub, "a").is_ok());
    assert!(test_driver::reserve_probe(&mut hub, "b").is_ok());
    assert!(hub.close_all_sessions().is_empty());
}

#[test]
fn a_reserved_probe_starts_no_worker_and_a_session_blocks_reservation() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let reservation = test_driver::reserve_probe(&mut hub, "a").unwrap();
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "a"),
        Err(SessionError::Coordination(CoordinationError::Reserved))
    );
    // Serial is alias of same probe
    assert_eq!(
        test_driver::attach(&mut hub, "A", &owner),
        Err(SessionError::Coordination(CoordinationError::Reserved))
    );
    assert_eq!(hub.workers.starts(), 0);
    assert!(hub.snapshots().is_empty());
    test_driver::attach(&mut hub, "b", &owner).unwrap();
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "b"),
        Err(SessionError::Coordination(
            CoordinationError::AlreadyAttached
        ))
    );
    assert!(hub.release_probe(reservation));
    test_driver::attach(&mut hub, "a", &owner).unwrap();
    assert_eq!(hub.workers.starts(), 2);
}

#[test]
fn a_closed_session_frees_its_probe_lease_and_worker() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let a = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let b = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.close_session(a).unwrap();
    assert_eq!(
        hub.close_session(a).err(),
        Some(SessionError::UnknownSession)
    );
    assert_eq!(
        hub.snapshots()
            .iter()
            .map(|snapshot| snapshot.session_id)
            .collect::<Vec<_>>(),
        [b]
    );
    assert_eq!(hub.leases.owner(a), None);
    assert_eq!(hub.leases.owner(b), Some(owner.connection_id()));
    assert!(
        hub.queue_operation(
            a,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 })
        )
        .is_err()
    );
    assert_eq!(hub.coordinator.session_for_probe("a"), None);
    // Probe free for reservation and new session
    let reservation = test_driver::reserve_probe(&mut hub, "a").unwrap();
    assert!(hub.release_probe(reservation));
    let again = test_driver::attach(&mut hub, "a", &owner).unwrap();
    assert_ne!(again, a);
    assert_eq!(hub.workers.starts(), 3);
}

#[test]
fn a_closed_session_drops_its_cancel_answer_and_keeps_the_others() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let a = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let b = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.record_cancel_answer(a, 7, true);
    hub.record_cancel_answer(b, 9, false);
    hub.close_session(a).unwrap();
    assert!(!hub.cancel_answers.contains_key(&a));
    assert_eq!(hub.cancel_answer(a, 7), None);
    assert_eq!(hub.cancel_answer(b, 9), Some(false));
}

#[test]
fn a_cancel_answer_after_its_session_closed_is_not_stored() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let a = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let b = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.close_session(a).unwrap();
    hub.record_cancel_answer(a, 7, true);
    assert!(!hub.cancel_answers.contains_key(&a));
    assert_eq!(hub.cancel_answer(a, 7), None);
    // An open session still stores its answer
    hub.record_cancel_answer(b, 9, true);
    assert_eq!(hub.cancel_answer(b, 9), Some(true));
    // Drop mode counts a late answer too
    hub.drop_cancel_answers();
    hub.record_cancel_answer(a, 8, false);
    assert_eq!(hub.dropped_cancel_answers(), 1);
}

#[test]
fn a_reserved_attach_installs_its_worker_only_when_asked() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let reservation = test_driver::reserve_probe(&mut hub, "A").unwrap();
    assert_eq!(reservation.selector(), "a");
    let record = discovered(&hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut hub, &reservation, &record).unwrap();
    // Still reserved while worker attaches outside opi-hub
    assert_eq!(
        test_driver::attach(&mut hub, "a", &owner),
        Err(SessionError::Coordination(CoordinationError::Reserved))
    );
    assert!(hub.snapshots().is_empty());
    let session = hub
        .install_reserved(reservation, record, attachment(None), worker, &owner, true)
        .unwrap();
    // Reservation became session (probe never free)
    assert_eq!(hub.coordinator.reservations(), 0);
    assert_eq!(hub.leases.owner(session), Some(owner.connection_id()));
    assert_eq!(hub.snapshots()[0].target, Some(selected_target()));
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "a"),
        Err(SessionError::Coordination(
            CoordinationError::AlreadyAttached
        ))
    );
    // Abandoned worker leaves reservation for holder to end
    hub.close_session(session).unwrap();
    let reservation = test_driver::reserve_probe(&mut hub, "a").unwrap();
    let probe = discovered(&hub, "a");
    let _abandoned = test_driver::start_reserved_worker(&mut hub, &reservation, &probe).unwrap();
    assert!(hub.snapshots().is_empty());
    assert!(hub.release_probe(reservation));
    assert!(hub.coordinator.check_free("a").is_ok());
}

// Install that does not hold: Free session, no lease, no event
// Caller is its one observer (probe still has one session)
#[test]
fn a_reserved_attach_that_does_not_hold_installs_a_free_session_its_caller_observes() {
    let mut hub = test_hub(vec![probe("a", None)]);
    let caller = ConnectionCredential::issue();
    let (_, mut subscription) = hub.subscribe(&ConnectionCredential::issue());
    let reservation = test_driver::reserve_probe(&mut hub, "a").unwrap();
    let record = discovered(&hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut hub, &reservation, &record).unwrap();
    let session = hub
        .install_reserved(
            reservation,
            record,
            attachment(None),
            worker,
            &caller,
            false,
        )
        .unwrap();
    assert_eq!(hub.leases.owner(session), None);
    let snapshot = &hub.snapshots()[0];
    assert_eq!(snapshot.controller, None);
    assert_eq!(snapshot.observers, [caller.connection_id().value()]);
    assert!(hub.poll(&mut subscription).unwrap().is_empty());
    assert_eq!(hub.coordinator.reservations(), 0);
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "a"),
        Err(SessionError::Coordination(
            CoordinationError::AlreadyAttached
        ))
    );
}

// observe adds new observer (says so), unobserve removes, lease stays
#[test]
fn observe_adds_only_a_new_observer_and_unobserve_removes_it() {
    let mut hub = test_hub(vec![probe("a", None)]);
    let owner = ConnectionCredential::issue();
    let watcher = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    assert_eq!(hub.observe(session, owner.connection_id()), Ok(false));
    assert!(hub.snapshots()[0].observers.is_empty());
    assert_eq!(hub.observe(session, watcher.connection_id()), Ok(true));
    assert_eq!(hub.observe(session, watcher.connection_id()), Ok(false));
    assert_eq!(
        hub.snapshots()[0].observers,
        [watcher.connection_id().value()]
    );
    hub.unobserve(session, watcher.connection_id());
    assert!(hub.snapshots()[0].observers.is_empty());
    assert_eq!(hub.leases.owner(session), Some(owner.connection_id()));
    hub.close_session(session).unwrap();
    assert!(hub.observe(session, watcher.connection_id()).is_err());
    hub.unobserve(session, watcher.connection_id());
}

// Joining claim reserves free probe, joins existing session, no worker
// Probe under reservation refused (joins nothing)
#[test]
fn a_claim_that_may_join_reserves_a_free_probe_joins_a_session_and_refuses_a_reservation() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let watcher = ConnectionCredential::issue();
    let mut access = &mut hub;
    let Ok(Claim::Reserved(record, reservation, _)) =
        claim_or_join(&mut access, "A", |_, _| panic!("a free probe joined"))
    else {
        panic!("a free probe was not reserved");
    };
    assert_eq!(record.selector, "a");
    assert!(hub.coordinator.holds(&reservation));
    let mut access = &mut hub;
    let refused = claim_or_join(&mut access, "a", |_, _| panic!("a reserved probe joined"));
    assert!(
        matches!(
            refused,
            Err(SessionError::Coordination(CoordinationError::Reserved))
        ),
        "a reserved probe was not refused"
    );
    assert!(hub.release_probe(reservation));
    assert!(hub.snapshots().is_empty());

    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let starts = hub.workers.starts();
    let mut access = &mut hub;
    let joined = claim_or_join(&mut access, "A", |h, found| {
        (found, h.observe(found, watcher.connection_id()))
    });
    let Ok(Claim::Joined((found, added))) = joined else {
        panic!("the probe's session was not joined");
    };
    assert_eq!((found, added), (session, Ok(true)));
    assert_eq!(hub.workers.starts(), starts);
    assert_eq!(hub.coordinator.reservations(), 0);
    assert_eq!(hub.leases.owner(session), Some(owner.connection_id()));
    assert_eq!(hub.snapshots().len(), 1);
}

// Session on probe a whose attach found target (none: no target)
fn mutation_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
    target: Option<TargetIdentity>,
) -> SessionId {
    let Some(target) = target else {
        return test_driver::attach(&mut *hub, "a", owner).unwrap();
    };
    let reservation = test_driver::reserve_probe(&mut *hub, "a").unwrap();
    let record = discovered(hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut *hub, &reservation, &record).unwrap();
    hub.install_reserved(
        reservation,
        record,
        Attachment {
            target: Some(target),
            command: Some(attach_command()),
            // Facts of the scripted attach (with its default flash step)
            facts: Some(echo_facts()),
            reported: Some(CoreExecution::Running),
        },
        worker,
        owner,
        true,
    )
    .unwrap()
}

fn issued_operations(hub: &SessionHub<ScriptedWorker>) -> usize {
    hub.events
        .iter()
        .filter(|event| matches!(event.kind, SessionEventKind::OperationIssued { .. }))
        .count()
}

// Scripted worker in process never opens the image file
fn program_command() -> WorkerCommand {
    WorkerCommand::FlashProgram {
        chip_erase: false,
        image_path: "image.bin".into(),
        format: opi_protocol::ImageFormat::Raw,
        base_address: Some(0x0800_0000),
        verify: true,
        runs: Vec::new(),
        reset: opi_protocol::ResetAfterProgram::Run,
        skip_erase: false,
        restore_unwritten: false,
        preverify: false,
        disable_double_buffering: false,
        skip_sections: Vec::new(),
    }
}

// opi-hub always sets worker bool true (only token decides)
fn main_erase() -> WorkerCommand {
    WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    }
}

fn range_erase(range: opi_protocol::FlashRange) -> WorkerCommand {
    WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive: true,
        range: Some(range),
    }
}

fn erase_token(target: &str, region: FlashRegion) -> EraseToken {
    EraseToken {
        erase_all: None,
        target: target.into(),
        region,
        identity_unverified: false,
        range: None,
        erase_sequence: false,
    }
}

fn read_command() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    }
}

fn with_confidence(confidence: Option<IdentityConfidence>) -> TargetIdentity {
    TargetIdentity {
        identity_confidence: confidence,
        ..selected_target()
    }
}

#[test]
fn persistent_mutation_needs_an_exact_target_and_erase_authorization() {
    let owner = ConnectionCredential::issue();
    let matching = erase_token("STM32F072RB", FlashRegion::Main);
    // (g) No target: no token names it, no persistent mutation, reads run
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let id = mutation_session(&mut hub, &owner, None);
    assert_eq!(
        test_driver::execute_command(
            &mut hub,
            id,
            &owner,
            Method::FlashProgram,
            program_command()
        ),
        Err(SessionError::MutationRefused(MutationRefusal::NoTarget))
    );
    assert_eq!(
        test_driver::execute_authorized(
            &mut hub,
            id,
            &owner,
            Method::FlashErase,
            main_erase(),
            Some(&matching)
        ),
        Err(SessionError::MutationRefused(MutationRefusal::NoTarget))
    );
    assert!(
        test_driver::execute_command(
            &mut hub,
            id,
            &owner,
            Method::DebugReadMemory,
            read_command()
        )
        .is_ok()
    );
    assert_eq!(hub.queued_len(id).unwrap(), 0);
    assert_eq!(issued_operations(&hub), 1);
    // Resolved or explicit target: program allowed
    // Erase only with token naming that target and region
    for confidence in [IdentityConfidence::Resolved, IdentityConfidence::Explicit] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let _recording = recording(&mut hub);
        let id = mutation_session(
            &mut hub,
            &owner,
            Some(with_confidence(Some(confidence.clone()))),
        );
        let program = test_driver::execute_command(
            &mut hub,
            id,
            &owner,
            Method::FlashProgram,
            program_command(),
        );
        assert!(program.is_ok());
        let refused = [
            // (b) Another target, and same name in another case
            Some(erase_token("STM32F030C8", FlashRegion::Main)),
            Some(erase_token("stm32f072rb", FlashRegion::Main)),
            // (c) Another region than command erases
            Some(erase_token("STM32F072RB", FlashRegion::Option)),
            // (d) No token
            None,
        ];
        for token in &refused {
            assert_eq!(
                test_driver::execute_authorized(
                    &mut hub,
                    id,
                    &owner,
                    Method::FlashErase,
                    main_erase(),
                    token.as_ref()
                ),
                Err(SessionError::MutationRefused(
                    MutationRefusal::EraseTokenMismatch
                )),
                "{confidence:?} {token:?}"
            );
            assert_eq!(hub.queued_len(id).unwrap(), 0);
        }
        // Only program reached worker
        assert_eq!(issued_operations(&hub), 1, "{confidence:?}");
        // (a) Session target and region
        let erased = test_driver::execute_authorized(
            &mut hub,
            id,
            &owner,
            Method::FlashErase,
            main_erase(),
            Some(&matching),
        );
        assert!(erased.is_ok(), "{confidence:?}");
        assert_eq!(issued_operations(&hub), 2, "{confidence:?}");
    }
}

// Refusal names first failing check (target, identity, token)
// Resolved current target, matching token passes program and erase
#[test]
fn persistent_mutation_names_the_first_failing_check() {
    let owner = ConnectionCredential::issue();
    let matching = erase_token("STM32F072RB", FlashRegion::Main);
    let wrong = erase_token("STM32F030C8", FlashRegion::Main);
    let program = |target: Option<TargetIdentity>| {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let id = mutation_session(&mut hub, &owner, target);
        test_driver::execute_command(
            &mut hub,
            id,
            &owner,
            Method::FlashProgram,
            program_command(),
        )
    };
    let erase = |target: Option<TargetIdentity>, token: &EraseToken| {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let id = mutation_session(&mut hub, &owner, target);
        test_driver::execute_authorized(
            &mut hub,
            id,
            &owner,
            Method::FlashErase,
            main_erase(),
            Some(token),
        )
    };
    let refused = |cause| Err(SessionError::MutationRefused(cause));
    assert_eq!(erase(None, &wrong), refused(MutationRefusal::NoTarget));
    assert_eq!(
        erase(
            Some(with_confidence(Some(IdentityConfidence::Unknown(
                "ambiguous".into()
            )))),
            &wrong
        ),
        refused(MutationRefusal::IdentityNotExact)
    );
    let current = || Some(with_confidence(Some(IdentityConfidence::Resolved)));
    assert_eq!(
        erase(current(), &wrong),
        refused(MutationRefusal::EraseTokenMismatch)
    );
    assert!(program(current()).is_ok());
    assert!(erase(current(), &matching).is_ok());
}

// User target file entry, explicit, identity unverified (as in status)
fn unverified_target() -> TargetIdentity {
    TargetIdentity {
        provenance: TargetProvenance::User,
        identity_warning: Some(IdentityWarning::IdentityUnverified),
        ..with_confidence(Some(IdentityConfidence::Explicit))
    }
}

// Erase main region of fresh session on target with token
//   identity_unverified: token member
fn token_erase(
    target: TargetIdentity,
    identity_unverified: bool,
) -> Result<(u64, WorkerReply), SessionError> {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let id = mutation_session(&mut hub, &owner, Some(target));
    let token = EraseToken {
        identity_unverified,
        ..erase_token("STM32F072RB", FlashRegion::Main)
    };
    test_driver::execute_authorized(
        &mut hub,
        id,
        &owner,
        Method::FlashErase,
        main_erase(),
        Some(&token),
    )
}

#[test]
fn persistent_mutation_erases_an_unverified_session_with_a_token_naming_it() {
    assert!(token_erase(unverified_target(), true).is_ok());
}

#[test]
fn persistent_mutation_refuses_an_unverified_session_a_token_without_it() {
    assert_eq!(
        token_erase(unverified_target(), false),
        Err(SessionError::MutationRefused(
            MutationRefusal::EraseTokenMismatch
        ))
    );
}

#[test]
fn persistent_mutation_refuses_a_verified_session_a_token_claiming_unverified() {
    let verified = with_confidence(Some(IdentityConfidence::Resolved));
    assert_eq!(
        token_erase(verified, true),
        Err(SessionError::MutationRefused(
            MutationRefusal::EraseTokenMismatch
        ))
    );
}

#[test]
fn persistent_mutation_erases_a_verified_session_with_a_plain_token() {
    let verified = with_confidence(Some(IdentityConfidence::Resolved));
    assert!(token_erase(verified, false).is_ok());
}

// Option region erase needs a token naming the option region
#[test]
fn persistent_mutation_erases_the_option_region_only_with_its_token() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let id = mutation_session(
        &mut hub,
        &owner,
        Some(with_confidence(Some(IdentityConfidence::Resolved))),
    );
    let option_erase = || WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Option,
        authorize_destructive: true,
        range: None,
    };
    assert_eq!(
        test_driver::execute_authorized(
            &mut hub,
            id,
            &owner,
            Method::FlashErase,
            option_erase(),
            Some(&erase_token("STM32F072RB", FlashRegion::Main)),
        ),
        Err(SessionError::MutationRefused(
            MutationRefusal::EraseTokenMismatch
        ))
    );
    let erased = test_driver::execute_authorized(
        &mut hub,
        id,
        &owner,
        Method::FlashErase,
        option_erase(),
        Some(&erase_token("STM32F072RB", FlashRegion::Option)),
    );
    assert!(erased.is_ok(), "{erased:?}");
}

// Built-in session verified: plain token erases, unverified refused
// User target file session unverified: the reverse, as attach builds it
#[test]
fn the_erase_token_of_a_builtin_session_is_verified_and_of_a_user_session_unverified() {
    let named = |provenance: TargetProvenance| {
        let entry = opi_protocol::TargetCatalogEntry {
            target: "STM32F072RB".into(),
            family: "STM32F0 Series".into(),
            provenance,
        };
        crate::resolve::session_identity(
            &entry,
            opi_target_catalog::Transport::Swd,
            IdentityConfidence::Explicit,
        )
    };
    let refused = Err(SessionError::MutationRefused(
        MutationRefusal::EraseTokenMismatch,
    ));
    for (provenance, unverified) in [
        (TargetProvenance::Builtin, false),
        (TargetProvenance::User, true),
        (TargetProvenance::OpiCorrection, true),
    ] {
        let target = named(provenance.clone());
        assert!(
            token_erase(target.clone(), unverified).is_ok(),
            "{provenance:?}"
        );
        assert_eq!(token_erase(target, !unverified), refused, "{provenance:?}");
    }
}

#[test]
fn persistent_mutation_needs_a_settled_current_target_whatever_the_token() {
    let owner = ConnectionCredential::issue();
    let matching = erase_token("STM32F072RB", FlashRegion::Main);
    // Unsettled identity: reads and debug control run
    // Persistent mutation never reaches worker (even with matching token)
    for target in [
        with_confidence(None),
        with_confidence(Some(IdentityConfidence::Unknown("ambiguous".into()))),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let _recording = recording(&mut hub);
        let id = mutation_session(&mut hub, &owner, Some(target.clone()));
        assert_eq!(
            test_driver::execute_command(
                &mut hub,
                id,
                &owner,
                Method::FlashProgram,
                program_command()
            ),
            Err(SessionError::MutationRefused(
                MutationRefusal::IdentityNotExact
            )),
            "{target:?}"
        );
        assert_eq!(
            test_driver::execute_authorized(
                &mut hub,
                id,
                &owner,
                Method::FlashErase,
                main_erase(),
                Some(&matching)
            ),
            Err(SessionError::MutationRefused(
                MutationRefusal::IdentityNotExact
            )),
            "{target:?}"
        );
        assert!(
            test_driver::execute_command(
                &mut hub,
                id,
                &owner,
                Method::DebugReadMemory,
                read_command()
            )
            .is_ok()
        );
        assert_eq!(hub.queued_len(id).unwrap(), 0);
        // Only read issued
        assert_eq!(issued_operations(&hub), 1, "{target:?}");
    }
    // Resolved target: no record status gates it (program, token erase)
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let resolved = with_confidence(Some(IdentityConfidence::Resolved));
    let id = mutation_session(&mut hub, &owner, Some(resolved));
    assert!(
        test_driver::execute_command(
            &mut hub,
            id,
            &owner,
            Method::FlashProgram,
            program_command()
        )
        .is_ok()
    );
    assert!(
        test_driver::execute_authorized(
            &mut hub,
            id,
            &owner,
            Method::FlashErase,
            main_erase(),
            Some(&matching)
        )
        .is_ok()
    );
    assert!(
        test_driver::execute_command(
            &mut hub,
            id,
            &owner,
            Method::DebugReadMemory,
            read_command()
        )
        .is_ok()
    );
}

#[test]
fn a_selected_target_survives_control_changes_and_worker_rebuilds() {
    // Confidence fixed at attach (like rest of target)
    for confidence in [IdentityConfidence::Resolved, IdentityConfidence::Explicit] {
        let target = TargetIdentity {
            identity_confidence: Some(confidence),
            ..selected_target()
        };
        let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
        let owner = ConnectionCredential::issue();
        let other = ConnectionCredential::issue();
        let reservation = test_driver::reserve_probe(&mut hub, "a").unwrap();
        let record = discovered(&hub, reservation.selector());
        let worker = test_driver::start_reserved_worker(&mut hub, &reservation, &record).unwrap();
        let session = hub
            .install_reserved(
                reservation,
                record,
                Attachment {
                    target: Some(target.clone()),
                    command: Some(attach_command()),
                    facts: None,
                    reported: None,
                },
                worker,
                &owner,
                true,
            )
            .unwrap();
        let unselected = test_driver::attach(&mut hub, "b", &owner).unwrap();
        let target_of = |hub: &SessionHub<_>| {
            hub.snapshots()
                .into_iter()
                .find(|snapshot| snapshot.session_id == session)
                .unwrap()
                .target
        };
        let generation = hub.generation(session).unwrap();
        hub.force_control(session, &other, Some("bench reset".into()))
            .unwrap();
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        hub.acquire_control(session, &owner).unwrap();
        hub.queue_operation(
            session,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
        hub.start_next(session).unwrap();
        test_driver::handle_loss(&mut hub, session, HubLoss::OutcomeUncertain).unwrap();
        hub.disconnect(owner.connection_id()).unwrap();
        assert!(hub.generation(session).unwrap() > generation + 1);
        assert_eq!(target_of(&hub), Some(target.clone()));
        let (snapshots, _) = hub.subscribe(&other);
        assert_eq!(snapshots[0].target, Some(target.clone()));
        // Session attached without selection reports none
        assert_eq!(snapshots[1].session_id, unselected);
        assert_eq!(snapshots[1].target, None);
        hub.close_session(session).unwrap();
        assert!(
            hub.snapshots()
                .iter()
                .all(|snapshot| snapshot.target.is_none())
        );
    }
}

#[test]
fn snapshot_precedes_gap_free_session_scoped_events() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", Some("B"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let a = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let b = test_driver::attach(&mut hub, "b", &owner).unwrap();
    let (snapshot, mut subscription) = hub.subscribe(&observer);
    assert_eq!(snapshot.len(), 2);
    assert!(hub.poll(&mut subscription).unwrap().is_empty());
    hub.release_control(a, &owner).unwrap();
    hub.acquire_control(a, &observer).unwrap();
    hub.force_control(b, &observer, Some("bench reset".into()))
        .unwrap();
    let events = hub.poll(&mut subscription).unwrap();
    assert_eq!(events.len(), 3);
    assert!(
        events
            .iter()
            .all(|event| [a, b].contains(&event.session_id))
    );
    assert!(
        events
            .windows(2)
            .all(|pair| pair[1].event_seq == pair[0].event_seq + 1)
    );
    assert!(hub.poll(&mut subscription).unwrap().is_empty());
}

// Label past limit cut at character boundary, never refused
// Events name cut label
#[test]
fn a_long_label_is_cut_at_a_character_boundary() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let client = ConnectionCredential::issue();
    // One byte then two-byte characters (limit falls inside one)
    let long = format!("x{}", "\u{e9}".repeat(MAX_CLIENT_LABEL_BYTES));
    hub.set_label(client.connection_id(), &long);
    let label = hub.client_ref(client.connection_id()).client_id.unwrap();
    assert_eq!(label.len(), MAX_CLIENT_LABEL_BYTES - 1);
    assert!(long.starts_with(&label));
    hub.set_label(client.connection_id(), "short");
    assert_eq!(
        hub.client_ref(client.connection_id()).client_id.as_deref(),
        Some("short")
    );
    hub.disconnect(client.connection_id()).unwrap();
    assert_eq!(hub.client_ref(client.connection_id()).client_id, None);
}

#[test]
fn controller_observers_and_all_control_transitions_are_exact() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let first = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &first).unwrap();
    let (_, mut subscription) = hub.subscribe(&observer);
    assert!(matches!(
        hub.queue_operation(
            session,
            &observer,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 })
        ),
        Err(SessionError::ObserverMutation(holder))
            if holder.owner == hub.client_ref(first.connection_id())
    ));
    hub.release_control(session, &first).unwrap();
    hub.acquire_control(session, &second).unwrap();
    hub.force_control(session, &first, Some("bench reset".into()))
        .unwrap();
    hub.disconnect(first.connection_id()).unwrap();
    let events = hub.poll(&mut subscription).unwrap();
    let controls: Vec<_> = events
        .iter()
        .filter_map(|event| match &event.kind {
            SessionEventKind::ControlChanged {
                from,
                to,
                reason,
                how,
            } => Some((
                from.as_ref().map(|party| party.connection_id),
                to.as_ref().map(|party| party.connection_id),
                reason.clone(),
                *how,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        controls,
        vec![
            (
                Some(first.connection_id().value()),
                None,
                None,
                ControlHow::Release
            ),
            (
                None,
                Some(second.connection_id().value()),
                None,
                ControlHow::Acquire
            ),
            (
                Some(second.connection_id().value()),
                Some(first.connection_id().value()),
                Some("bench reset".into()),
                ControlHow::Force
            ),
            (
                Some(first.connection_id().value()),
                None,
                None,
                ControlHow::Disconnect
            ),
        ]
    );
}

#[test]
fn forced_takeover_cancels_queued_old_work_without_overtaking_in_flight() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let old = ConnectionCredential::issue();
    let new = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &old).unwrap();
    let first = hub
        .queue_operation(
            session,
            &old,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
    let queued = hub
        .queue_operation(
            session,
            &old,
            Method::FlashErase,
            command_policy(&main_erase()),
        )
        .unwrap();
    assert_eq!(
        hub.start_next(session).unwrap().unwrap().operation_id,
        first
    );
    hub.force_control(session, &new, Some("bench reset".into()))
        .unwrap();
    let running = hub.slot_command(session).expect("the halt still runs");
    assert_eq!(
        (running.operation_id, running.kind),
        (first, Method::DebugHalt)
    );
    let next = hub
        .queue_operation(
            session,
            &new,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
    assert_eq!(
        hub.start_next(session),
        Err(SessionError::OperationInFlight)
    );
    let generation = hub.generation(session).unwrap();
    hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
        .unwrap();
    assert_eq!(hub.start_next(session).unwrap().unwrap().operation_id, next);
    assert!(hub.events.iter().any(|event| event.session_id == session
        && event.kind
            == SessionEventKind::OperationCancelled {
                operation_id: queued,
                kind: Method::FlashErase,
                origin: Some(ClientRef {
                    connection_id: old.connection_id().value(),
                    client_id: None,
                    kind: opi_protocol::OwnerKind::Rpc,
                }),
                duration_ms: None,
                stop: None,
            }));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one row per worker error, so a new variant shows up beside the rest"
)]
fn only_losses_and_uncertain_outcomes_recover_the_session() {
    let typed = |code: WorkerErrorCode, uncertain: bool| WorkerError::Typed {
        code,
        message: String::new(),
        target_state_uncertain: uncertain.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    let write_fault = |code: WorkerErrorCode, uncertain: bool| WorkerError::WriteFault {
        code,
        message: String::new(),
        target_state_uncertain: uncertain.into(),
        address: 0x2000_0010,
        completed_bytes: 16,
    };
    let table = [
        (WorkerError::QueueFull, Some(HubLoss::OperationCancelled)),
        (WorkerError::Timeout, Some(HubLoss::OperationTimedOut)),
        (
            WorkerError::Malformed(String::new()),
            Some(HubLoss::WorkerCrashed),
        ),
        (WorkerError::Crashed, Some(HubLoss::WorkerCrashed)),
        (
            WorkerError::Ipc(String::new().into()),
            Some(HubLoss::WorkerCrashed),
        ),
        (WorkerError::Stopped, Some(HubLoss::WorkerCrashed)),
        (WorkerError::Aborted, Some(HubLoss::WorkerCrashed)),
        (
            typed(WorkerErrorCode::TargetLost, false),
            Some(HubLoss::TargetLost),
        ),
        (
            typed(WorkerErrorCode::ProbeFailed, false),
            Some(HubLoss::ProbeFailed),
        ),
        (
            typed(WorkerErrorCode::ProbeDisconnected, false),
            Some(HubLoss::ProbeDisconnected),
        ),
        (typed(WorkerErrorCode::CoreNotHalted, false), None),
        (typed(WorkerErrorCode::AccessFault, false), None),
        (typed(WorkerErrorCode::ReadFailed, false), None),
        (
            typed(WorkerErrorCode::CoreNotHalted, true),
            Some(HubLoss::OutcomeUncertain),
        ),
        (
            write_fault(WorkerErrorCode::ProbeDisconnected, false),
            Some(HubLoss::ProbeDisconnected),
        ),
        (write_fault(WorkerErrorCode::AccessFault, false), None),
        (
            WorkerError::ReadFault {
                code: WorkerErrorCode::AccessFault,
                message: String::new(),
                target_state_uncertain: false.into(),
                address: 0x2000_0010,
            },
            None,
        ),
        (
            write_fault(WorkerErrorCode::AccessFault, true),
            Some(HubLoss::OutcomeUncertain),
        ),
        // opi-hub probe mismatch refuses (nothing lost)
        (
            WorkerError::ProbeMismatch {
                message: String::new(),
            },
            None,
        ),
        // Stopped at safe point (nothing written, nothing lost)
        (WorkerError::Cancelled, None),
        // opi-hub refused line over cap (nothing sent, nothing lost)
        (WorkerError::LineTooLong { bytes: 0 }, None),
        // opi-hub catalog failed (nothing sent)
        (
            WorkerError::Catalog {
                message: String::new(),
            },
            None,
        ),
        // Stopped at a stop point (worker kept, written bytes on the answer)
        (WorkerError::DeadlineStopped { completed_bytes: 0 }, None),
        (
            WorkerError::CancelledAfterWrite {
                completed_bytes: 1024,
            },
            None,
        ),
        // Start deadline passed before send (nothing sent)
        (WorkerError::Expired, None),
    ];
    for (error, expected) in &table {
        // New variant must be named here (count below checks it has a row)
        match error {
            WorkerError::QueueFull
            | WorkerError::Timeout
            | WorkerError::Malformed(_)
            | WorkerError::Crashed
            | WorkerError::Typed { .. }
            | WorkerError::Ipc(_)
            | WorkerError::WriteFault { .. }
            | WorkerError::ReadFault { .. }
            | WorkerError::Stopped
            | WorkerError::Aborted
            | WorkerError::Cancelled
            | WorkerError::ProbeMismatch { .. }
            | WorkerError::Catalog { .. }
            | WorkerError::DeadlineStopped { .. }
            | WorkerError::CancelledAfterWrite { .. }
            | WorkerError::LineTooLong { .. }
            | WorkerError::Expired => {}
        }
        assert_eq!(command_loss(error), *expected, "{error:?}");
    }
    let variants: std::collections::HashSet<_> = table
        .iter()
        .map(|(error, _)| std::mem::discriminant(error))
        .collect();
    assert_eq!(variants.len(), 17);
}

#[test]
fn a_command_that_cannot_start_after_a_takeover_leaves_nothing_queued() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let old = ConnectionCredential::issue();
    let new = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &old).unwrap();
    let in_flight = hub
        .queue_operation(
            session,
            &old,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
    hub.start_next(session).unwrap();
    hub.force_control(session, &new, Some("bench reset".into()))
        .unwrap();
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    for _ in 0..20 {
        assert_eq!(
            hub.begin_command(session, &new, Method::DebugHalt, &halt)
                .unwrap_err(),
            SessionError::OperationInFlight
        );
    }
    assert_eq!(hub.queued_len(session).unwrap(), 0);
    let generation = hub.generation(session).unwrap();
    hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
        .unwrap();
    // Next command belongs to caller (not ghost of refused one)
    let pending = hub
        .begin_command(session, &new, Method::DebugHalt, &halt)
        .unwrap();
    assert!(pending.operation_id > in_flight + 20);
    let issued: Vec<_> = hub
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            SessionEventKind::OperationIssued { operation_id, .. } => Some(*operation_id),
            _ => None,
        })
        .collect();
    assert_eq!(issued, vec![in_flight, pending.operation_id]);
}

#[test]
fn safe_cancellation_and_uncertain_termination_are_distinct() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    hub.queue_operation(
        session,
        &owner,
        Method::DebugReadMemory,
        command_policy(&read_command()),
    )
    .unwrap();
    hub.start_next(session).unwrap();
    let generation = hub.generation(session).unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::OperationCancelled).unwrap();
    assert_eq!(hub.generation(session).unwrap(), generation);
    // Cancellation is loss (takes lease, as through RPC)
    assert!(hub.leases.owner(session).is_none());
    hub.acquire_control(session, &owner).unwrap();
    hub.queue_operation(
        session,
        &owner,
        Method::FlashErase,
        command_policy(&main_erase()),
    )
    .unwrap();
    hub.start_next(session).unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::OutcomeUncertain).unwrap();
    assert!(hub.generation(session).unwrap() > generation);
}

#[test]
fn loss_matrix_releases_ownership_rebuilds_and_rejects_stale_generation() {
    for cause in [
        HubLoss::ProbeDisconnected,
        HubLoss::TargetLost,
        HubLoss::WorkerCrashed,
        HubLoss::OperationTimedOut,
        HubLoss::OutcomeUncertain,
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
        hub.queue_operation(
            session,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
        hub.start_next(session).unwrap();
        let old = hub.generation(session).unwrap();
        test_driver::handle_loss(&mut hub, session, cause).unwrap();
        assert!(hub.generation(session).unwrap() > old);
        assert_eq!(
            hub.complete_in_flight(session, old, &CommandOutcome::Succeeded(None)),
            Err(SessionError::StaleGeneration)
        );
        // Loss freed key (old owner next write runs on one-shot key)
        assert_eq!(hub.leases.owner(session), None);
        hub.queue_operation(
            session,
            &owner,
            Method::DebugRun,
            command_policy(&WorkerCommand::Run),
        )
        .unwrap();
        assert_eq!(
            hub.leases.hold(session).and_then(|hold| hold.one_shot),
            Some(Method::DebugRun)
        );
        hub.start_next(session).unwrap();
        let generation = hub.generation(session).unwrap();
        hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
            .unwrap();
        assert_eq!(hub.leases.hold(session), None);
    }
}

// Token begun before loss completes stale on rebuilt session (no effect)
#[test]
fn a_command_token_from_before_a_rebuild_completes_as_stale_and_changes_nothing() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_attach(ScriptedAttach::OtherFacts);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let set = WorkerCommand::BreakpointSet {
        address: 0x10,
        kind: BreakpointKind::Hardware,
    };
    let stale = hub
        .begin_command(session, &owner, Method::DebugSetBreakpoint, &set)
        .unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let seq = hub.last_event_seq();
    assert_eq!(
        hub.complete_command(
            session,
            stale,
            CommandOutcome::Succeeded(Some(CoreExecution::Running))
        ),
        Err(SessionError::StaleGeneration)
    );
    assert_eq!(hub.breakpoints(session).unwrap(), Vec::<u64>::new());
    assert_eq!(hub.last_event_seq(), seq);
    hub.acquire_control(session, &owner).unwrap();
    assert!(
        hub.begin_command(session, &owner, Method::DebugSetBreakpoint, &set)
            .is_ok()
    );
}

// Lease per session: loss seizes only lost session
#[test]
fn a_loss_releases_only_the_lost_sessions_lease() {
    for cause in [
        HubLoss::ProbeDisconnected,
        HubLoss::TargetLost,
        HubLoss::WorkerCrashed,
        HubLoss::OperationTimedOut,
        HubLoss::OutcomeUncertain,
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", Some("B"))]);
        let owner = ConnectionCredential::issue();
        let a = test_driver::attach(&mut hub, "a", &owner).unwrap();
        let b = test_driver::attach(&mut hub, "b", &owner).unwrap();
        let mut subscription = recording(&mut hub);
        hub.queue_operation(
            a,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
        hub.start_next(a).unwrap();
        test_driver::handle_loss(&mut hub, a, cause).unwrap();
        assert_eq!(hub.leases.owner(a), None, "{cause:?}");
        assert_eq!(
            hub.leases.owner(b),
            Some(owner.connection_id()),
            "{cause:?}"
        );
        assert!(
            hub.queue_operation(
                b,
                &owner,
                Method::DebugRun,
                command_policy(&WorkerCommand::Run)
            )
            .is_ok(),
            "{cause:?}"
        );
        let seized: Vec<_> = hub
            .poll(&mut subscription)
            .unwrap()
            .into_iter()
            .filter(|event| matches!(event.kind, SessionEventKind::ControlChanged { .. }))
            .map(|event| event.session_id)
            .collect();
        assert_eq!(seized, [a], "{cause:?}");
    }
}

// Disconnect announces every released session, returns any failure
// Test lease on id 0 (ids start at 1, released first)
#[test]
fn a_disconnect_finishes_every_session_when_one_step_fails() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", Some("B"))]);
    let owner = ConnectionCredential::issue();
    let a = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let b = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.queue_operation(
        a,
        &owner,
        Method::DebugHalt,
        command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
    )
    .unwrap();
    hub.queue_operation(
        b,
        &owner,
        Method::DebugHalt,
        command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
    )
    .unwrap();
    let unknown = SessionId::from_be_bytes(0_u128.to_be_bytes());
    hub.leases.acquire(unknown, &owner, 1).unwrap();
    let mut subscription = recording(&mut hub);
    assert_eq!(
        hub.disconnect(owner.connection_id()),
        Err(SessionError::Coordination(CoordinationError::UnknownProbe))
    );
    let events = hub.poll(&mut subscription).unwrap();
    for session in [a, b] {
        let kinds: Vec<_> = events
            .iter()
            .filter(|event| event.session_id == session)
            .map(|event| &event.kind)
            .collect();
        assert_eq!(kinds.len(), 3, "{session:?}: {kinds:?}");
        assert!(matches!(
            kinds[0],
            SessionEventKind::OperationCancelled { .. }
        ));
        assert!(matches!(
            kinds[1],
            SessionEventKind::ControlChanged { to: None, .. }
        ));
        assert_eq!(
            kinds[2],
            &SessionEventKind::Recovery {
                cause: HubLoss::ClientDisconnected
            }
        );
    }
    assert!(events.iter().all(|event| event.session_id != unknown));
    for session in [unknown, a, b] {
        assert_eq!(hub.leases.owner(session), None);
    }
}

// One controller: other connection cannot take or release lease
// Neither refusal announced
#[test]
fn only_the_owner_holds_and_releases_the_lease() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let mut subscription = recording(&mut hub);
    assert!(matches!(
        hub.acquire_control(session, &other),
        Err(SessionError::Lease { error: LeaseError::AlreadyOwned, holder: Some(holder) })
            if holder.owner == hub.client_ref(owner.connection_id())
    ));
    assert_eq!(hub.leases.owner(session), Some(owner.connection_id()));
    assert!(matches!(
        hub.release_control(session, &other),
        Err(SessionError::Lease { error: LeaseError::NotOwner, holder: Some(holder) })
            if holder.owner == hub.client_ref(owner.connection_id())
    ));
    assert_eq!(hub.leases.owner(session), Some(owner.connection_id()));
    assert!(
        hub.queue_operation(
            session,
            &owner,
            Method::DebugRun,
            command_policy(&WorkerCommand::Run)
        )
        .is_ok()
    );
    assert_eq!(hub.poll(&mut subscription).unwrap(), vec![]);
}

// Loss events in order: queued and in-flight cancelled, control seized
// Then recovery with cause, recovering state only for rebuilding loss
#[test]
fn every_loss_cause_emits_its_recovery_events() {
    for cause in [
        HubLoss::ProbeDisconnected,
        HubLoss::ProbeFailed,
        HubLoss::TargetLost,
        HubLoss::WorkerCrashed,
        HubLoss::OperationTimedOut,
        HubLoss::OutcomeUncertain,
        HubLoss::ClientDisconnected,
        HubLoss::OperationCancelled,
    ] {
        let rebuilds = !matches!(
            cause,
            HubLoss::ClientDisconnected | HubLoss::OperationCancelled
        );
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
        hub.queue_operation(
            session,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
        hub.start_next(session).unwrap();
        hub.queue_operation(
            session,
            &owner,
            Method::DebugRun,
            command_policy(&WorkerCommand::Run),
        )
        .unwrap();
        let mut subscription = recording(&mut hub);
        let old = hub.generation(session).unwrap();
        test_driver::handle_loss(&mut hub, session, cause).unwrap();
        let kinds: Vec<_> = hub
            .poll(&mut subscription)
            .unwrap()
            .into_iter()
            .map(|event| event.kind)
            .collect();
        assert!(kinds.len() >= 4, "{cause:?}: {kinds:?}");
        assert!(
            matches!(&kinds[0], SessionEventKind::OperationCancelled { kind, .. } if *kind == Method::DebugRun),
            "{cause:?}: {kinds:?}"
        );
        assert!(
            matches!(&kinds[1], SessionEventKind::OperationCancelled { kind, .. } if *kind == Method::DebugHalt),
            "{cause:?}: {kinds:?}"
        );
        assert_eq!(
            kinds[2],
            SessionEventKind::ControlChanged {
                from: Some(hub.client_ref(owner.connection_id())),
                to: None,
                reason: None,
                how: ControlHow::Loss,
            },
            "{cause:?}"
        );
        assert_eq!(kinds[3], SessionEventKind::Recovery { cause }, "{cause:?}");
        let recovering = |kind: Option<&SessionEventKind>| {
            matches!(kind, Some(SessionEventKind::StateChanged { status })
                if status.state == SessionState::Recovering)
        };
        if rebuilds {
            assert!(recovering(kinds.get(4)), "{cause:?}");
            assert!(hub.generation(session).unwrap() > old, "{cause:?}");
        } else {
            assert!(
                !kinds.iter().any(|kind| recovering(Some(kind))),
                "{cause:?}: {kinds:?}"
            );
            assert_eq!(hub.generation(session).unwrap(), old, "{cause:?}");
        }
    }
}

// Waiting controller command keeps observer read out (idle, no poll due)
#[test]
fn an_observer_read_is_refused_while_a_controller_command_waits() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    // No target: core halted, reason unknown (no poll due)
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    hub.set_command_waiting(session, true).unwrap();
    assert_eq!(
        hub.begin_command(session, &observer, Method::DebugReadMemory, &read)
            .err(),
        Some(SessionError::OperationInFlight)
    );
    hub.set_command_waiting(session, false).unwrap();
    assert!(
        hub.begin_command(session, &observer, Method::DebugReadMemory, &read)
            .is_ok()
    );
}

// Each waiter adds one, clears own, count never below 0
#[test]
fn commands_waiting_counts_each_waiter_and_never_goes_below_zero() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    assert_eq!(hub.commands_waiting(session), Ok(0));
    hub.set_command_waiting(session, true).unwrap();
    hub.set_command_waiting(session, true).unwrap();
    assert_eq!(hub.commands_waiting(session), Ok(2));
    hub.set_command_waiting(session, false).unwrap();
    assert_eq!(hub.commands_waiting(session), Ok(1));
    hub.set_command_waiting(session, false).unwrap();
    hub.set_command_waiting(session, false).unwrap();
    assert_eq!(hub.commands_waiting(session), Ok(0));
}

// Start window of the cutoff-wait tests, far inside every slot wait
const START_CUTOFF: Duration = Duration::from_millis(200);
// Slot waits of the cutoff-wait tests, far past their cutoff
const LONG_SLOT_WAIT: Duration = Duration::from_secs(5);

// Owner halt waits on busy slot to its cutoff, then is refused
//   return: the halt, to run once the slot is free
fn assert_halt_stops_at_cutoff(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
    owner: &ConnectionCredential,
) -> WorkerCommand {
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let mut timing = CommandTiming::default();
    let started = Instant::now();
    let waited = begin_waiting_until(
        &mut &mut *hub,
        session,
        owner,
        Method::DebugHalt,
        &halt,
        None,
        None,
        &mut timing,
        Some(started + START_CUTOFF),
    );
    let took = started.elapsed();
    assert_eq!(waited.err(), Some(SessionError::OperationInFlight));
    assert!(took >= START_CUTOFF, "{took:?}");
    assert!(took < LONG_SLOT_WAIT / 2, "{took:?}");
    assert_eq!(hub.commands_waiting(session), Ok(0));
    halt
}

// A controller command waiting behind an observer read is refused
// operation_in_flight at its cutoff, its wait count cleared
#[test]
fn an_observer_read_waiting_for_the_slot_stops_at_its_cutoff() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.read = LONG_SLOT_WAIT;
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let reading = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read_command())
        .unwrap();
    let halt = assert_halt_stops_at_cutoff(&mut hub, session, &owner);
    hub.complete_command(session, reading, CommandOutcome::Succeeded(None))
        .unwrap();
    assert!(
        hub.begin_command(session, &owner, Method::DebugHalt, &halt)
            .is_ok()
    );
}

// A command waiting behind a status exchange with a cutoff ahead is
// refused at the cutoff as operation_in_flight, not the slot code
#[test]
fn a_wait_behind_a_status_poll_stops_at_its_cutoff_as_operation_in_flight() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = LONG_SLOT_WAIT;
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let status = hub.begin_status(session, &owner).unwrap().unwrap();
    let halt = assert_halt_stops_at_cutoff(&mut hub, session, &owner);
    assert_eq!(hub.finish_status(session, &status, Ok(None)), Ok(None));
    assert!(
        hub.begin_command(session, &owner, Method::DebugHalt, &halt)
            .is_ok()
    );
}

// Cutoff of a busy waiter, far past what each busy-wait test does
const BUSY_CUTOFF: Duration = Duration::from_secs(5);

// Waiter waits with a cutoff, act runs once count_of is non-zero
//   return: waiter result and time taken
fn busy_wait_across(
    held: &std::sync::Mutex<Scripted>,
    session: SessionId,
    waiter: &ConnectionCredential,
    (kind, command): (Method, &WorkerCommand),
    count_of: fn(&SessionHub<ScriptedWorker>, SessionId) -> Result<usize, SessionError>,
    act: impl FnOnce(&mut Scripted),
) -> (Result<(), SessionError>, Duration) {
    let started = Instant::now();
    let result = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let mut access = held;
            let mut timing = CommandTiming::default();
            begin_waiting_until(
                &mut access,
                session,
                waiter,
                kind,
                command,
                None,
                None,
                &mut timing,
                Some(started + BUSY_CUTOFF),
            )
            .map(drop)
        });
        while count_of(&held.lock().unwrap(), session).unwrap() == 0 {
            assert!(started.elapsed() < BUSY_CUTOFF / 2, "never waited");
            std::thread::sleep(Duration::from_millis(1));
        }
        act(&mut held.lock().unwrap());
        waiting.join().unwrap()
    });
    (result, started.elapsed())
}

fn halt_command() -> (Method, WorkerCommand) {
    (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 })
}

// Owner holds the slot with a running halt
fn held_slot(hub: &mut Scripted, session: SessionId, owner: &ConnectionCredential) {
    let (kind, halt) = halt_command();
    let _running = hub.begin_command(session, owner, kind, &halt).unwrap();
    assert!(hub.runtime(session).unwrap().slot.holds_command());
}

// Every waiter count of the session (busy, commands, observer reads)
fn wait_counts(hub: &Scripted, session: SessionId) -> [Result<usize, SessionError>; 3] {
    [
        hub.busy_waits(session),
        hub.commands_waiting(session),
        hub.observer_reads_waiting(session),
    ]
}

// A command with a cutoff waits behind a running one up to the cutoff,
// then is refused operation_in_flight with every count it raised back
#[test]
fn a_busy_wait_stops_at_its_cutoff_and_clears_its_counts() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    held_slot(&mut hub, session, &owner);
    let sent = hub.workers.script().commands().len();
    let _ = assert_halt_stops_at_cutoff(&mut hub, session, &owner);
    assert_eq!(wait_counts(&hub, session), [Ok(0), Ok(0), Ok(0)]);
    assert_eq!(hub.workers.script().commands().len(), sent);
}

// Waiting read whose connection closes ends connection_closed
// on its next turn, counts back while the slot is still held
#[test]
fn a_busy_waiter_whose_connection_closes_ends_while_the_slot_is_held() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    held_slot(&mut hub, session, &owner);
    let before = wait_counts(&hub, session);
    let sent = hub.workers.script().commands().len();
    let held = std::sync::Mutex::new(hub);
    let read = read_command();
    let (result, took) = busy_wait_across(
        &held,
        session,
        &observer,
        (Method::DebugReadMemory, &read),
        SessionHub::busy_waits,
        |hub| {
            assert_eq!(hub.observer_reads_waiting(session), Ok(1));
            hub.disconnect(observer.connection_id()).unwrap();
        },
    );
    let hub = held.into_inner().unwrap();
    assert_eq!(result, Err(SessionError::ConnectionClosed));
    assert!(took < BUSY_CUTOFF / 2, "{took:?}");
    assert!(hub.runtime(session).unwrap().slot.holds_command());
    assert_eq!(wait_counts(&hub, session), before);
    assert_eq!(hub.workers.script().commands().len(), sent);
}

// A busy waiter whose session detaches, or starts a rebuild, between
// two turns gets that refusal, begins nothing and clears its counts
#[test]
fn a_busy_waiter_gets_the_detach_or_the_rebuild_refusal() {
    let cases = [
        (
            HubLoss::ProbeDisconnected,
            true,
            SessionError::SessionDetached {
                under_reset_hint: false,
            },
        ),
        (
            HubLoss::OutcomeUncertain,
            false,
            SessionError::TargetRecovering,
        ),
    ];
    for (cause, detaches, refusal) in cases {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        held_slot(&mut hub, session, &owner);
        let held = std::sync::Mutex::new(hub);
        let (kind, halt) = halt_command();
        let mut after = (0, 0, 0);
        let (result, took) = busy_wait_across(
            &held,
            session,
            &owner,
            (kind, &halt),
            SessionHub::busy_waits,
            |hub| {
                if detaches {
                    hub.workers.script().set_start_fails(true);
                    assert!(test_driver::handle_loss(&mut *hub, session, cause).is_err());
                    assert_eq!(state_of(hub, session), SessionState::Detached);
                } else {
                    test_driver::begin_loss(&mut **hub, session, cause).unwrap();
                    assert_eq!(state_of(hub, session), SessionState::Recovering);
                }
                after = (
                    hub.workers.script().commands().len(),
                    hub.next_operation_id,
                    issued_operations(hub),
                );
            },
        );
        let hub = held.into_inner().unwrap();
        assert_eq!(result, Err(refusal), "{cause:?}");
        assert!(took < BUSY_CUTOFF / 2, "{cause:?} {took:?}");
        assert_eq!(
            wait_counts(&hub, session),
            [Ok(0), Ok(0), Ok(0)],
            "{cause:?}"
        );
        let now = (
            hub.workers.script().commands().len(),
            hub.next_operation_id,
            issued_operations(&hub),
        );
        assert_eq!(now, after, "{cause:?}");
    }
}

// BUSY_WAIT_CAP waiters wait, next two refused at once, not counted
// The admitted ones end at their cutoff
#[test]
fn the_waiter_past_the_busy_cap_is_refused_before_it_counts() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    held_slot(&mut hub, session, &owner);
    let sent = hub.workers.script().commands().len();
    let held = std::sync::Mutex::new(hub);
    let readers: Vec<ConnectionCredential> = (0..super::flow::BUSY_WAIT_CAP + 2)
        .map(|_| ConnectionCredential::issue())
        .collect();
    let started = Instant::now();
    let read_until = |reader: &ConnectionCredential, cutoff: Duration| {
        let mut access = &held;
        let mut timing = CommandTiming::default();
        begin_waiting_until(
            &mut access,
            session,
            reader,
            Method::DebugReadMemory,
            &read_command(),
            None,
            None,
            &mut timing,
            Some(Instant::now() + cutoff),
        )
        .map(drop)
    };
    let (admitted, past) = readers.split_at(super::flow::BUSY_WAIT_CAP);
    std::thread::scope(|scope| {
        let waiting: Vec<_> = admitted
            .iter()
            .map(|reader| scope.spawn(|| read_until(reader, BUSY_CUTOFF)))
            .collect();
        while held.lock().unwrap().busy_waits(session).unwrap() < super::flow::BUSY_WAIT_CAP {
            assert!(started.elapsed() < BUSY_CUTOFF / 2, "waiters never counted");
            std::thread::sleep(Duration::from_millis(1));
        }
        for reader in past {
            let refused_at = Instant::now();
            assert_eq!(
                read_until(reader, START_CUTOFF),
                Err(SessionError::BusyWaitersFull)
            );
            assert!(
                refused_at.elapsed() < START_CUTOFF,
                "{:?}",
                refused_at.elapsed()
            );
            assert_eq!(
                held.lock().unwrap().busy_waits(session),
                Ok(super::flow::BUSY_WAIT_CAP)
            );
        }
        for waiter in waiting {
            assert_eq!(waiter.join().unwrap(), Err(SessionError::OperationInFlight));
        }
    });
    let hub = held.into_inner().unwrap();
    assert_eq!(wait_counts(&hub, session), [Ok(0), Ok(0), Ok(0)]);
    assert_eq!(hub.workers.script().commands().len(), sent);
}

// Command waiting on a status, then a running command at the cap
// Refused busy_waiters_full, its command wait count cleared
#[test]
fn a_status_waiter_that_meets_the_busy_cap_clears_its_command_count() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = LONG_SLOT_WAIT;
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    for _ in 0..super::flow::BUSY_WAIT_CAP {
        hub.set_busy_waiting(session, true).unwrap();
    }
    let status = hub.begin_status(session, &owner).unwrap().unwrap();
    let held = std::sync::Mutex::new(hub);
    let (kind, halt) = halt_command();
    let (result, took) = busy_wait_across(
        &held,
        session,
        &owner,
        (kind, &halt),
        SessionHub::commands_waiting,
        |hub| {
            // Status ends and a command takes the slot in one lock hold
            hub.finish_status(session, &status, Ok(None)).unwrap();
            held_slot(hub, session, &owner);
        },
    );
    let hub = held.into_inner().unwrap();
    assert_eq!(result, Err(SessionError::BusyWaitersFull));
    assert!(took < BUSY_CUTOFF / 2, "{took:?}");
    assert_eq!(
        wait_counts(&hub, session),
        [Ok(super::flow::BUSY_WAIT_CAP), Ok(0), Ok(0)]
    );
}

// A flash the driver refused at its cutoff ends refused: no status
// read, ELF RTT block kept, no recovery, the session runs on
#[test]
fn a_driver_expiry_ends_the_flash_refused_with_the_session_intact() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let target = with_confidence(Some(IdentityConfidence::Resolved));
    let session = mutation_session(&mut hub, &owner, Some(target));
    hub.rtt_flashed(session, FlashedBlock(Some(ELF_BLOCK), true))
        .unwrap();
    let generation = hub.generation(session).unwrap();
    let starts = hub.workers.starts();
    let pending = hub
        .begin_command(session, &owner, Method::FlashProgram, &program_command())
        .unwrap();
    let from = sent_count(&hub);
    let (ended, stop) = end_command_taking(
        &mut &mut hub,
        session,
        pending,
        Err(&WorkerError::Expired),
        None,
        FlashRestart::NotRestarted,
        FlashedBlock(None, true),
        None,
        None,
    );
    assert_eq!(ended, Ok(()));
    assert!(stop.is_none());
    assert!(
        sent_since(&hub, from).is_empty(),
        "{:?}",
        sent_since(&hub, from)
    );
    let next = hub
        .runtime(session)
        .unwrap()
        .rtt
        .first_attach(Instant::now(), &[], None);
    assert!(
        matches!(next, RttNextAttach::Send(RttScan::Exact { address }) if address == ELF_BLOCK),
        "{next:?}"
    );
    assert_eq!(hub.generation(session).unwrap(), generation);
    assert_eq!(hub.workers.starts(), starts);
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(hub.queued_len(session).unwrap(), 0);
    assert!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugReadMemory,
            read_command()
        )
        .is_ok()
    );
}

fn attached_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    attached_on(hub, "a", owner)
}

// Session attached to scripted target on probe selector
fn attached_on(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    selector: &str,
    owner: &ConnectionCredential,
) -> SessionId {
    let reservation = test_driver::reserve_probe(&mut *hub, selector).unwrap();
    let record = discovered(hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut *hub, &reservation, &record).unwrap();
    let reply = worker.execute(attach_command()).unwrap();
    let facts = SessionFacts::from_attached(&attach_command(), &reply);
    hub.install_reserved(reservation, record, attachment(facts), worker, owner, true)
        .unwrap()
}

fn state_of(hub: &SessionHub<ScriptedWorker>, session: SessionId) -> SessionState {
    hub.snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap()
        .state
}

#[test]
fn an_attach_leaves_the_core_halted_under_reset_and_unknown_otherwise() {
    let attach = |under_reset| WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    assert_eq!(
        CoreExecution::after_attach(Some(&attach(true))),
        CoreExecution::Halted {
            stop_reason: StopReason::Reset
        }
    );
    assert_eq!(
        CoreExecution::after_attach(Some(&attach(false))),
        CoreExecution::Unknown
    );
    assert_eq!(
        CoreExecution::after_attach(None),
        CoreExecution::Halted {
            stop_reason: StopReason::Unknown
        }
    );
}

#[test]
fn a_status_keeps_the_first_halt_reason_and_maps_every_reply() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let running = CoreExecution::Running;
    // Halted core keeps first reason (anything else takes report)
    for (current, reported, expected) in [
        (running, running, running),
        (
            running,
            halted(StopReason::Breakpoint),
            halted(StopReason::Breakpoint),
        ),
        (halted(StopReason::Breakpoint), running, running),
        (
            halted(StopReason::Breakpoint),
            halted(StopReason::Unknown),
            halted(StopReason::Breakpoint),
        ),
        (
            halted(StopReason::Reset),
            halted(StopReason::Fault),
            halted(StopReason::Reset),
        ),
    ] {
        assert_eq!(
            current.after_status(reported),
            expected,
            "{current:?} {reported:?}"
        );
    }
    let status = |run_state, stop_reason| {
        Ok(WorkerReply::Status {
            run_state,
            stop_reason,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        })
    };
    assert_eq!(
        status_of(status(WorkerRunState::Running, None)),
        Ok(Some(running))
    );
    assert_eq!(
        status_of(status(WorkerRunState::Halted, Some(StopReason::Watchpoint))),
        Ok(Some(halted(StopReason::Watchpoint)))
    );
    assert_eq!(
        status_of(status(WorkerRunState::Halted, None)),
        Ok(Some(halted(StopReason::Unknown)))
    );
    assert_eq!(
        status_of(status(WorkerRunState::LockedUp, None)),
        Ok(Some(CoreExecution::LockedUp))
    );
    assert!(matches!(
        status_of(Ok(WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None
        })),
        Err(WorkerError::Malformed(_))
    ));
    let typed = |code, target_state_uncertain| {
        Err(WorkerError::Typed {
            code,
            message: "scripted".into(),
            target_state_uncertain,
            flash_unchanged: false,
            verify_effect: None,
        })
    };
    assert_eq!(
        status_of(typed(
            WorkerErrorCode::CoreStateUnknown,
            TargetStateKnowledge::Known
        )),
        Ok(None)
    );
    for lost in [
        typed(
            WorkerErrorCode::CoreStateUnknown,
            TargetStateKnowledge::Uncertain,
        ),
        typed(WorkerErrorCode::TargetLost, TargetStateKnowledge::Known),
        Err(WorkerError::Timeout),
        Err(WorkerError::Crashed),
    ] {
        assert!(status_of(lost.clone()).is_err(), "{lost:?}");
    }
}

#[test]
fn an_attach_reports_what_the_worker_status_says_without_an_extra_event() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let execution = |hub: &SessionHub<_>, session| {
        hub.snapshots()
            .into_iter()
            .find(|snapshot: &SessionSnapshot| snapshot.session_id == session)
            .unwrap()
            .execution
    };
    let under_reset = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    for (attach, status, expected) in [
        // Hot attach to already halted core
        (
            attach_command(),
            WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: Some(StopReason::Breakpoint),
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            },
            halted(StopReason::Breakpoint),
        ),
        // Under reset core halted at reset vector (halted status keeps reset)
        (
            under_reset,
            WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: Some(StopReason::Unknown),
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            },
            halted(StopReason::Reset),
        ),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.workers.script().set_status(Ok(status));
        let owner = ConnectionCredential::issue();
        let session = test_driver::attach_target(&mut hub, "a", &owner, attach).unwrap();
        assert_eq!(execution(&hub, session), expected);
        assert!(matches!(
            hub.workers.script().commands().as_slice(),
            [WorkerCommand::Attach { .. }, WorkerCommand::Status]
        ));
        // Attach is one control event (status adds none)
        assert_eq!(hub.last_event_seq(), 1);
    }
    // Refused status leaves core state unread (lost one fails attach, no session)
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_status(Err(WorkerError::Typed {
        code: WorkerErrorCode::CoreStateUnknown,
        message: "scripted".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }));
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach_target(&mut hub, "a", &owner, attach_command()).unwrap();
    assert_eq!(execution(&hub, session), CoreExecution::Unknown);
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers
        .script()
        .set_status(Err(WorkerError::Malformed("scripted".into())));
    assert!(matches!(
        test_driver::attach_target(&mut hub, "a", &owner, attach_command()),
        Err(SessionError::Worker(WorkerError::Malformed(_)))
    ));
    assert!(hub.snapshots().is_empty());
}

fn execution_now(hub: &SessionHub<ScriptedWorker>, session: SessionId) -> CoreExecution {
    hub.snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap()
        .execution
}

// Reason of each code that loses the link, target state known
fn known_loss(code: WorkerErrorCode) -> Option<HubLoss> {
    match code {
        WorkerErrorCode::TargetLost => Some(HubLoss::TargetLost),
        WorkerErrorCode::ProbeFailed => Some(HubLoss::ProbeFailed),
        WorkerErrorCode::ProbeDisconnected => Some(HubLoss::ProbeDisconnected),
        _ => None,
    }
}

// Write fault is loss exactly when same typed failure is, any numbers
// Uncertain always recovers, known loss codes are those of known_loss
#[test]
fn a_write_fault_is_a_loss_exactly_when_the_same_typed_failure_is() {
    for code in WorkerErrorCode::ALL {
        for target_state_uncertain in [TargetStateKnowledge::Known, TargetStateKnowledge::Uncertain]
        {
            let expected = if target_state_uncertain.is_uncertain() {
                Some(HubLoss::OutcomeUncertain)
            } else {
                known_loss(code)
            };
            let typed = WorkerError::Typed {
                code,
                message: "m".into(),
                target_state_uncertain,
                flash_unchanged: false,
                verify_effect: None,
            };
            assert_eq!(
                command_loss(&typed),
                expected,
                "{code:?} {target_state_uncertain:?}"
            );
            for (address, completed_bytes) in [(0, 0), (0x2000_0010, 16), (u64::MAX, u64::MAX)] {
                let fault = WorkerError::WriteFault {
                    code,
                    message: "m".into(),
                    target_state_uncertain,
                    address,
                    completed_bytes,
                };
                assert_eq!(
                    command_loss(&fault),
                    expected,
                    "{code:?} {target_state_uncertain:?} at {address:#x}"
                );
            }
        }
    }
}

// Every code and knowledge: disposition, recovery reason, RTT drop
// Expected answers are literals, not read from the table
#[test]
fn every_code_and_knowledge_keeps_todays_disposition_reason_and_rtt_drop() {
    let rtt_gone = [
        WorkerErrorCode::RttNotAttached,
        WorkerErrorCode::RttCorrupted,
    ];
    for code in WorkerErrorCode::ALL {
        for knowledge in [TargetStateKnowledge::Known, TargetStateKnowledge::Uncertain] {
            let label = format!("{code:?} {knowledge:?}");
            let (want_disposition, want_reason) = if let Some(known) = known_loss(code) {
                let reason = if knowledge.is_uncertain() {
                    HubLoss::OutcomeUncertain
                } else {
                    known
                };
                (Disposition::LinkLoss, Some(reason))
            } else if knowledge.is_uncertain() {
                (Disposition::UnknownOutcome, Some(HubLoss::OutcomeUncertain))
            } else {
                (Disposition::Keep, None)
            };
            assert_eq!(disposition(code, knowledge), want_disposition, "{label}");
            assert_eq!(recovery_reason(code, knowledge), want_reason, "{label}");
            assert_eq!(ends_rtt_handle(code), rtt_gone.contains(&code), "{label}");
        }
    }
}

// Read fault is loss exactly when same typed failure is
// Holds for every worker code, known or uncertain, any fault point
#[test]
fn a_read_fault_is_a_loss_exactly_when_the_same_typed_failure_is() {
    for code in WorkerErrorCode::ALL {
        for target_state_uncertain in [TargetStateKnowledge::Known, TargetStateKnowledge::Uncertain]
        {
            let typed = WorkerError::Typed {
                code,
                message: "m".into(),
                target_state_uncertain,
                flash_unchanged: false,
                verify_effect: None,
            };
            for address in [0, 0x2000_0400, u64::MAX] {
                let fault = WorkerError::ReadFault {
                    code,
                    message: "m".into(),
                    target_state_uncertain,
                    address,
                };
                assert_eq!(
                    command_loss(&fault),
                    command_loss(&typed),
                    "{code:?} {target_state_uncertain:?} at {address:#x}"
                );
            }
        }
    }
}

#[test]
fn a_status_exchange_claims_only_a_free_slot_and_keeps_the_first_halt_reason() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    // Observer makes no exchange
    let observer = ConnectionCredential::issue();
    assert!(hub.begin_status(session, &observer).unwrap().is_none());
    // Command in flight keeps slot
    let halt = WorkerCommand::Halt { timeout_ms: 1000 };
    let first = hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap();
    assert!(hub.begin_status(session, &owner).unwrap().is_none());
    let first_id = first.operation_id;
    hub.complete_command(
        session,
        first,
        CommandOutcome::Refused(WorkerError::Typed {
            code: WorkerErrorCode::CoreNotHalted,
            message: String::new(),
            target_state_uncertain: false.into(),
            flash_unchanged: false,
            verify_effect: None,
        }),
    )
    .unwrap();
    // Slot claimed once (command tried meanwhile refused before queue)
    // No event, no operation id
    let status = hub.begin_status(session, &owner).unwrap().unwrap();
    assert!(hub.begin_status(session, &owner).unwrap().is_none());
    let seq = hub.last_event_seq();
    assert!(matches!(
        hub.begin_command(session, &owner, Method::DebugHalt, &halt),
        Err(SessionError::StatusInFlight)
    ));
    assert_eq!(hub.last_event_seq(), seq);
    // Halt found is one state change
    let found = hub.finish_status(session, &status, Ok(Some(halted(StopReason::Breakpoint))));
    assert_eq!(found, Ok(None));
    assert_eq!(hub.last_event_seq(), seq + 1);
    assert_eq!(execution_now(&hub, session), halted(StopReason::Breakpoint));
    // Next status on same halt reads cleared reason (first kept, no event)
    // Refusal changes nothing either
    for reported in [Ok(Some(halted(StopReason::Unknown))), Ok(None)] {
        let status = hub.begin_status(session, &owner).unwrap().unwrap();
        assert_eq!(hub.finish_status(session, &status, reported), Ok(None));
        assert_eq!(hub.last_event_seq(), seq + 1);
        assert_eq!(execution_now(&hub, session), halted(StopReason::Breakpoint));
    }
    // Refused try took no id
    let next = hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap();
    assert_eq!(next.operation_id, first_id + 1);
}

// Status exchange holds worker slot (queued command waits for finish)
#[test]
fn a_queued_command_does_not_start_while_a_status_exchange_holds_the_slot() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let status = hub.begin_status(session, &owner).unwrap().unwrap();
    let operation_id = hub
        .queue_operation(
            session,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
    let seq = hub.last_event_seq();
    assert!(matches!(
        hub.start_next(session),
        Err(SessionError::StatusInFlight)
    ));
    assert_eq!(hub.last_event_seq(), seq);
    assert_eq!(hub.finish_status(session, &status, Ok(None)), Ok(None));
    let started = hub.start_next(session).unwrap().unwrap();
    assert_eq!(started.operation_id, operation_id);
}

#[test]
fn a_waiting_command_is_not_overtaken_and_each_waiter_clears_only_its_own_count() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let taker = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let status = hub.begin_status(session, &owner).unwrap().unwrap();
    // Owner command waits (after takeover new holder waits too)
    hub.set_command_waiting(session, true).unwrap();
    hub.force_control(session, &taker, Some("bench reset".into()))
        .unwrap();
    hub.set_command_waiting(session, true).unwrap();
    assert_eq!(hub.finish_status(session, &status, Ok(None)), Ok(None));
    // Free slot, but waiting command comes before new status
    assert!(hub.begin_status(session, &taker).unwrap().is_none());
    hub.set_command_waiting(session, false).unwrap();
    assert!(hub.begin_status(session, &taker).unwrap().is_none());
    let halt = WorkerCommand::Halt { timeout_ms: 1000 };
    let pending = hub
        .begin_command(session, &taker, Method::DebugHalt, &halt)
        .unwrap();
    hub.set_command_waiting(session, false).unwrap();
    hub.complete_command(
        session,
        pending,
        CommandOutcome::Refused(WorkerError::Typed {
            code: WorkerErrorCode::CoreNotHalted,
            message: String::new(),
            target_state_uncertain: false.into(),
            flash_unchanged: false,
            verify_effect: None,
        }),
    )
    .unwrap();
    // Clear with no waiter stays at zero
    hub.set_command_waiting(session, false).unwrap();
    assert!(hub.begin_status(session, &taker).unwrap().is_some());
}

#[test]
fn the_hub_poll_claims_only_a_running_session_with_a_free_slot_and_needs_no_lease() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    assert_eq!(execution_now(&hub, session), CoreExecution::Running);
    // Uncontrolled session still polled (poll finding nothing emits nothing)
    hub.release_control(session, &owner).unwrap();
    let seq = hub.last_event_seq();
    let poll = hub.begin_poll(session).unwrap().unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    let found = hub.finish_status(session, &poll, Ok(Some(CoreExecution::Running)));
    assert_eq!(found, Ok(None));
    assert_eq!(hub.last_event_seq(), seq);
    // Command in flight or waiting keeps poll out
    hub.acquire_control(session, &owner).unwrap();
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let first = hub
        .begin_command(session, &owner, Method::DebugReadMemory, &read)
        .unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    let first_id = first.operation_id;
    hub.complete_command(session, first, CommandOutcome::Succeeded(None))
        .unwrap();
    hub.set_command_waiting(session, true).unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.set_command_waiting(session, false).unwrap();
    // Halt found is one state change (halted, no interval set, not polled)
    let seq = hub.last_event_seq();
    let poll = hub.begin_poll(session).unwrap().unwrap();
    let found = hub.finish_status(session, &poll, Ok(Some(halted(StopReason::Breakpoint))));
    assert_eq!(found, Ok(None));
    assert_eq!(hub.last_event_seq(), seq + 1);
    assert!(hub.begin_poll(session).unwrap().is_none());
    // Run resumes polling (polls took no operation id)
    let run = hub
        .begin_command(session, &owner, Method::DebugRun, &WorkerCommand::Run)
        .unwrap();
    assert_eq!(run.operation_id, first_id + 1);
    hub.complete_command(
        session,
        run,
        CommandOutcome::Succeeded(Some(CoreExecution::Running)),
    )
    .unwrap();
    let poll = hub.begin_poll(session).unwrap().unwrap();
    assert_eq!(hub.finish_status(session, &poll, Ok(None)), Ok(None));
    // Detached session not polled
    hub.workers.script().set_status(Ok(WorkerReply::Ack {
        stop_reason: None,
        watchpoints: Vec::new(),
        semihosting: None,
    }));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert!(hub.begin_poll(session).unwrap().is_none());
}

// Observer read is an operation named with observer label
// Every other observer command refused before queue
#[test]
fn an_observer_reads_with_its_origin_and_is_refused_everything_else() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    hub.set_label(observer.connection_id(), "watcher");
    let session = attached_session(&mut hub, &owner);
    let reads = [
        (
            Method::DebugReadMemory,
            WorkerCommand::ReadMemory {
                address: 0x2000_0000,
                length: 4,
                access_width: None,
            },
        ),
        (
            Method::DebugReadRegister,
            WorkerCommand::ReadRegister { name: "pc".into() },
        ),
        (Method::DebugListRegisters, WorkerCommand::ListRegisters),
    ];
    for (kind, command) in &reads {
        let pending = hub
            .begin_command(session, &observer, *kind, command)
            .unwrap();
        let issued = hub.events.iter().rev().find_map(|event| match &event.kind {
            SessionEventKind::OperationIssued {
                operation_id,
                origin,
                ..
            } if *operation_id == pending.operation_id => Some(origin.clone()),
            _ => None,
        });
        assert_eq!(
            issued,
            Some(Some(hub.client_ref(observer.connection_id()))),
            "{kind:?}"
        );
        hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
            .unwrap();
    }
    let refused = [
        (
            Method::DebugWriteMemory,
            WorkerCommand::WriteMemory {
                address: 0x2000_0000,
                data: vec![0],
                access_width: None,
            },
        ),
        (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 }),
        (Method::DebugRun, WorkerCommand::Run),
    ];
    let seq = hub.last_event_seq();
    for (kind, command) in &refused {
        assert!(
            matches!(
                hub.begin_command(session, &observer, *kind, command),
                Err(SessionError::ObserverMutation(_))
            ),
            "{kind:?}"
        );
    }
    assert_eq!(hub.last_event_seq(), seq + 3);
}

// Stored events after seq, oldest first
fn kinds_after(hub: &SessionHub<ScriptedWorker>, seq: u64) -> Vec<SessionEventKind> {
    hub.events
        .iter()
        .filter(|event| event.event_seq > seq)
        .map(|event| event.kind.clone())
        .collect()
}

// Holder named by key refusal
fn refused_holder(refusal: Result<impl std::fmt::Debug, SessionError>) -> ControlHolder {
    match refusal {
        Err(SessionError::ObserverMutation(holder)) => holder,
        other => panic!("not a key refusal: {other:?}"),
    }
}

// Command without key: one refused event, no operation id drawn
// Free session: same command runs unrefused on one-shot key
#[test]
fn a_command_without_the_key_is_one_refused_event_and_draws_no_operation_id() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    hub.set_label(other.connection_id(), "other");
    let session = attached_session(&mut hub, &owner);
    let halt = command_policy(&WorkerCommand::Halt { timeout_ms: 100 });
    let next = hub.next_operation_id;
    let seq = hub.last_event_seq();
    let holder = refused_holder(hub.queue_operation(session, &other, Method::DebugHalt, halt));
    assert_eq!(holder.owner, hub.client_ref(owner.connection_id()));
    assert_eq!(
        kinds_after(&hub, seq),
        vec![SessionEventKind::OperationRefused {
            kind: Method::DebugHalt,
            origin: Some(hub.client_ref(other.connection_id())),
            holder: Some(holder),
        }]
    );
    assert_eq!(
        hub.queue_operation(session, &owner, Method::DebugHalt, halt),
        Ok(next)
    );

    hub.release_control(session, &owner).unwrap();
    let next = hub.next_operation_id;
    let seq = hub.last_event_seq();
    assert_eq!(
        hub.queue_operation(session, &other, Method::DebugHalt, halt),
        Ok(next)
    );
    assert!(
        !kinds_after(&hub, seq)
            .iter()
            .any(|kind| matches!(kind, SessionEventKind::OperationRefused { .. }))
    );
}

// Breakpoint set without key refused at breakpoint check
// One refused event, nothing reaches worker
#[test]
fn a_set_breakpoint_without_the_key_is_one_refused_event() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let commands = hub.workers.script().commands().len();
    let next = hub.next_operation_id;
    let seq = hub.last_event_seq();
    let breakpoint = WorkerCommand::BreakpointSet {
        address: 0x10,
        kind: BreakpointKind::Hardware,
    };
    let holder =
        refused_holder(hub.begin_command(session, &other, Method::DebugSetBreakpoint, &breakpoint));
    assert_eq!(holder.owner, hub.client_ref(owner.connection_id()));
    assert_eq!(
        kinds_after(&hub, seq),
        vec![SessionEventKind::OperationRefused {
            kind: Method::DebugSetBreakpoint,
            origin: Some(hub.client_ref(other.connection_id())),
            holder: Some(holder),
        }]
    );
    assert_eq!(hub.next_operation_id, next);
    assert_eq!(hub.workers.script().commands().len(), commands);
}

// Breakpoint past unit count or clear of unset address without key:
// lease refusal (one refused event), not breakpoint refusal
#[test]
fn a_breakpoint_refusal_without_the_key_is_the_lease_refusal() {
    // OtherFacts attaches report two comparators
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    hub.workers.script().set_attach(ScriptedAttach::OtherFacts);
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let set = |address| WorkerCommand::BreakpointSet {
        address,
        kind: BreakpointKind::Hardware,
    };
    for address in [0x10, 0x20] {
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            set(address),
        )
        .unwrap();
    }
    let commands = hub.workers.script().commands().len();
    for (method, command) in [
        (Method::DebugSetBreakpoint, set(0x30)),
        (
            Method::DebugClearBreakpoint,
            WorkerCommand::BreakpointClear { address: 0x40 },
        ),
    ] {
        let seq = hub.last_event_seq();
        let holder = refused_holder(hub.begin_command(session, &other, method, &command));
        assert_eq!(holder.owner, hub.client_ref(owner.connection_id()));
        assert_eq!(
            kinds_after(&hub, seq),
            vec![SessionEventKind::OperationRefused {
                kind: method,
                origin: Some(hub.client_ref(other.connection_id())),
                holder: Some(holder),
            }]
        );
    }
    assert_eq!(hub.workers.script().commands().len(), commands);
    assert_eq!(hub.breakpoints(session).unwrap(), vec![0x10, 0x20]);
}

// Close of non-Connected session without key: one refused event
// Kind session.detach, session stays
#[test]
fn a_close_without_the_key_is_one_refused_event() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.runtime_mut(session).unwrap().phase = SessionPhase::Recovering;
    let next = hub.next_operation_id;
    let seq = hub.last_event_seq();
    let holder = refused_holder(hub.close_without_worker(session, &other));
    assert_eq!(holder.owner, hub.client_ref(owner.connection_id()));
    assert_eq!(
        kinds_after(&hub, seq),
        vec![SessionEventKind::OperationRefused {
            kind: Method::SessionDetach,
            origin: Some(hub.client_ref(other.connection_id())),
            holder: Some(holder),
        }]
    );
    assert_eq!(hub.next_operation_id, next);
    assert_eq!(hub.snapshots().len(), 1);
}

// Non-key refusals record nothing
// Cases: erase without token, holder write to Detached session
#[test]
fn refusals_other_than_the_key_record_no_event() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let seq = hub.last_event_seq();
    assert_eq!(
        hub.begin_command(session, &owner, Method::FlashErase, &main_erase())
            .err(),
        Some(SessionError::MutationRefused(
            MutationRefusal::EraseTokenMismatch
        ))
    );
    assert_eq!(hub.last_event_seq(), seq);

    hub.workers.script().set_start_fails(true);
    assert!(test_driver::handle_loss(&mut hub, session, HubLoss::ProbeDisconnected).is_err());
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    hub.acquire_control(session, &owner).unwrap();
    let next = hub.next_operation_id;
    let seq = hub.last_event_seq();
    let write = WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![0],
        access_width: None,
    };
    assert_eq!(
        hub.begin_command(session, &owner, Method::DebugWriteMemory, &write)
            .err(),
        Some(SessionError::SessionDetached {
            under_reset_hint: false,
        })
    );
    assert_eq!(hub.last_event_seq(), seq);
    assert_eq!(hub.next_operation_id, next);
}

// Every stored event carries opi-hub wall clock at store time
// Bounds only (no gap between events assumed)
#[test]
fn every_stored_event_carries_the_time_it_was_stored() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let before = crate::unix_time_ms();
    let session = attached_session(&mut hub, &owner);
    let generation = hub.generation(session).unwrap();
    let origin = Some(hub.client_ref(owner.connection_id()));
    let status = Box::new(hub.snapshots()[0].status());
    for kind in [
        SessionEventKind::StateChanged { status },
        SessionEventKind::OperationIssued {
            operation_id: 90,
            kind: Method::DebugHalt,
            origin: origin.clone(),
            summary: None,
        },
        SessionEventKind::OperationResult {
            operation_id: 90,
            kind: Method::DebugHalt,
            origin: origin.clone(),
            refusal: None,
            error: None,
            summary: None,
            duration_ms: None,
        },
        SessionEventKind::OperationCancelled {
            operation_id: 91,
            kind: Method::DebugRun,
            origin: origin.clone(),
            duration_ms: None,
            stop: None,
        },
        SessionEventKind::OperationRefused {
            kind: Method::DebugRun,
            origin,
            holder: None,
        },
        SessionEventKind::Recovery {
            cause: HubLoss::WorkerCrashed,
        },
        SessionEventKind::FlashProgress {
            operation_id: 92,
            stage: opi_protocol::FlashProgressStage::Erase,
            bytes_done: 0,
            total_bytes: 4,
        },
    ] {
        hub.record(session, generation, kind);
    }
    let after = crate::unix_time_ms();
    let mut kinds = Vec::new();
    for event in &hub.events {
        assert!(
            (before..=after).contains(&event.time_ms),
            "{} not in [{before}, {after}]: {:?}",
            event.time_ms,
            event.kind
        );
        let kind = std::mem::discriminant(&event.kind);
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    // Attach stored control change
    assert_eq!(kinds.len(), 8, "{:?}", hub.events);
}

// Observer read needs free slot and no due poll, controller just waits
// A poll meeting one turns due and claims slot before next read
#[test]
fn observer_reads_never_overtake_the_controller_or_the_poll() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let begin_read = |hub: &mut SessionHub<_>| {
        hub.begin_command(session, &observer, Method::DebugReadMemory, &read)
    };
    let first = begin_read(&mut hub).unwrap();
    assert!(matches!(
        hub.begin_command(session, &owner, Method::DebugHalt, &halt),
        Err(SessionError::ObserverReadInFlight)
    ));
    assert!(matches!(
        begin_read(&mut hub),
        Err(SessionError::OperationInFlight)
    ));
    // Poll finds read in flight and is due (observer reads wait for poll)
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.complete_command(session, first, CommandOutcome::Succeeded(None))
        .unwrap();
    assert!(matches!(
        begin_read(&mut hub),
        Err(SessionError::StatusInFlight)
    ));
    let poll = hub.begin_poll(session).unwrap().unwrap();
    assert!(matches!(
        begin_read(&mut hub),
        Err(SessionError::StatusInFlight)
    ));
    hub.finish_status(session, &poll, Ok(None)).unwrap();
    let second = begin_read(&mut hub).unwrap();
    hub.complete_command(session, second, CommandOutcome::Succeeded(None))
        .unwrap();
    // Waiting controller command keeps observer reads out
    hub.set_command_waiting(session, true).unwrap();
    assert!(matches!(
        begin_read(&mut hub),
        Err(SessionError::OperationInFlight)
    ));
    hub.set_command_waiting(session, false).unwrap();
    let third = begin_read(&mut hub).unwrap();
    hub.complete_command(session, third, CommandOutcome::Succeeded(None))
        .unwrap();
    // Controller reads never wait for each other
    let own = hub
        .begin_command(session, &owner, Method::DebugReadMemory, &read)
        .unwrap();
    assert!(matches!(
        hub.begin_command(session, &owner, Method::DebugHalt, &halt),
        Err(SessionError::OperationInFlight)
    ));
    hub.complete_command(session, own, CommandOutcome::Succeeded(None))
        .unwrap();
}

// Observer read waits for a due poll at most the status deadline,
// then is refused (a poll that never claims the slot never holds it)
#[test]
fn an_observer_read_behind_a_due_poll_that_never_comes_is_refused_at_the_status_deadline() {
    const STATUS_WAIT: Duration = Duration::from_millis(50);
    // Far above the wait: an endless wait fails here, not hangs
    const ROW_BOUND: Duration = Duration::from_secs(10);
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = STATUS_WAIT;
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    // Poll meets the read in flight and is due, it never comes back
    let pending = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
        .unwrap();
    let (done, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let result = test_driver::execute_command(
            &mut hub,
            session,
            &observer,
            Method::DebugReadMemory,
            read,
        );
        let _ = done.send((result.map(|(id, _)| id), started.elapsed()));
    });
    let (result, waited) = outcome
        .recv_timeout(ROW_BOUND)
        .expect("observer read still waiting long after the status deadline");
    assert!(
        matches!(result, Err(SessionError::StatusInFlight)),
        "{result:?}"
    );
    assert!(waited >= STATUS_WAIT, "{waited:?}");
}

// Due poll stands only while poll still claims session
// Halt or rebuild after marking never leaves observer reads waiting
#[test]
fn a_due_poll_never_outlives_the_poll_it_stands_for() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let mark_due = |hub: &mut SessionHub<_>| {
        let pending = hub
            .begin_command(session, &observer, Method::DebugReadMemory, &read)
            .unwrap();
        assert!(hub.begin_poll(session).unwrap().is_none());
        hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
            .unwrap();
    };
    mark_due(&mut hub);
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let halting = hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap();
    let halted = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    hub.complete_command(session, halting, CommandOutcome::Succeeded(Some(halted)))
        .unwrap();
    let on_halted = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    hub.complete_command(session, on_halted, CommandOutcome::Succeeded(None))
        .unwrap();
    let running = hub
        .begin_command(session, &owner, Method::DebugRun, &WorkerCommand::Run)
        .unwrap();
    hub.complete_command(
        session,
        running,
        CommandOutcome::Succeeded(Some(CoreExecution::Running)),
    )
    .unwrap();
    let poll = hub.begin_poll(session).unwrap().unwrap();
    hub.finish_status(session, &poll, Ok(None)).unwrap();
    mark_due(&mut hub);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(execution_now(&hub, session), CoreExecution::Running);
    let rebuilt = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    hub.complete_command(session, rebuilt, CommandOutcome::Succeeded(None))
        .unwrap();
}

// Poll lockup: one state change, repeat none, locked core still polled
// Outside reset is one change back to running, halt stops polling
#[test]
fn the_hub_poll_reports_a_lockup_once_and_keeps_polling_a_locked_core() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    assert_eq!(execution_now(&hub, session), CoreExecution::Running);
    let report = |hub: &mut SessionHub<_>, reported| {
        let seq = hub.last_event_seq();
        let poll = hub.begin_poll(session).unwrap().unwrap();
        assert_eq!(
            hub.finish_status(session, &poll, Ok(Some(reported))),
            Ok(None)
        );
        assert_eq!(execution_now(hub, session), reported);
        hub.last_event_seq() - seq
    };
    assert_eq!(report(&mut hub, CoreExecution::LockedUp), 1);
    assert_eq!(report(&mut hub, CoreExecution::LockedUp), 0);
    assert_eq!(report(&mut hub, CoreExecution::Running), 1);
    assert_eq!(report(&mut hub, CoreExecution::LockedUp), 1);
    let halt = WorkerCommand::Halt { timeout_ms: 1000 };
    let pending = hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap();
    let halted = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    hub.complete_command(session, pending, CommandOutcome::Succeeded(Some(halted)))
        .unwrap();
    assert_eq!(execution_now(&hub, session), halted);
    assert!(hub.begin_poll(session).unwrap().is_none());
}

#[test]
fn a_status_request_finds_a_halt_or_recovers_a_lost_worker_with_nothing_cancelled() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    assert_eq!(
        execution_now(&hub, session),
        CoreExecution::Halted {
            stop_reason: StopReason::Breakpoint
        }
    );
    // Observer request sends nothing
    let sent = hub.workers.script().commands().len();
    test_driver::refresh_status(&mut hub, session, &ConnectionCredential::issue()).unwrap();
    assert_eq!(hub.workers.script().commands().len(), sent);
    // Lost worker takes loss path (nothing queued, nothing cancelled)
    let seq = hub.last_event_seq();
    hub.workers.script().set_status(Err(WorkerError::Crashed));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    let kinds = hub
        .events
        .iter()
        .filter(|event| event.event_seq > seq)
        .map(|event| event.kind.clone())
        .collect::<Vec<_>>();
    assert!(kinds.contains(&SessionEventKind::Recovery {
        cause: HubLoss::WorkerCrashed
    }));
    assert!(
        !kinds
            .iter()
            .any(|kind| matches!(kind, SessionEventKind::OperationCancelled { .. }))
    );
}

// Stale status answer: report dropped, no second recovery, slot freed
// Live differing report is one state change, live loss handed back
#[test]
fn a_status_answer_from_a_replaced_worker_is_dropped_and_still_frees_the_slot() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    for stale in [
        Ok(Some(halted(StopReason::Breakpoint))),
        Err(WorkerError::Crashed),
    ] {
        let label = format!("{stale:?}");
        let pending = hub.begin_status(session, &owner).unwrap().unwrap();
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(state_of(&hub, session), SessionState::Connected, "{label}");
        hub.acquire_control(session, &owner).unwrap();
        let seq = hub.last_event_seq();
        let starts = hub.workers.starts();
        let before = execution_now(&hub, session);
        assert_eq!(
            hub.finish_status(session, &pending, stale),
            Ok(None),
            "{label}"
        );
        assert_eq!(hub.last_event_seq(), seq, "{label}");
        assert_eq!(hub.workers.starts(), starts, "{label}");
        assert_eq!(execution_now(&hub, session), before, "{label}");
        let next = hub.begin_status(session, &owner).unwrap();
        let next = next.unwrap_or_else(|| panic!("{label}: the slot stayed claimed"));
        assert_eq!(hub.finish_status(session, &next, Ok(None)), Ok(None));
    }
    assert_eq!(execution_now(&hub, session), CoreExecution::Running);
    let seq = hub.last_event_seq();
    let pending = hub.begin_status(session, &owner).unwrap().unwrap();
    let found = hub.finish_status(session, &pending, Ok(Some(halted(StopReason::Step))));
    assert_eq!(found, Ok(None));
    assert_eq!(execution_now(&hub, session), halted(StopReason::Step));
    assert_eq!(hub.last_event_seq(), seq + 1);
    let pending = hub.begin_status(session, &owner).unwrap().unwrap();
    let resumed = hub.finish_status(session, &pending, Ok(Some(CoreExecution::Running)));
    assert_eq!(resumed, Ok(None));
    assert_eq!(execution_now(&hub, session), CoreExecution::Running);
    assert_eq!(hub.last_event_seq(), seq + 2);
    let pending = hub.begin_status(session, &owner).unwrap().unwrap();
    let lost = hub.finish_status(session, &pending, Err(WorkerError::Crashed));
    assert_eq!(lost, Ok(Some(HubLoss::WorkerCrashed)));
    assert_eq!(hub.last_event_seq(), seq + 2);
    assert!(hub.begin_status(session, &owner).unwrap().is_some());
}

// On-demand status refusal: no change, no event, no restart
// Malformed reply is loss: ends detached, never halted, then not asked
#[test]
fn an_on_demand_status_refusal_changes_nothing_and_a_malformed_one_never_invents_a_halt() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut subscription) = hub.subscribe(&owner);
    let before = execution_now(&hub, session);
    hub.workers.script().set_status(Err(WorkerError::Typed {
        code: WorkerErrorCode::ReadFailed,
        message: "scripted".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }));
    let seq = hub.last_event_seq();
    let starts = hub.workers.starts();
    let sent = hub.workers.script().commands().len();
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    let asked = hub.workers.script().commands()[sent..].to_vec();
    assert!(
        matches!(asked.as_slice(), [WorkerCommand::Status]),
        "{asked:?}"
    );
    assert_eq!(hub.last_event_seq(), seq);
    assert_eq!(hub.workers.starts(), starts);
    assert_eq!(execution_now(&hub, session), before);
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    hub.workers.script().set_status(Ok(WorkerReply::Ack {
        stop_reason: None,
        watchpoints: Vec::new(),
        semihosting: None,
    }));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert_eq!(hub.workers.starts(), starts + 1);
    let events = hub.poll(&mut subscription).unwrap();
    assert!(
        events
            .iter()
            .any(|event| matches!(event.kind, SessionEventKind::Recovery { .. })),
        "{events:?}"
    );
    assert!(
        !events.iter().any(|event| matches!(
            stored_status(event),
            Some(SessionStatus {
                execution: CoreExecution::Halted { .. },
                ..
            })
        ) || matches!(
            event.kind,
            SessionEventKind::OperationCancelled { .. }
        )),
        "{events:?}"
    );
    let _ = hub.acquire_control(session, &owner);
    let sent = hub.workers.script().commands().len();
    assert!(hub.begin_status(session, &owner).unwrap().is_none());
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    assert_eq!(hub.workers.script().commands().len(), sent);
}

#[test]
fn a_rebuild_reports_the_replacement_status_or_detaches_when_it_is_lost() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut subscription) = hub.subscribe(&owner);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::UserHalt),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let snapshot = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap();
    assert_eq!(snapshot.state, SessionState::Connected);
    assert_eq!(
        snapshot.execution,
        CoreExecution::Halted {
            stop_reason: StopReason::UserHalt
        }
    );
    // One state event ends rebuild (already carries status)
    let events = hub.poll(&mut subscription).unwrap();
    let last = stored_status(events.last().unwrap()).unwrap();
    assert_eq!(last.state, SessionState::Connected);
    assert_eq!(last.execution, snapshot.execution);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(
                stored_status(event),
                Some(status) if status.state == SessionState::Connected
            ))
            .count(),
        1
    );
    // Status losing replacement detaches (no second rebuild)
    hub.workers.script().set_status(Err(WorkerError::Crashed));
    let starts = hub.workers.starts();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert_eq!(
        hub.detach_reason(session).unwrap(),
        Some(ReattachFailure::WorkerFailed {
            error: WorkerError::Crashed.to_string()
        })
    );
    assert_eq!(hub.workers.starts(), starts + 1);
}

const ALL_STOP_REASONS: [StopReason; 7] = [
    StopReason::UserHalt,
    StopReason::Breakpoint,
    StopReason::Watchpoint,
    StopReason::Fault,
    StopReason::Reset,
    StopReason::Step,
    StopReason::Unknown,
];

fn execution_of_session(hub: &SessionHub<ScriptedWorker>, session: SessionId) -> CoreExecution {
    hub.snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap()
        .execution
}

// Staying halted keeps first reason, every other report wins
// Every status reply maps to execution, other reply malformed
#[test]
fn every_status_merge_keeps_the_first_halt_reason_and_takes_any_other_report() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let running = CoreExecution::Running;
    assert_eq!(running.after_status(running), running);
    for first in ALL_STOP_REASONS {
        assert_eq!(running.after_status(halted(first)), halted(first));
        assert_eq!(halted(first).after_status(running), running);
        for later in ALL_STOP_REASONS {
            assert_eq!(
                halted(first).after_status(halted(later)),
                halted(first),
                "{first:?} then {later:?}"
            );
        }
        assert_eq!(
            status_of(Ok(WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: Some(first),
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            })),
            Ok(Some(halted(first)))
        );
    }
    // Running report with stray reason is still running
    assert_eq!(
        status_of(Ok(WorkerReply::Status {
            run_state: WorkerRunState::Running,
            stop_reason: Some(StopReason::Breakpoint),
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        })),
        Ok(Some(running))
    );
    for other in [
        WorkerReply::Ack {
            stop_reason: Some(StopReason::UserHalt),
            watchpoints: Vec::new(),
            semihosting: None,
        },
        WorkerReply::Detached {
            initial_state: opi_protocol::DetachState::Halted,
            resulting_state: opi_protocol::DetachState::Unknown,
            reason: Some(opi_protocol::WorkerDetachReason::ReleaseNotObserved),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
        },
        WorkerReply::Memory {
            address: 0x2000_0000,
            data: vec![0; 4],
        },
    ] {
        assert!(
            matches!(status_of(Ok(other.clone())), Err(WorkerError::Malformed(_))),
            "{other:?}"
        );
    }
}

// Under reset: halted report keeps reset, hot attach takes any reason
// Status loss fails attach and frees probe for next attach
#[test]
fn an_attach_status_maps_every_report_and_a_lost_one_frees_the_probe() {
    let under_reset = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    let owner = ConnectionCredential::issue();
    let attach_with = |command: WorkerCommand, status: Result<WorkerReply, WorkerError>| {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.workers.script().set_status(status);
        let attached = test_driver::attach_target(&mut hub, "a", &owner, command);
        (hub, attached)
    };
    let status = |run_state, stop_reason| {
        Ok(WorkerReply::Status {
            run_state,
            stop_reason,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        })
    };
    let (hub, session) = attach_with(under_reset.clone(), status(WorkerRunState::Running, None));
    assert_eq!(
        execution_of_session(&hub, session.unwrap()),
        CoreExecution::Running
    );
    for reason in ALL_STOP_REASONS {
        let (hub, session) = attach_with(
            under_reset.clone(),
            status(WorkerRunState::Halted, Some(reason)),
        );
        assert_eq!(
            execution_of_session(&hub, session.unwrap()),
            CoreExecution::Halted {
                stop_reason: StopReason::Reset
            },
            "{reason:?}"
        );
        let (hub, session) = attach_with(
            attach_command(),
            status(WorkerRunState::Halted, Some(reason)),
        );
        assert_eq!(
            execution_of_session(&hub, session.unwrap()),
            CoreExecution::Halted {
                stop_reason: reason
            },
            "{reason:?}"
        );
        assert_eq!(hub.last_event_seq(), 1, "{reason:?}");
    }
    for lost in [
        Ok(WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }),
        Err(WorkerError::Typed {
            code: WorkerErrorCode::CoreStateUnknown,
            message: "scripted".into(),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            flash_unchanged: false,
            verify_effect: None,
        }),
        Err(WorkerError::Timeout),
    ] {
        let (mut hub, attached) = attach_with(attach_command(), lost.clone());
        assert!(
            matches!(attached, Err(SessionError::Worker(_))),
            "{lost:?}: {attached:?}"
        );
        assert!(hub.snapshots().is_empty(), "{lost:?}");
        assert!(hub.coordinator.check_free("a").is_ok(), "{lost:?}");
        hub.workers
            .script()
            .set_status(status(WorkerRunState::Running, None));
        let session = test_driver::attach_target(&mut hub, "a", &owner, attach_command()).unwrap();
        assert_eq!(execution_of_session(&hub, session), CoreExecution::Running);
    }
}

// Rebuild status: refusal leaves hot attach unknown, halt takes reason
// Malformed or uncertain detaches once, no second rebuild
#[test]
fn a_rebuild_status_never_invents_a_halt_and_a_bad_one_detaches_once() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut subscription) = hub.subscribe(&owner);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugHalt,
        WorkerCommand::Halt { timeout_ms: 100 },
    )
    .unwrap();
    assert_eq!(
        execution_of_session(&hub, session),
        CoreExecution::Halted {
            stop_reason: StopReason::UserHalt
        }
    );
    hub.poll(&mut subscription).unwrap();
    let rebuilds: [(Result<WorkerReply, WorkerError>, CoreExecution); 4] = [
        (
            Err(WorkerError::Typed {
                code: WorkerErrorCode::CoreStateUnknown,
                message: "scripted".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            }),
            CoreExecution::Unknown,
        ),
        (
            Ok(WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: Some(StopReason::Fault),
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            }),
            CoreExecution::Halted {
                stop_reason: StopReason::Fault,
            },
        ),
        (
            Ok(WorkerReply::Status {
                run_state: WorkerRunState::Running,
                stop_reason: None,
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            }),
            CoreExecution::Running,
        ),
        (
            Ok(WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: None,
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            }),
            CoreExecution::Halted {
                stop_reason: StopReason::Unknown,
            },
        ),
    ];
    for (status, expected) in rebuilds {
        let label = format!("{status:?}");
        hub.workers.script().set_status(status);
        let before = hub.workers.script().commands().len();
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(state_of(&hub, session), SessionState::Connected, "{label}");
        assert_eq!(execution_of_session(&hub, session), expected, "{label}");
        let sent = hub.workers.script().commands()[before..].to_vec();
        assert!(
            matches!(
                sent.as_slice(),
                [WorkerCommand::Attach { .. }, WorkerCommand::Status]
            ),
            "{label}: {sent:?}"
        );
        let events = hub.poll(&mut subscription).unwrap();
        assert!(
            !events.iter().any(|event| matches!(
                event.kind,
                SessionEventKind::OperationIssued { .. }
                    | SessionEventKind::OperationResult { .. }
                    | SessionEventKind::OperationCancelled { .. }
            )),
            "{label}: {events:?}"
        );
        let last = stored_status(events.last().unwrap()).expect(&label);
        assert_eq!(last.state, SessionState::Connected, "{label}");
        assert_eq!(last.execution, expected, "{label}");
    }
    a_bad_rebuild_status_detaches_once(&owner);
}

// Malformed or uncertain half of test above
fn a_bad_rebuild_status_detaches_once(owner: &ConnectionCredential) {
    for (index, lost) in [
        Ok(WorkerReply::Ack {
            stop_reason: None,
            watchpoints: Vec::new(),
            semihosting: None,
        }),
        Err(WorkerError::Typed {
            code: WorkerErrorCode::CoreStateUnknown,
            message: "scripted".into(),
            target_state_uncertain: TargetStateKnowledge::Uncertain,
            flash_unchanged: false,
            verify_effect: None,
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = attached_session(&mut hub, owner);
        hub.workers.script().set_status(lost.clone());
        let starts = hub.workers.starts();
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(state_of(&hub, session), SessionState::Detached, "{index}");
        assert!(
            matches!(
                hub.detach_reason(session).unwrap(),
                Some(ReattachFailure::WorkerFailed { .. })
            ),
            "{lost:?}"
        );
        assert_eq!(hub.workers.starts(), starts + 1, "{lost:?}");
    }
}

#[test]
fn execution_is_derived_from_command_outcomes_and_reported_once_per_change() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut subscription) = hub.subscribe(&owner);
    let execution = |hub: &SessionHub<_>| {
        hub.snapshots()
            .into_iter()
            .find(|snapshot| snapshot.session_id == session)
            .unwrap()
            .execution
    };
    // Test attach is hot attach (core runs)
    assert_eq!(execution(&hub), CoreExecution::Running);
    let run = || (Method::DebugRun, WorkerCommand::Run);
    let step = || (Method::DebugStep, WorkerCommand::Step);
    let reset = || (Method::DebugReset, WorkerCommand::Reset);
    let halt = || (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 });
    let reset_halt = || {
        (
            Method::DebugResetHalt,
            WorkerCommand::ResetHalt { timeout_ms: 100 },
        )
    };
    let write = || {
        (
            Method::DebugWriteRegister,
            WorkerCommand::WriteRegister {
                name: "r0".into(),
                value: 0,
            },
        )
    };
    for ((method, command), expected, changed) in [
        (run(), CoreExecution::Running, false),
        (
            halt(),
            CoreExecution::Halted {
                stop_reason: StopReason::UserHalt,
            },
            true,
        ),
        (
            halt(),
            CoreExecution::Halted {
                stop_reason: StopReason::UserHalt,
            },
            false,
        ),
        (
            write(),
            CoreExecution::Halted {
                stop_reason: StopReason::UserHalt,
            },
            false,
        ),
        (
            step(),
            CoreExecution::Halted {
                stop_reason: StopReason::Step,
            },
            true,
        ),
        (reset(), CoreExecution::Running, true),
        (
            reset_halt(),
            CoreExecution::Halted {
                stop_reason: StopReason::Reset,
            },
            true,
        ),
        (run(), CoreExecution::Running, true),
    ] {
        test_driver::execute_command(&mut hub, session, &owner, method, command.clone()).unwrap();
        assert_eq!(execution(&hub), expected, "{command:?}");
        let kinds: Vec<_> = hub
            .poll(&mut subscription)
            .unwrap()
            .into_iter()
            .map(kind_and_execution)
            .collect();
        let state_changes: Vec<_> = kinds
            .iter()
            .filter(|(kind, _)| matches!(kind, SessionEventKind::StateChanged { .. }))
            .collect();
        if changed {
            // Exactly one state event after result (snapshot has new execution)
            assert_eq!(state_changes.len(), 1, "{command:?}: {kinds:?}");
            assert!(
                matches!(
                    kinds.last(),
                    Some((SessionEventKind::StateChanged { .. }, execution)) if *execution == Some(expected)
                ),
                "{command:?}: {kinds:?}"
            );
        } else {
            assert!(state_changes.is_empty(), "{command:?}: {kinds:?}");
        }
    }
    // Rebuild repeats hot attach (core runs again)
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(execution(&hub), CoreExecution::Running);
}

// Each effect against Ack with or without reason and any other reply,
// whether it reads status after, for each known and reported pair
#[test]
fn every_effect_reply_and_execution_pair_keeps_its_answer() {
    use ExecutionEffect::{Halts, None as NoEffect, Read, Resets, Resumes};
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let ack_step = WorkerReply::Ack {
        stop_reason: Some(StopReason::Step),
        watchpoints: Vec::new(),
        semihosting: None,
    };
    let ack = WorkerReply::Ack {
        stop_reason: None,
        watchpoints: Vec::new(),
        semihosting: None,
    };
    let other = WorkerReply::Shutdown;
    let running = Some(CoreExecution::Running);
    let replies = [
        (NoEffect, &ack_step, None),
        (NoEffect, &ack, None),
        (NoEffect, &other, None),
        (Resumes, &ack_step, running),
        (Resumes, &ack, running),
        (Resumes, &other, None),
        (Resets, &ack_step, Some(halted(StopReason::Step))),
        (Resets, &ack, running),
        (Resets, &other, None),
        (Halts, &ack_step, Some(halted(StopReason::Step))),
        (Halts, &ack, Some(halted(StopReason::Unknown))),
        (Halts, &other, None),
        (Read, &ack_step, None),
        (Read, &ack, None),
        (Read, &other, None),
    ];
    for (effect, reply, expected) in replies {
        assert_eq!(
            execution_of(effect, reply),
            expected,
            "{effect:?} {reply:?}"
        );
    }

    for (effect, reads) in [
        (NoEffect, false),
        (Resumes, false),
        (Resets, false),
        (Halts, false),
        (Read, true),
    ] {
        assert_eq!(effect.reads_status(), reads, "{effect:?}");
    }

    let step = halted(StopReason::Step);
    let user = halted(StopReason::UserHalt);
    let (run, lock) = (CoreExecution::Running, CoreExecution::LockedUp);
    let merges = [
        (run, run, run),
        (run, user, user),
        (run, lock, lock),
        (step, run, run),
        (step, user, step),
        (step, lock, lock),
        (lock, run, run),
        (lock, user, user),
        (lock, lock, lock),
    ];
    for (known, reported, expected) in merges {
        assert_eq!(
            known.after_status(reported),
            expected,
            "{known:?} then {reported:?}"
        );
    }
}

// Halt answer against the held state: a new stop shows, an answer that
// cannot name the stop keeps the held reason, which sends no state event
#[test]
fn a_halt_keeps_the_held_reason_unless_its_answer_tells_a_new_stop() {
    use StopReason::{
        Breakpoint, Fault, Reset, SemihostingExit as Exit, Step, Unknown, UserHalt, Watchpoint,
    };
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let halt = (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 });
    let step = (Method::DebugStep, WorkerCommand::Step);
    let rows = [
        // Same stop (a semihosting call reads as a breakpoint)
        (&halt, halted(Breakpoint), Breakpoint, Breakpoint),
        (&halt, halted(Watchpoint), Watchpoint, Watchpoint),
        (&halt, halted(Step), Step, Step),
        (&halt, halted(Exit), Exit, Exit),
        (&halt, halted(UserHalt), UserHalt, UserHalt),
        // Reset catch, then flash routine BKPT
        (&halt, halted(Reset), Fault, Reset),
        (&halt, halted(Reset), Breakpoint, Reset),
        // Ran outside the hub and stopped again
        (&halt, halted(Breakpoint), Watchpoint, Watchpoint),
        (&halt, halted(Breakpoint), Exit, Exit),
        (&halt, halted(Reset), Watchpoint, Watchpoint),
        // Halt request sent to a running core
        (&halt, halted(Breakpoint), UserHalt, UserHalt),
        (&halt, halted(Reset), UserHalt, UserHalt),
        (&halt, halted(Unknown), UserHalt, UserHalt),
        (&halt, CoreExecution::Running, UserHalt, UserHalt),
        (&halt, CoreExecution::LockedUp, UserHalt, UserHalt),
        // Answer names no reason
        (&halt, halted(Breakpoint), Unknown, Breakpoint),
        (&halt, halted(Reset), Unknown, Reset),
        // Worker lost in a flash
        (&halt, halted(Unknown), Breakpoint, Unknown),
        (&halt, halted(Unknown), Watchpoint, Unknown),
        // A step always takes its answer
        (&step, halted(Reset), Breakpoint, Breakpoint),
        (&step, halted(Breakpoint), Step, Step),
    ];
    for ((method, command), held, answered, shown) in rows {
        let row = format!("{method:?} {held:?} {answered:?}");
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        hub.runtime_mut(session).unwrap().execution = held;
        let mut events = recording(&mut hub);
        let pending = hub
            .begin_command(session, &owner, *method, command)
            .unwrap();
        let operation_id = pending.operation_id;
        let outcome = CommandOutcome::Succeeded(Some(halted(answered)));
        let answer = opi_protocol::OperationSummary {
            stop_reason: Some(answered.into()),
            ..opi_protocol::OperationSummary::default()
        };
        hub.complete_command_with(session, pending, outcome, Some(answer), None)
            .unwrap();
        assert_eq!(execution_of_session(&hub, session), halted(shown), "{row}");
        let SessionEventKind::OperationResult {
            summary: Some(summary),
            ..
        } = ending_of(&hub, operation_id)
        else {
            panic!("{row}: no result");
        };
        assert_eq!(summary.stop_reason, Some(shown.into()), "{row}");
        let told = hub.poll(&mut events).unwrap();
        let told: Vec<CoreExecution> = told
            .iter()
            .filter_map(stored_status)
            .map(|status| status.execution)
            .collect();
        let expected = if held == halted(shown) {
            vec![]
        } else {
            vec![halted(shown)]
        };
        assert_eq!(told, expected, "{row}");
    }
}

#[test]
fn breakpoints_are_owned_by_the_session_within_its_comparator_count() {
    // OtherFacts attaches report two comparators (every worker)
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    hub.workers.script().set_attach(ScriptedAttach::OtherFacts);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    // Each command with its method, sent as who
    let set = |address| {
        (
            Method::DebugSetBreakpoint,
            WorkerCommand::BreakpointSet {
                address,
                kind: BreakpointKind::Hardware,
            },
        )
    };
    let clear = |address| {
        (
            Method::DebugClearBreakpoint,
            WorkerCommand::BreakpointClear { address },
        )
    };
    let execute = |hub: &mut TestHub<_, _>, who: &ConnectionCredential, (method, command)| {
        test_driver::execute_command(hub, session, who, method, command)
    };
    let exhausted = Err(SessionError::BreakpointRefused(
        BreakpointRefusal::BreakpointUnitsExhausted { limit: 2 },
    ));
    let not_set = Err(SessionError::BreakpointRefused(
        BreakpointRefusal::BreakpointNotSet,
    ));
    // Nothing owned yet: clear refused before any worker command
    assert_eq!(execute(&mut hub, &owner, clear(0x10)), not_set);
    assert!(execute(&mut hub, &owner, set(0x10)).is_ok());
    assert!(execute(&mut hub, &owner, set(0x20)).is_ok());
    // Same address again is idempotent (not a third comparator)
    assert!(execute(&mut hub, &owner, set(0x10)).is_ok());
    assert_eq!(hub.breakpoints(session).unwrap(), vec![0x10, 0x20]);
    assert_eq!(execute(&mut hub, &owner, set(0x30)), exhausted);
    assert!(execute(&mut hub, &owner, clear(0x10)).is_ok());
    assert!(execute(&mut hub, &owner, set(0x30)).is_ok());
    assert_eq!(hub.breakpoints(session).unwrap(), vec![0x20, 0x30]);
    // Refusals reached no worker and issued no operation
    let reached_worker = hub
        .workers
        .script()
        .commands()
        .into_iter()
        .filter(|command| {
            matches!(
                command,
                WorkerCommand::BreakpointSet { .. } | WorkerCommand::BreakpointClear { .. }
            )
        })
        .count();
    assert_eq!(reached_worker, 5);
    let issued = hub
        .events
        .iter()
        .filter(|event| matches!(event.kind, SessionEventKind::OperationIssued { .. }))
        .count();
    assert_eq!(issued, 5);
    assert_eq!(hub.queued_len(session).unwrap(), 0);
    // Takeover keeps session breakpoints, rebuild does not
    let taker = ConnectionCredential::issue();
    hub.force_control(session, &taker, Some("bench reset".into()))
        .unwrap();
    assert_eq!(hub.breakpoints(session).unwrap(), vec![0x20, 0x30]);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(hub.breakpoints(session).unwrap(), Vec::<u64>::new());
    hub.acquire_control(session, &owner).unwrap();
    assert_eq!(execute(&mut hub, &owner, clear(0x20)), not_set);
    assert!(execute(&mut hub, &owner, set(0x20)).is_ok());
}

#[test]
fn a_set_the_target_refuses_owns_nothing_and_no_comparators_own_none() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_attach(ScriptedAttach::OtherFacts);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let set = |address| WorkerCommand::BreakpointSet {
        address,
        kind: BreakpointKind::Hardware,
    };
    let clear = |address| WorkerCommand::BreakpointClear { address };
    let not_set = Err(SessionError::BreakpointRefused(
        BreakpointRefusal::BreakpointNotSet,
    ));
    assert!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            set(0x30)
        )
        .is_ok()
    );
    // Target-refused set owns nothing (comparator free, address unknown)
    hub.workers.script().set_refuse_breakpoints(true);
    assert!(matches!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            set(0x40)
        ),
        Err(SessionError::Worker(WorkerError::Typed { .. }))
    ));
    assert_eq!(hub.breakpoints(session).unwrap(), vec![0x30]);
    assert_eq!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugClearBreakpoint,
            clear(0x40)
        ),
        not_set
    );
    hub.workers.script().set_refuse_breakpoints(false);
    assert!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            set(0x20)
        )
        .is_ok()
    );
    assert_eq!(hub.breakpoints(session).unwrap(), vec![0x20, 0x30]);
    // Worker with no comparators owns none
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let none = ScriptedAttach::Counts(Some(0), Some(0));
    hub.workers.script().set_attach(none);
    let session = attached_session(&mut hub, &owner);
    assert_eq!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            set(0x10)
        ),
        Err(SessionError::BreakpointRefused(
            BreakpointRefusal::BreakpointUnitsExhausted { limit: 0 }
        ))
    );
}

#[test]
fn watchpoints_are_owned_by_the_session_within_its_unit_count() {
    // Watchpoints attaches report two watchpoint units (every worker)
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    hub.workers.script().set_attach(ScriptedAttach::Watchpoints);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    // Each command with its method, sent as who
    let set = |address| {
        (
            Method::DebugSetWatchpoint,
            WorkerCommand::WatchpointSet {
                address,
                access: WatchAccess::Write,
                length: WATCH_WORD,
            },
        )
    };
    let clear = |address| {
        (
            Method::DebugClearWatchpoint,
            WorkerCommand::WatchpointClear { address },
        )
    };
    let execute = |hub: &mut TestHub<_, _>, who: &ConnectionCredential, (method, command)| {
        test_driver::execute_command(hub, session, who, method, command)
    };
    let exhausted = Err(SessionError::WatchpointRefused(
        WatchpointRefusal::WatchpointUnitsExhausted { limit: 2 },
    ));
    let not_set = Err(SessionError::WatchpointRefused(
        WatchpointRefusal::WatchpointNotSet,
    ));
    // Nothing owned yet: clear refused before any worker command
    assert_eq!(execute(&mut hub, &owner, clear(0x10)), not_set);
    // Breakpoints use own units (not counted against watchpoints)
    let breakpoint = WorkerCommand::BreakpointSet {
        address: 0x0800_0000,
        kind: BreakpointKind::Hardware,
    };
    assert!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            breakpoint
        )
        .is_ok()
    );
    assert!(execute(&mut hub, &owner, set(0x10)).is_ok());
    assert!(execute(&mut hub, &owner, set(0x20)).is_ok());
    // Same address again is idempotent (not a third unit)
    assert!(execute(&mut hub, &owner, set(0x10)).is_ok());
    assert_eq!(hub.watchpoints(session).unwrap(), vec![0x10, 0x20]);
    assert_eq!(execute(&mut hub, &owner, set(0x30)), exhausted);
    assert!(execute(&mut hub, &owner, clear(0x10)).is_ok());
    assert!(execute(&mut hub, &owner, set(0x30)).is_ok());
    assert_eq!(hub.watchpoints(session).unwrap(), vec![0x20, 0x30]);
    // Refusals reached no worker
    let reached_worker = hub
        .workers
        .script()
        .commands()
        .into_iter()
        .filter(|command| {
            matches!(
                command,
                WorkerCommand::WatchpointSet { .. } | WorkerCommand::WatchpointClear { .. }
            )
        })
        .count();
    assert_eq!(reached_worker, 5);
    // Target-refused set owns nothing
    hub.workers.script().set_refuse_breakpoints(true);
    assert!(execute(&mut hub, &owner, clear(0x30)).is_ok());
    assert!(matches!(
        execute(&mut hub, &owner, set(0x40)),
        Err(SessionError::Worker(WorkerError::Typed { .. }))
    ));
    assert_eq!(hub.watchpoints(session).unwrap(), vec![0x20]);
    hub.workers.script().set_refuse_breakpoints(false);
    assert!(execute(&mut hub, &owner, set(0x30)).is_ok());
    // Takeover keeps session watchpoints, rebuild does not
    let taker = ConnectionCredential::issue();
    hub.force_control(session, &taker, Some("bench reset".into()))
        .unwrap();
    assert_eq!(hub.watchpoints(session).unwrap(), vec![0x20, 0x30]);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(hub.watchpoints(session).unwrap(), Vec::<u64>::new());
    hub.acquire_control(session, &owner).unwrap();
    assert_eq!(execute(&mut hub, &owner, clear(0x20)), not_set);
    assert!(execute(&mut hub, &owner, set(0x20)).is_ok());
}

#[test]
fn software_breakpoints_and_watchpoints_are_refused_as_capabilities() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers
        .script()
        .set_attach(ScriptedAttach::Counts(Some(2), Some(0)));
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let software = WorkerCommand::BreakpointSet {
        address: 0x10,
        kind: BreakpointKind::Software,
    };
    let watch = WorkerCommand::WatchpointSet {
        address: 0x2000_0000,
        access: WatchAccess::Write,
        length: WATCH_WORD,
    };
    let unwatch = WorkerCommand::WatchpointClear {
        address: 0x2000_0000,
    };
    assert_eq!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            software
        ),
        Err(SessionError::CapabilityRefused(
            CapabilityRefusal::SoftwareBreakpoints
        ))
    );
    for (method, command) in [
        (Method::DebugSetWatchpoint, watch.clone()),
        (Method::DebugClearWatchpoint, unwatch),
    ] {
        assert_eq!(
            test_driver::execute_command(&mut hub, session, &owner, method, command),
            Err(SessionError::CapabilityRefused(
                CapabilityRefusal::Watchpoints
            ))
        );
    }
    // Nothing reached worker or issued, hardware breakpoint still works
    let reached_worker = hub
        .workers
        .script()
        .commands()
        .into_iter()
        .filter(|command| {
            matches!(
                command,
                WorkerCommand::BreakpointSet { .. }
                    | WorkerCommand::WatchpointSet { .. }
                    | WorkerCommand::WatchpointClear { .. }
            )
        })
        .count();
    assert_eq!(reached_worker, 0);
    assert_eq!(hub.queued_len(session).unwrap(), 0);
    let hardware = WorkerCommand::BreakpointSet {
        address: 0x10,
        kind: BreakpointKind::Hardware,
    };
    assert!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetBreakpoint,
            hardware
        )
        .is_ok()
    );
    // Observer refused as observer, whatever it asks
    let observer = ConnectionCredential::issue();
    for (method, command) in [
        (
            Method::DebugSetBreakpoint,
            WorkerCommand::BreakpointSet {
                address: 0x10,
                kind: BreakpointKind::Software,
            },
        ),
        (Method::DebugSetWatchpoint, watch),
        (
            Method::DebugSetBreakpoint,
            WorkerCommand::BreakpointSet {
                address: 0x14,
                kind: BreakpointKind::Hardware,
            },
        ),
    ] {
        assert!(matches!(
            test_driver::execute_command(&mut hub, session, &observer, method, command),
            Err(SessionError::ObserverMutation(holder))
                if holder.owner == hub.client_ref(owner.connection_id())
        ));
    }
}

#[test]
fn a_rebuilt_session_repeats_its_attach_and_is_connected_when_it_matches() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    for cause in [HubLoss::WorkerCrashed, HubLoss::OperationTimedOut] {
        test_driver::handle_loss(&mut hub, session, cause).unwrap();
        assert_eq!(state_of(&hub, session), SessionState::Connected);
    }
    // Owner lost lease to loss, not session
    hub.acquire_control(session, &owner).unwrap();
    hub.queue_operation(
        session,
        &owner,
        Method::FlashErase,
        command_policy(&main_erase()),
    )
    .unwrap();
    hub.start_next(session).unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::OutcomeUncertain).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    // First attach before install, then one per replacement (three)
    let attaches: Vec<_> = hub
        .workers
        .script()
        .commands()
        .into_iter()
        .filter(|command| matches!(command, WorkerCommand::Attach { .. }))
        .collect();
    assert_eq!(attaches, vec![attach_command(); 4]);
    assert_eq!(hub.workers.starts(), 4);
    assert!(hub.leases.owner(session).is_none());
    hub.acquire_control(session, &owner).unwrap();
    hub.queue_operation(
        session,
        &owner,
        Method::DebugHalt,
        command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
    )
    .unwrap();
}

fn first_attach_read_four_comparators(hub: &mut SessionHub<ScriptedWorker>, session: SessionId) {
    let runtime = hub.runtime_mut(session).unwrap();
    runtime.facts.as_mut().unwrap().hardware_breakpoint_count = Some(4);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one row per reattach failure, each with its opi-hub and wire reason"
)]
fn a_rebuilt_session_is_detached_when_the_repeated_attach_does_not_verify() {
    let cases = [
        (
            ScriptedAttach::OtherProbe,
            ReattachFailure::ProbeMismatch {
                selected: "A".into(),
                opened: Some("OTHER".into()),
            },
            "identity_mismatch",
        ),
        (
            ScriptedAttach::Fails,
            ReattachFailure::WorkerFailed {
                error: "worker returned probe_selection_required: scripted attach failure".into(),
            },
            "reattach_failed",
        ),
        (
            ScriptedAttach::OtherTarget,
            ReattachFailure::TargetMismatch {
                requested: "STM32F072RB".into(),
                attached: "OTHER-TARGET".into(),
            },
            "identity_mismatch",
        ),
        // Repeated attach lands on the other wire protocol: opi-hub names
        // both transports, client still sees identity mismatch
        (
            ScriptedAttach::OtherTransport,
            ReattachFailure::TransportChanged {
                expected: TargetTransport::Swd,
                attached: TargetTransport::Jtag,
            },
            "identity_mismatch",
        ),
        (
            ScriptedAttach::OtherFacts,
            ReattachFailure::CapabilityMismatch {
                expected: Box::new(SessionFacts {
                    hardware_breakpoint_count: Some(4),
                    ..echo_facts()
                }),
                reported: Box::new(SessionFacts {
                    hardware_breakpoint_count: Some(2),
                    ..echo_facts()
                }),
            },
            "capability_mismatch",
        ),
    ];
    for (attach, reason, wire) in cases {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let observer = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        let (_, mut subscription) = hub.subscribe(&observer);
        first_attach_read_four_comparators(&mut hub, session);
        // First attach fine (only replacements see script)
        hub.workers.script().set_attach(attach);
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(state_of(&hub, session), SessionState::Detached);
        let events: Vec<_> = hub
            .poll(&mut subscription)
            .unwrap()
            .into_iter()
            .map(|event| event.kind)
            .collect();
        assert_eq!(hub.detach_reason(session).unwrap(), Some(reason));
        let status = status_of_session(&hub, session);
        assert_eq!(
            serde_json::to_value(status.detached_reason).unwrap(),
            serde_json::json!(wire)
        );
        assert!(
            matches!(events.last(), Some(SessionEventKind::StateChanged { status })
                if status.state == SessionState::Detached),
            "{events:?}"
        );
        // Nothing reaches target (detach needs lease and frees probe)
        hub.acquire_control(session, &owner).unwrap();
        assert_eq!(
            hub.queue_operation(
                session,
                &owner,
                Method::DebugHalt,
                command_policy(&WorkerCommand::Halt { timeout_ms: 100 })
            ),
            Err(SessionError::SessionDetached {
                under_reset_hint: false,
            })
        );
        assert!(matches!(
            hub.close_without_worker(session, &observer),
            Err(SessionError::ObserverMutation(holder))
                if holder.owner == hub.client_ref(owner.connection_id())
        ));
        let (operation_id, _, reason) = hub.close_without_worker(session, &owner).unwrap().unwrap();
        assert!(operation_id > 0);
        assert_eq!(reason, DetachResultReason::ReattachFailed);
        assert!(hub.snapshots().is_empty());
        let freed = test_driver::reserve_probe(&mut hub, "a").unwrap();
        assert!(hub.release_probe(freed));
    }
}

// Serial-less probe: repeat checks the serial first attach reported
// Another serial (here none) is identity mismatch, the same connects
#[test]
fn a_rebuilt_session_whose_serial_less_probe_reopens_with_another_serial_is_detached_as_identity_mismatch()
 {
    for (repeat, state, reason) in [
        (
            ScriptedAttach::Echo,
            SessionState::Detached,
            Some(ReattachFailure::ProbeMismatch {
                selected: "OTHER".into(),
                opened: None,
            }),
        ),
        (ScriptedAttach::OtherProbe, SessionState::Connected, None),
    ] {
        let mut hub = test_hub(vec![probe("a", None)]);
        // First attach reports serial OTHER on the serial-less probe
        hub.workers.script().set_attach(ScriptedAttach::OtherProbe);
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        hub.workers.script().set_attach(repeat);
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(state_of(&hub, session), state);
        assert_eq!(hub.detach_reason(session).unwrap(), reason);
        let status = status_of_session(&hub, session);
        let wire = reason.map(|_| serde_json::json!("identity_mismatch"));
        assert_eq!(
            serde_json::to_value(status.detached_reason).unwrap(),
            wire.unwrap_or(serde_json::Value::Null)
        );
    }
}

#[test]
fn a_replacement_that_cannot_start_leaves_the_session_detached() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let generation = hub.generation(session).unwrap();
    hub.workers.script().set_start_fails(true);
    assert!(matches!(
        test_driver::handle_loss(&mut hub, session, HubLoss::ProbeDisconnected),
        Err(SessionError::Worker(WorkerError::Ipc(_)))
    ));
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert!(hub.generation(session).unwrap() > generation);
    assert_eq!(
        hub.detach_reason(session).unwrap(),
        Some(ReattachFailure::WorkerStartFailed {
            error: "worker IPC failed: scripted start failure".into()
        })
    );
    hub.acquire_control(session, &owner).unwrap();
    assert!(hub.close_without_worker(session, &owner).unwrap().is_some());
    assert!(hub.snapshots().is_empty());
}

// Each detach point stops the worker then frees the probe claim
// The rebuild itself stops the old worker once at verify and abandon
#[test]
fn a_failed_rebuild_frees_its_probe_at_each_detach_point() {
    // Point, loss, shutdowns the whole recover sends
    let points = [
        ("abandon", HubLoss::ProbeDisconnected, 1),
        ("verify", HubLoss::WorkerCrashed, 2),
        ("budget", HubLoss::WorkerCrashed, 1),
    ];
    for (point, loss, shutdowns) in points {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        let script = Arc::clone(hub.workers.script());
        match point {
            "abandon" => script.set_start_fails(true),
            "verify" => script.set_attach(ScriptedAttach::OtherTarget),
            _ => hub.crash_rebuilds = Some(0),
        }
        let before = script.shutdowns();
        let started = std::time::Instant::now();
        let _ = test_driver::handle_loss(&mut hub, session, loss);
        eprintln!("recover at {point}: {:?}", started.elapsed());
        assert_eq!(state_of(&hub, session), SessionState::Detached, "{point}");
        assert_eq!(hub.coordinator.session_for_probe("a"), None, "{point}");
        assert_eq!(script.shutdowns() - before, shutdowns, "{point}");
        // Another client attaches at once and ends the record
        script.set_start_fails(false);
        script.set_attach(ScriptedAttach::Echo);
        let other = ConnectionCredential::issue();
        let next = test_driver::attach(&mut hub, "a", &other).unwrap();
        assert_eq!(
            hub.coordinator.session_for_probe("a"),
            Some(next),
            "{point}"
        );
        assert!(hub.runtime(session).is_err(), "{point}");
        assert_eq!(script.shutdowns() - before, shutdowns, "{point}");
    }
}

// Control moves on a record touch no queue and raise no error
#[test]
fn control_changes_on_a_record_cancel_nothing() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.workers.script().set_start_fails(true);
    assert!(test_driver::handle_loss(&mut hub, session, HubLoss::ProbeDisconnected).is_err());
    assert!(hub.is_record(session));
    hub.acquire_control(session, &owner).unwrap();
    let other = ConnectionCredential::issue();
    hub.force_control(session, &other, None).unwrap();
    assert_eq!(hub.leases.owner(session), Some(other.connection_id()));
    assert_eq!(hub.disconnect(other.connection_id()), Ok(vec![session]));
    assert_eq!(hub.leases.owner(session), None);
    assert!(hub.is_record(session));
}

// Detached close takes one operation id (next session op gets the next)
#[test]
fn closing_a_detached_session_takes_the_next_operation_id() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", Some("B"))]);
    let owner = ConnectionCredential::issue();
    let lost = attached_on(&mut hub, "a", &owner);
    let kept = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.workers.script().set_start_fails(true);
    assert!(test_driver::handle_loss(&mut hub, lost, HubLoss::ProbeDisconnected).is_err());
    assert_eq!(state_of(&hub, lost), SessionState::Detached);
    hub.acquire_control(lost, &owner).unwrap();
    let (closed, _, _) = hub.close_without_worker(lost, &owner).unwrap().unwrap();
    assert_eq!(
        hub.queue_operation(
            kept,
            &owner,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 })
        ),
        Ok(closed + 1)
    );
}

#[test]
fn a_session_without_a_target_rebuilds_without_an_attach() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_attach(ScriptedAttach::Fails);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::ProbeDisconnected).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert!(
        !hub.workers
            .script()
            .commands()
            .iter()
            .any(|command| matches!(command, WorkerCommand::Attach { .. }))
    );
    // Connected: worker gets detach (nothing closes here)
    assert!(hub.close_without_worker(session, &owner).unwrap().is_none());
}

// Recovering or lost session closes without worker command
// Free: by client never holding key, or one taking lease in recovery
#[test]
fn close_without_worker_frees_a_recovering_or_lost_session() {
    for acquire_first in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let closer = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        hub.runtime_mut(session).unwrap().phase = SessionPhase::Recovering;
        hub.release_control(session, &owner).unwrap();
        let sent = hub.workers.script().commands().len();
        if acquire_first {
            hub.acquire_control(session, &closer).unwrap();
        }
        let (_, _, reason) = hub.close_without_worker(session, &closer).unwrap().unwrap();
        assert_eq!(reason, DetachResultReason::SessionRecovering);
        assert_eq!(hub.workers.script().commands().len(), sent);
        assert!(hub.snapshots().is_empty());
        assert_eq!(hub.leases.hold(session), None);
        // Held until the closer's stop and the try in flight both end
        for part in [crate::ReleasePart::Stop, crate::ReleasePart::TryEnd] {
            assert_eq!(
                test_driver::reserve_probe(&mut hub, "a").unwrap_err(),
                SessionError::Coordination(CoordinationError::Releasing),
                "{part:?}"
            );
            hub.end_release(session, part);
        }
        let freed = test_driver::reserve_probe(&mut hub, "a").unwrap();
        assert!(hub.release_probe(freed));
        assert_eq!(
            hub.close_without_worker(session, &closer).unwrap_err(),
            SessionError::UnknownSession
        );
    }
}

// No try is in flight while the next one waits, so the probe is free once
// the stop ends
#[test]
fn closing_between_two_reattach_tries_waits_for_the_stop_alone() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = session_with_tries(3, &owner);
    hub.workers
        .script()
        .fail_next_attaches(1, WorkerErrorCode::ProbeFailed);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    assert_eq!(state_of(&hub, session), SessionState::Recovering);
    hub.close_without_worker(session, &owner).unwrap().unwrap();
    assert_eq!(
        test_driver::reserve_probe(&mut hub, "a").unwrap_err(),
        SessionError::Coordination(CoordinationError::Releasing)
    );
    hub.end_release(session, crate::ReleasePart::Stop);
    let freed = test_driver::reserve_probe(&mut hub, "a").unwrap();
    assert!(hub.release_probe(freed));
}

// Free session (owner lease released)
fn free_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    let session = attached_session(hub, owner);
    hub.release_control(session, owner).unwrap();
    session
}

// One-shot on Free session refuses other client write, acquire, release
// Refusal names writer and method, also for a queued second write
#[test]
fn a_one_shot_refuses_every_other_write_and_control_change() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let writer = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let session = free_session(&mut hub, &owner);
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    hub.queue_operation(session, &writer, Method::DebugHalt, command_policy(&halt))
        .unwrap();
    let writer_ref = hub.client_ref(writer.connection_id());
    for caller in [&other, &writer] {
        let holder = refused_holder(hub.queue_operation(
            session,
            caller,
            Method::DebugRun,
            command_policy(&WorkerCommand::Run),
        ));
        assert_eq!(holder.owner, writer_ref);
        assert_eq!(holder.one_shot, Some(Method::DebugHalt));
    }
    for refusal in [
        hub.acquire_control(session, &other),
        hub.release_control(session, &other),
    ] {
        match refusal {
            Err(SessionError::Lease {
                holder: Some(holder),
                ..
            }) => {
                assert_eq!(holder.owner, writer_ref);
                assert_eq!(holder.one_shot, Some(Method::DebugHalt));
            }
            other => panic!("not a refusal naming the one-shot: {other:?}"),
        }
    }
    assert_eq!(hub.leases.owner(session), None);
}

// Loss with one-shot queued or in flight ends it (nobody holds rebuild)
#[test]
fn a_loss_during_a_one_shot_leaves_the_session_held_by_nobody() {
    for started in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let writer = ConnectionCredential::issue();
        let session = free_session(&mut hub, &owner);
        hub.queue_operation(
            session,
            &writer,
            Method::DebugHalt,
            command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
        )
        .unwrap();
        if started {
            hub.start_next(session).unwrap();
        }
        assert_eq!(
            hub.leases.hold(session).map(|hold| hold.connection),
            Some(writer.connection_id())
        );
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(hub.leases.hold(session), None, "started: {started}");
    }
}

// Free write meeting observer read waits (no hold)
// If another client takes lease meanwhile, retry refused naming lease
#[test]
fn a_free_write_after_an_observer_read_is_refused_naming_the_new_holder() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let writer = ConnectionCredential::issue();
    let taker = ConnectionCredential::issue();
    let session = free_session(&mut hub, &owner);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let reading = hub
        .begin_command(session, &owner, Method::DebugReadMemory, &read)
        .unwrap();
    assert!(matches!(
        hub.begin_command(session, &writer, Method::DebugHalt, &halt),
        Err(SessionError::ObserverReadInFlight)
    ));
    assert_eq!(hub.leases.hold(session), None);
    hub.acquire_control(session, &taker).unwrap();
    hub.complete_command(session, reading, CommandOutcome::Succeeded(None))
        .unwrap();
    assert!(matches!(
        hub.begin_command(session, &writer, Method::DebugHalt, &halt),
        Err(SessionError::ObserverMutation(holder))
            if holder.owner == hub.client_ref(taker.connection_id())
                && holder.one_shot.is_none()
    ));
}

// Write without access refused naming holder even during observer read
// (only a write that may go on waits for read)
#[test]
fn a_write_without_access_during_an_observer_read_is_refused_not_kept_waiting() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let intruder = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    hub.begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    assert!(matches!(
        hub.begin_command(session, &intruder, Method::DebugHalt, &halt),
        Err(SessionError::ObserverMutation(holder))
            if holder.owner == hub.client_ref(owner.connection_id())
                && holder.one_shot.is_none()
    ));
    assert!(matches!(
        hub.begin_command(session, &owner, Method::DebugHalt, &halt),
        Err(SessionError::ObserverReadInFlight)
    ));
}

// One-shot ends only with own command (other operation end keeps it)
// Ended by command result, or by withdraw of write that cannot start
#[test]
fn a_one_shot_ends_with_its_own_command_only() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let writer = ConnectionCredential::issue();
    let session = free_session(&mut hub, &owner);
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let operation_id = hub
        .queue_operation(session, &writer, Method::DebugHalt, command_policy(&halt))
        .unwrap();
    hub.leases.end_one_shot(session, operation_id + 1);
    assert_eq!(
        hub.leases.hold(session).map(|hold| hold.one_shot),
        Some(Some(Method::DebugHalt))
    );
    hub.start_next(session).unwrap();
    let generation = hub.generation(session).unwrap();
    hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
        .unwrap();
    assert_eq!(hub.leases.hold(session), None);

    // Holder command in flight after release (Free write cannot start)
    // Its hold goes with it
    hub.acquire_control(session, &owner).unwrap();
    let left = hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap();
    hub.release_control(session, &owner).unwrap();
    assert!(matches!(
        hub.begin_command(session, &writer, Method::DebugHalt, &halt),
        Err(SessionError::OperationInFlight)
    ));
    assert_eq!(hub.leases.hold(session), None);
    hub.complete_command(session, left, CommandOutcome::Succeeded(None))
        .unwrap();
    // Nothing left holding (writer takes lease at once)
    assert_eq!(hub.acquire_control(session, &writer), Ok(()));
}

// Sender leaving during one-shot flash asks worker to stop it
// After another client forces session the flash ends with own result
#[test]
fn a_forced_out_one_shot_flash_is_not_cancelled_by_its_senders_disconnect() {
    for forced in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let _recording = recording(&mut hub);
        let owner = ConnectionCredential::issue();
        let writer = ConnectionCredential::issue();
        let taker = ConnectionCredential::issue();
        let session = free_session(&mut hub, &owner);
        hub.queue_operation(
            session,
            &writer,
            Method::FlashProgram,
            command_policy(&program_command()),
        )
        .unwrap();
        hub.start_next(session).unwrap();
        if forced {
            hub.force_control(session, &taker, Some("bench reset".into()))
                .unwrap();
        }
        hub.disconnect(writer.connection_id()).unwrap();
        let asked = hub
            .runtime(session)
            .unwrap()
            .slot
            .cancel_asked()
            .unwrap()
            .load(std::sync::atomic::Ordering::Acquire);
        assert_eq!(asked, !forced, "forced: {forced}");
        if forced {
            let generation = hub.generation(session).unwrap();
            let seq = hub.last_event_seq();
            hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
                .unwrap();
            assert!(matches!(
                kinds_after(&hub, seq).as_slice(),
                [SessionEventKind::OperationResult { .. }]
            ));
            assert_eq!(hub.leases.owner(session), Some(taker.connection_id()));
        }
    }
}

// Worker rebuilds covered by stored-size report
const REPORTED_RECONNECTS: usize = 3;
// Longest refusal text kept by stored result
const LONGEST_REFUSAL_BYTES: usize = crate::worker::MAX_REFUSAL_MESSAGE_BYTES;

// Report stored event serialized size per kind and rebuild (--nocapture)
#[test]
fn stored_event_sizes_per_kind_and_per_reconnect() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.subscribe(&ConnectionCredential::issue());
    for (method, command) in [
        (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 }),
        (Method::DebugRun, WorkerCommand::Run),
    ] {
        test_driver::execute_command(&mut hub, session, &owner, method, command).unwrap();
    }
    // Refused result keeps worker refusal (unserialized, counted at max)
    let refused = hub
        .begin_command(session, &owner, Method::DebugRun, &WorkerCommand::Run)
        .unwrap();
    let longest = WorkerError::Typed {
        code: WorkerErrorCode::CoreNotHalted,
        message: "x".repeat(LONGEST_REFUSAL_BYTES),
        target_state_uncertain: false.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    hub.complete_command(session, refused, CommandOutcome::Refused(longest))
        .unwrap();
    let size = |event: &SessionEvent| {
        let refusal = match &event.kind {
            SessionEventKind::OperationResult {
                refusal: Some(refusal),
                ..
            } => match refusal {
                WorkerError::Typed { message, .. } | WorkerError::WriteFault { message, .. } => {
                    std::mem::size_of::<WorkerError>() + message.len()
                }
                other => panic!("not a refusal a session survives: {other:?}"),
            },
            _ => 0,
        };
        serde_json::to_vec(event).unwrap().len() + refusal
    };
    let mut per_reconnect = Vec::new();
    for _ in 0..REPORTED_RECONNECTS {
        let before = hub.events.len();
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        per_reconnect.push(hub.events[before..].iter().map(size).sum::<usize>());
    }
    let mut per_kind = std::collections::BTreeMap::<String, Vec<usize>>::new();
    for event in &hub.events {
        let kind = serde_json::to_value(&event.kind).unwrap()["event"]
            .as_str()
            .unwrap()
            .to_owned();
        per_kind.entry(kind).or_default().push(size(event));
    }
    println!("stored bytes per event kind: count, min, max, mean");
    for (kind, sizes) in &per_kind {
        let min = sizes.iter().min().unwrap();
        let max = sizes.iter().max().unwrap();
        let mean = sizes.iter().sum::<usize>() / sizes.len();
        println!(
            "  {kind:<20} {:>3} {min:>6} {max:>6} {mean:>6}",
            sizes.len()
        );
    }
    println!("stored bytes per reconnect: {per_reconnect:?}");
}

// Cut label extra bytes per named party (quoted label in place of null)
const CUT_LABEL_EXTRA_BYTES: usize = MAX_CLIENT_LABEL_BYTES + "\"\"".len() - "null".len();

// Labels named by stored event kind (stored status included)
fn labels_of(event: &mut SessionEvent) -> Vec<&mut Option<String>> {
    let mut labels = Vec::new();
    match &mut event.kind {
        SessionEventKind::ControlChanged { from, to, .. } => labels.extend(
            [from, to]
                .into_iter()
                .flatten()
                .map(|party| &mut party.client_id),
        ),
        SessionEventKind::OperationIssued { origin, .. }
        | SessionEventKind::OperationResult { origin, .. }
        | SessionEventKind::OperationCancelled { origin, .. }
        | SessionEventKind::OperationRefused { origin, .. } => {
            labels.extend(origin.iter_mut().map(|origin| &mut origin.client_id));
        }
        SessionEventKind::StateChanged { status }
        | SessionEventKind::FlashMarkChanged { status } => labels.extend(
            status
                .controller
                .iter_mut()
                .map(|controller| &mut controller.client_id),
        ),
        SessionEventKind::Recovery { .. } | SessionEventKind::FlashProgress { .. } => {}
    }
    labels
}

// Over-long labels stored cut, each named one costs cut over none
// Seize names both parties, operation and state change name one
#[test]
fn stored_events_keep_cut_labels_within_the_stated_size() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let taker = ConnectionCredential::issue();
    let long = "x".repeat(2 * MAX_CLIENT_LABEL_BYTES);
    let cut = &long[..MAX_CLIENT_LABEL_BYTES];
    hub.set_label(owner.connection_id(), &long);
    hub.set_label(taker.connection_id(), &long);
    let session = attached_session(&mut hub, &owner);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugHalt,
        WorkerCommand::Halt { timeout_ms: 100 },
    )
    .unwrap();
    hub.force_control(session, &taker, Some("bench reset".into()))
        .unwrap();
    let size = |event: &SessionEvent| serde_json::to_vec(event).unwrap().len();
    let mut named = HashSet::new();
    for event in &hub.events {
        let mut unlabelled = event.clone();
        let labels = labels_of(&mut unlabelled);
        let count = labels.len();
        for label in labels {
            assert_eq!(label.as_deref(), Some(cut), "{event:?}");
            *label = None;
        }
        assert_eq!(
            size(event),
            size(&unlabelled) + count * CUT_LABEL_EXTRA_BYTES,
            "{event:?}"
        );
        let kind = serde_json::to_value(&event.kind).unwrap()["event"]
            .as_str()
            .unwrap()
            .to_owned();
        named.insert((kind, count));
    }
    for wanted in [
        ("control_changed", 2),
        ("operation_issued", 1),
        ("operation_result", 1),
        ("state_changed", 1),
    ] {
        assert!(
            named.contains(&(wanted.0.to_owned(), wanted.1)),
            "{wanted:?} not in {named:?}"
        );
    }
}

// Seize-cancelled queued command names sender label as queued
// (not later label nor new controller)
#[test]
fn a_command_cancelled_by_a_seize_names_its_sender_as_queued() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let old = ConnectionCredential::issue();
    let new = ConnectionCredential::issue();
    hub.set_label(old.connection_id(), "old");
    hub.set_label(new.connection_id(), "new");
    let session = test_driver::attach(&mut hub, "a", &old).unwrap();
    let queued = hub
        .queue_operation(
            session,
            &old,
            Method::FlashErase,
            command_policy(&main_erase()),
        )
        .unwrap();
    hub.set_label(old.connection_id(), "renamed");
    hub.force_control(session, &new, Some("bench reset".into()))
        .unwrap();
    let cancelled: Vec<_> = hub
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            SessionEventKind::OperationCancelled {
                operation_id,
                origin,
                ..
            } => Some((*operation_id, origin.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        cancelled,
        vec![(
            queued,
            Some(ClientRef {
                connection_id: old.connection_id().value(),
                client_id: Some("old".into()),
                kind: opi_protocol::OwnerKind::Rpc,
            })
        )]
    );
    let seized = &hub.events.last().unwrap().kind;
    assert_eq!(
        *seized,
        SessionEventKind::ControlChanged {
            from: Some(hub.client_ref(old.connection_id())),
            to: Some(hub.client_ref(new.connection_id())),
            reason: Some("bench reset".into()),
            how: ControlHow::Force,
        }
    );
    assert_eq!(
        hub.client_ref(old.connection_id()).client_id.as_deref(),
        Some("renamed")
    );
}

// Result names sender label as queued (not one set while running)
// Refused result keeps worker refusal, success keeps none
#[test]
fn a_completed_command_names_its_sender_as_queued() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    hub.set_label(owner.connection_id(), "old");
    let session = attached_session(&mut hub, &owner);
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let refusal = WorkerError::Typed {
        code: WorkerErrorCode::CoreNotHalted,
        message: "core is running".into(),
        target_state_uncertain: false.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    let sender = |label: &str| {
        Some(ClientRef {
            connection_id: owner.connection_id().value(),
            client_id: Some(label.into()),
            kind: opi_protocol::OwnerKind::Rpc,
        })
    };
    let refused = hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap();
    let refused_id = refused.operation_id;
    hub.set_label(owner.connection_id(), "renamed");
    hub.complete_command(session, refused, CommandOutcome::Refused(refusal.clone()))
        .unwrap();
    let succeeded = hub
        .begin_command(session, &owner, Method::DebugHalt, &halt)
        .unwrap();
    let succeeded_id = succeeded.operation_id;
    hub.set_label(owner.connection_id(), "again");
    hub.complete_command(session, succeeded, CommandOutcome::Succeeded(None))
        .unwrap();
    let results: Vec<_> = hub
        .events
        .iter()
        .filter_map(|event| match &event.kind {
            SessionEventKind::OperationResult {
                operation_id,
                origin,
                refusal,
                ..
            } => Some((*operation_id, origin.clone(), refusal.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        results,
        vec![
            (refused_id, sender("old"), Some(refusal)),
            (succeeded_id, sender("renamed"), None),
        ]
    );
}

// Duration test hold time (lower bound on duration, never upper)
const HELD_COMMAND: Duration = Duration::from_millis(100);

// Event that ended operation_id
fn ending_of<W: SessionWorker>(hub: &SessionHub<W>, operation_id: u64) -> SessionEventKind {
    hub.events
        .iter()
        .map(|event| &event.kind)
        .find(|kind| match kind {
            SessionEventKind::OperationResult {
                operation_id: id, ..
            }
            | SessionEventKind::OperationCancelled {
                operation_id: id, ..
            } => *id == operation_id,
            _ => false,
        })
        .cloned()
        .unwrap_or_else(|| panic!("operation {operation_id} never ended"))
}

// Duration from issue (at least hold time), refusal kept, no summary
// Safe-point cancel says how long it ran, each result names sender
#[test]
fn a_finished_command_says_how_long_it_took_from_issue() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let sender = Some(hub.client_ref(owner.connection_id()));
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let answer = opi_protocol::OperationSummary {
        data: Some(vec![1, 2, 3, 4]),
        ..opi_protocol::OperationSummary::default()
    };
    let refusal = WorkerError::Typed {
        code: WorkerErrorCode::CoreNotHalted,
        message: "core is running".into(),
        target_state_uncertain: false.into(),
        flash_unchanged: false,
        verify_effect: None,
    };
    let held = u64::try_from(HELD_COMMAND.as_millis()).unwrap();
    let mut endings = Vec::new();
    for outcome in [
        CommandOutcome::Succeeded(None),
        CommandOutcome::Refused(refusal.clone()),
        CommandOutcome::Cancelled(None),
    ] {
        let pending = hub
            .begin_command(session, &owner, Method::DebugReadMemory, &read)
            .unwrap();
        let operation_id = pending.operation_id;
        std::thread::sleep(HELD_COMMAND);
        hub.complete_command_with(session, pending, outcome, Some(answer.clone()), None)
            .unwrap();
        endings.push(ending_of(&hub, operation_id));
    }
    assert!(
        matches!(&endings[0], SessionEventKind::OperationResult {
            origin, refusal: None, summary: Some(summary), duration_ms: Some(duration), ..
        } if *origin == sender && *summary == answer && *duration >= held),
        "{endings:?}"
    );
    assert!(
        matches!(&endings[1], SessionEventKind::OperationResult {
            origin, refusal: Some(refused), summary: None, duration_ms: Some(duration), ..
        } if *origin == sender && *refused == refusal && *duration >= held),
        "{endings:?}"
    );
    assert!(
        matches!(&endings[2], SessionEventKind::OperationCancelled {
            origin, duration_ms: Some(duration), ..
        } if *origin == sender && *duration >= held),
        "{endings:?}"
    );
}

// Duration counts from issue, not queueing (wait behind other excluded)
// Cancel for sender disconnect or loss carries no duration
#[test]
fn a_duration_counts_from_issue_and_only_a_safe_point_cancel_has_one() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let halt = || command_policy(&WorkerCommand::Halt { timeout_ms: 100 });
    let first = hub
        .queue_operation(session, &owner, Method::DebugHalt, halt())
        .unwrap();
    let waiting = hub
        .queue_operation(session, &owner, Method::DebugHalt, halt())
        .unwrap();
    assert_eq!(
        hub.start_next(session).unwrap().unwrap().operation_id,
        first
    );
    std::thread::sleep(HELD_COMMAND);
    let generation = hub.generation(session).unwrap();
    hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
        .unwrap();
    assert_eq!(
        hub.start_next(session).unwrap().unwrap().operation_id,
        waiting
    );
    hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
        .unwrap();
    let held = u64::try_from(HELD_COMMAND.as_millis()).unwrap();
    let duration = |operation_id| match ending_of(&hub, operation_id) {
        SessionEventKind::OperationResult { duration_ms, .. } => duration_ms,
        other => panic!("{other:?}"),
    };
    assert!(
        duration(first).is_some_and(|ms| ms >= held),
        "{:?}",
        duration(first)
    );
    assert!(
        duration(waiting).is_some_and(|ms| ms < held),
        "{:?}",
        duration(waiting)
    );

    let lost = hub
        .queue_operation(session, &owner, Method::DebugHalt, halt())
        .unwrap();
    let dropped = hub
        .queue_operation(session, &owner, Method::DebugHalt, halt())
        .unwrap();
    assert_eq!(hub.start_next(session).unwrap().unwrap().operation_id, lost);
    hub.disconnect(owner.connection_id()).unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    for operation_id in [dropped, lost] {
        assert!(
            matches!(
                ending_of(&hub, operation_id),
                SessionEventKind::OperationCancelled {
                    duration_ms: None,
                    ..
                }
            ),
            "{operation_id}: {:?}",
            ending_of(&hub, operation_id)
        );
    }
}

// Issued image length is the staged length the flash job passes
// (no length from the command, which carries a path)
#[test]
fn the_issued_image_length_is_the_staged_length() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let pending = hub
        .begin_authorized_command(
            session,
            &owner,
            Method::FlashProgram,
            &program_command(),
            None,
            Some(8 << 20),
        )
        .unwrap();
    let operation_id = pending.operation_id;
    hub.complete_command_with(
        session,
        pending,
        CommandOutcome::Succeeded(None),
        None,
        None,
    )
    .unwrap();
    let summary = hub
        .events
        .iter()
        .find_map(|event| match &event.kind {
            SessionEventKind::OperationIssued {
                operation_id: id,
                summary,
                ..
            } if *id == operation_id => summary.clone(),
            _ => None,
        })
        .unwrap();
    assert_eq!(summary.image_bytes, Some(8 << 20));
    assert_eq!(summary.base_address, Some(0x0800_0000));
    let unstaged = issued_for(
        &mut hub,
        session,
        &owner,
        Method::FlashProgram,
        &program_command(),
    )
    .unwrap();
    assert_eq!(unstaged.image_bytes, None);
}

// Attach with hold announces take from nobody to attacher, no reason
#[test]
fn an_attach_with_hold_announces_an_acquire() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let (_, mut subscription) = hub.subscribe(&observer);
    attached_session(&mut hub, &owner);
    let seized: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .filter(|event| matches!(event.kind, SessionEventKind::ControlChanged { .. }))
        .map(|event| event.kind)
        .collect();
    assert_eq!(
        seized,
        vec![SessionEventKind::ControlChanged {
            from: None,
            to: Some(hub.client_ref(owner.connection_id())),
            reason: None,
            how: ControlHow::Acquire,
        }]
    );
}

// Issued event summary of one begun and completed command
fn issued_for(
    hub: &mut SessionHub<ScriptedWorker>,
    session: SessionId,
    owner: &ConnectionCredential,
    method: Method,
    command: &WorkerCommand,
) -> Option<opi_protocol::OperationSummary> {
    let pending = hub
        .begin_command(session, owner, method, command)
        .unwrap_or_else(|error| panic!("{command:?}: {error:?}"));
    let operation_id = pending.operation_id;
    hub.complete_command_with(
        session,
        pending,
        CommandOutcome::Succeeded(None),
        None,
        None,
    )
    .unwrap();
    hub.events
        .iter()
        .find_map(|event| match &event.kind {
            SessionEventKind::OperationIssued {
                operation_id: id,
                summary,
                ..
            } if *id == operation_id => Some(summary.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("{command:?} has no issued event"))
}

// Register write issued names register and value, read register only
#[test]
fn a_register_command_says_in_issued_which_register_and_value() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let write = WorkerCommand::WriteRegister {
        name: "r0".into(),
        value: 0x1234_5678,
    };
    assert_eq!(
        issued_for(
            &mut hub,
            session,
            &owner,
            Method::DebugWriteRegister,
            &write
        ),
        Some(opi_protocol::OperationSummary {
            register: Some("r0".into()),
            value: Some(0x1234_5678),
            ..opi_protocol::OperationSummary::default()
        })
    );
    let read = WorkerCommand::ReadRegister { name: "pc".into() };
    assert_eq!(
        issued_for(&mut hub, session, &owner, Method::DebugReadRegister, &read),
        Some(opi_protocol::OperationSummary {
            register: Some("pc".into()),
            ..opi_protocol::OperationSummary::default()
        })
    );
}

// Memory command issued names given width (none without), rest same
#[test]
fn a_memory_command_says_in_issued_the_access_width_it_was_given() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let read = |access_width| WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 8,
        access_width,
    };
    let write = |access_width| WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![1, 2, 3, 4],
        access_width,
    };
    for (method, command) in [
        (
            Method::DebugReadMemory,
            &read as &dyn Fn(_) -> WorkerCommand,
        ),
        (Method::DebugWriteMemory, &write),
    ] {
        let plain = issued_for(&mut hub, session, &owner, method, &command(None))
            .unwrap_or_else(|| panic!("{method:?} has no summary"));
        assert_eq!(plain.access_width, None, "{method:?}");
        for width in [AccessWidth::Bits8, AccessWidth::Bits16, AccessWidth::Bits32] {
            assert_eq!(
                issued_for(&mut hub, session, &owner, method, &command(Some(width))),
                Some(opi_protocol::OperationSummary {
                    access_width: Some(opi_protocol::Lenient::Known(width)),
                    ..plain.clone()
                }),
                "{method:?} {width:?}"
            );
        }
    }
}

// Issued: breakpoint set has address, kind, watchpoint address, access
// Clears give address only, software set refused before issue
#[test]
fn a_breakpoint_or_watchpoint_says_in_issued_where_and_what_kind() {
    // Watchpoints attaches report two comparators and two watchpoint units
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    hub.workers.script().set_attach(ScriptedAttach::Watchpoints);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let at = |address| opi_protocol::OperationSummary {
        address: Some(address),
        ..opi_protocol::OperationSummary::default()
    };
    let code = 0x0800_0100;
    let set = WorkerCommand::BreakpointSet {
        address: code,
        kind: BreakpointKind::Hardware,
    };
    assert_eq!(
        issued_for(&mut hub, session, &owner, Method::DebugSetBreakpoint, &set),
        Some(opi_protocol::OperationSummary {
            breakpoint_kind: Some(BreakpointKind::Hardware.into()),
            ..at(code)
        })
    );
    let clear = WorkerCommand::BreakpointClear { address: code };
    assert_eq!(
        issued_for(
            &mut hub,
            session,
            &owner,
            Method::DebugClearBreakpoint,
            &clear
        ),
        Some(at(code))
    );
    let ram = 0x2000_0010;
    for access in [WatchAccess::Read, WatchAccess::Write, WatchAccess::Access] {
        let set = WorkerCommand::WatchpointSet {
            address: ram,
            access,
            length: WATCH_WORD,
        };
        assert_eq!(
            issued_for(&mut hub, session, &owner, Method::DebugSetWatchpoint, &set),
            Some(opi_protocol::OperationSummary {
                access: Some(access.into()),
                ..at(ram)
            }),
            "{access:?}"
        );
        let clear = WorkerCommand::WatchpointClear { address: ram };
        assert_eq!(
            issued_for(
                &mut hub,
                session,
                &owner,
                Method::DebugClearWatchpoint,
                &clear
            ),
            Some(at(ram)),
            "{access:?}"
        );
    }
}

// State change stores session as it was then, later changes leave it
// Close stores own: detached, no reason, controller before close
#[test]
fn a_stored_status_is_the_session_at_its_change_and_only_for_state_changes() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.subscribe(&other);
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let first = hub
        .queue_operation(session, &owner, Method::DebugHalt, command_policy(&halt))
        .unwrap();
    hub.queue_operation(
        session,
        &owner,
        Method::FlashErase,
        command_policy(&main_erase()),
    )
    .unwrap();
    assert_eq!(
        hub.start_next(session).unwrap().unwrap().operation_id,
        first
    );
    hub.force_control(session, &other, Some("bench reset".into()))
        .unwrap();
    let generation = hub.generation(session).unwrap();
    hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
        .unwrap();
    test_driver::execute_command(&mut hub, session, &other, Method::DebugHalt, halt).unwrap();

    let live = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap();
    let last = hub
        .events
        .iter()
        .rev()
        .find(|event| matches!(event.kind, SessionEventKind::StateChanged { .. }))
        .unwrap();
    let status = stored_status(last).unwrap();
    assert_eq!(status.session_id, live.session_id);
    assert_eq!(status.state, live.state);
    assert_eq!(status.execution, live.execution);
    assert!(
        matches!(status.execution, CoreExecution::Halted { .. }),
        "{status:?}"
    );
    assert_eq!(status.controller, live.controller);
    assert_eq!(status.observer_count, live.observers.len());
    assert!(status.observer_count >= 1, "{status:?}");
    assert_eq!(status.target, live.target);
    assert_eq!(status.probe_selector, live.probe_selector);
    assert_eq!(
        status.probe_serial,
        live.facts
            .as_ref()
            .and_then(|facts| facts.probe_serial.clone())
    );
    assert_eq!(status.worker_generation, live.worker_generation);
    assert_eq!(status.detached_reason, live.detached_reason);

    let stored: Vec<_> = hub
        .events
        .iter()
        .map(|event| stored_status(event).cloned())
        .collect();
    test_driver::execute_command(
        &mut hub,
        session,
        &other,
        Method::DebugRun,
        WorkerCommand::Run,
    )
    .unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let mut kinds = std::collections::HashSet::new();
    for event in &hub.events {
        kinds.insert(std::mem::discriminant(&event.kind));
        if let Some(status) = stored_status(event) {
            assert_eq!(status.session_id, event.session_id, "{event:?}");
            assert_eq!(
                status.worker_generation, event.worker_generation,
                "{event:?}"
            );
        }
    }
    // Control seized, issued, result and cancelled, recovery, state changed
    assert_eq!(kinds.len(), 6, "{:?}", hub.events);

    // Loss dropped lease, other retakes it (close shows live controller)
    hub.force_control(session, &other, Some("bench reset".into()))
        .unwrap();
    hub.close_session(session).unwrap();
    let after: Vec<_> = hub
        .events
        .iter()
        .map(|event| stored_status(event).cloned())
        .collect();
    assert_eq!(after[..stored.len()], stored[..]);
    let closed = stored_status(hub.events.last().unwrap()).unwrap();
    assert_eq!(closed.state, SessionState::Detached);
    assert_eq!(closed.detached_reason, None);
    assert_eq!(closed.controller, live.controller);
}

// Worker losses in bounded-store test (enough to show growth)
const RECONNECTS: usize = 50;

// One reading subscriber: store holds at most one reconnect of events
#[test]
fn stored_events_stay_bounded_while_a_subscriber_keeps_reading() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut subscription) = hub.subscribe(&ConnectionCredential::issue());
    let mut peaks = Vec::new();
    let mut read = Vec::new();
    for _ in 0..RECONNECTS {
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        peaks.push(hub.events.len());
        let events = hub.poll(&mut subscription).unwrap();
        read.extend(events.iter().map(|event| event.event_seq));
        assert!(
            hub.events.is_empty(),
            "{} events stored after a full read",
            hub.events.len()
        );
    }
    // First loss also releases control (most events)
    assert!(peaks.iter().all(|peak| *peak <= peaks[0]), "{peaks:?}");
    assert!(
        read.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "{read:?}"
    );
    assert_eq!(read.last(), Some(&hub.last_event_seq()));
}

// Every unread subscription event (polled until none left)
fn read_all(
    hub: &mut SessionHub<ScriptedWorker>,
    subscription: &mut Subscription,
) -> Vec<SessionEvent> {
    let mut read = Vec::new();
    loop {
        let batch = hub.poll(subscription).unwrap();
        if batch.is_empty() {
            return read;
        }
        read.extend(batch);
    }
}

fn seqs(events: &[SessionEvent]) -> Vec<u64> {
    events.iter().map(|event| event.event_seq).collect()
}

// Two-speed test reconnects, and slow reader period
const TWO_SPEED_RECONNECTS: u64 = 40;
const SLOW_READS_EVERY: u64 = 7;

// Fast and slow subscriber each get every event once, in order
// Store holds exactly what slow one has not read
#[test]
fn subscribers_reading_at_different_speeds_each_get_every_event() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut fast) = hub.subscribe(&ConnectionCredential::issue());
    let (_, mut slow) = hub.subscribe(&ConnectionCredential::issue());
    let start = hub.last_event_seq();
    let (mut fast_read, mut slow_read) = (Vec::new(), Vec::new());
    for reconnect in 1..=TWO_SPEED_RECONNECTS {
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        fast_read.extend(seqs(&read_all(&mut hub, &mut fast)));
        if reconnect % SLOW_READS_EVERY == 0 {
            slow_read.extend(seqs(&read_all(&mut hub, &mut slow)));
        }
        let slow_at = slow_read.last().copied().unwrap_or(start);
        assert_eq!(
            seqs(&hub.events),
            (slow_at + 1..=hub.last_event_seq()).collect::<Vec<_>>()
        );
    }
    slow_read.extend(seqs(&read_all(&mut hub, &mut slow)));
    let every: Vec<_> = (start + 1..=hub.last_event_seq()).collect();
    assert_eq!(fast_read, every);
    assert_eq!(slow_read, every);
    assert!(hub.events.is_empty());
}

// Closed session events kept for slower unread subscriber
#[test]
fn a_closed_sessions_events_wait_for_the_slowest_subscriber() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut fast) = hub.subscribe(&ConnectionCredential::issue());
    let (_, mut slow) = hub.subscribe(&ConnectionCredential::issue());
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    hub.close_session(session).unwrap();
    assert!(hub.snapshots().is_empty());
    let fast_read = read_all(&mut hub, &mut fast);
    assert!(!fast_read.is_empty());
    let slow_read = read_all(&mut hub, &mut slow);
    assert_eq!(slow_read, fast_read);
    assert!(slow_read.iter().all(|event| event.session_id == session));
    assert!(hub.events.is_empty());
}

// Events beyond two full batches
const PAST_TWO_BATCHES: usize = 5;

// Far-behind subscriber gets all events in order, batches capped
// (cap MAX_EVENTS_PER_POLL)
#[test]
fn a_far_behind_subscriber_gets_every_event_in_capped_batches() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut behind) = hub.subscribe(&ConnectionCredential::issue());
    let start = hub.last_event_seq();
    let pending = 2 * MAX_EVENTS_PER_POLL + PAST_TWO_BATCHES;
    // Each release and acquire is one control event
    for change in 0..pending {
        if change % 2 == 0 {
            hub.release_control(session, &owner).unwrap();
        } else {
            hub.acquire_control(session, &owner).unwrap();
        }
    }
    assert_eq!(hub.last_event_seq() - start, pending as u64);
    let mut sizes = Vec::new();
    let mut read = Vec::new();
    loop {
        let batch = hub.poll(&mut behind).unwrap();
        sizes.push(batch.len());
        if batch.is_empty() {
            break;
        }
        read.extend(seqs(&batch));
    }
    assert_eq!(
        sizes,
        [
            MAX_EVENTS_PER_POLL,
            MAX_EVENTS_PER_POLL,
            PAST_TWO_BATCHES,
            0
        ]
    );
    assert_eq!(read, (start + 1..=hub.last_event_seq()).collect::<Vec<_>>());
}

// Second subscribe on one connection replaces read position
// Old-only events dropped, old handle reads none, new reads from start
#[test]
fn a_resubscribe_replaces_the_old_position() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let reader = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut old) = hub.subscribe(&reader);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert!(!hub.events.is_empty());
    let (_, mut new) = hub.subscribe(&reader);
    let start = hub.last_event_seq();
    assert!(hub.events.is_empty(), "{:?}", hub.events);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert!(hub.poll(&mut old).unwrap().is_empty());
    let read = read_all(&mut hub, &mut new);
    assert_eq!(
        seqs(&read),
        (start + 1..=hub.last_event_seq()).collect::<Vec<_>>()
    );
    assert!(hub.events.is_empty());
}

// Slow subscriber holds unread events only while connected
// Disconnect drops them at once, fast reader keeps getting every event
#[test]
fn a_slow_subscriber_holds_events_only_until_it_disconnects() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let fast = ConnectionCredential::issue();
    let slow = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut fast_reads) = hub.subscribe(&fast);
    let start = hub.last_event_seq();
    let (_, _slow_reads) = hub.subscribe(&slow);
    let mut read = Vec::new();
    for _ in 0..5 {
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        read.extend(read_all(&mut hub, &mut fast_reads));
    }
    let held = hub.events.len();
    assert_eq!(
        held as u64,
        hub.last_event_seq() - start,
        "{:?}",
        hub.events
    );
    hub.disconnect(slow.connection_id()).unwrap();
    assert!(hub.events.is_empty(), "{:?}", hub.events);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    read.extend(read_all(&mut hub, &mut fast_reads));
    assert!(hub.events.is_empty(), "{:?}", hub.events);
    assert_eq!(
        seqs(&read),
        (start + 1..=hub.last_event_seq()).collect::<Vec<_>>()
    );
}

// No subscriber: nothing kept
// Later subscriber starts after last recorded event (not at store)
#[test]
fn a_subscriber_after_an_unread_stretch_starts_after_the_last_event() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    for _ in 0..3 {
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert!(hub.events.is_empty(), "{:?}", hub.events);
    }
    let last = hub.last_event_seq();
    assert!(last > 0);
    let reader = ConnectionCredential::issue();
    let (snapshots, mut subscription) = hub.subscribe(&reader);
    assert_eq!(snapshots[0].event_seq, last);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let read = read_all(&mut hub, &mut subscription);
    assert_eq!(
        seqs(&read),
        (last + 1..=hub.last_event_seq()).collect::<Vec<_>>()
    );
    assert!(read.len() > 1);
}

// Stopped subscriber cannot make opi-hub keep over OVERFLOW_LAG events
#[test]
fn stored_events_stay_bounded_while_a_subscriber_stops_reading() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, _stopped) = hub.subscribe(&ConnectionCredential::issue());
    for change in 0..3 * OVERFLOW_LAG {
        if change % 2 == 0 {
            hub.release_control(session, &owner).unwrap();
        } else {
            hub.acquire_control(session, &owner).unwrap();
        }
        assert!(
            hub.events.len() as u64 <= OVERFLOW_LAG + 1,
            "{} events stored after {change} changes",
            hub.events.len()
        );
    }
}

// Release and take control changes times (one control event each)
// Even count leaves owner in control
fn churn_control(
    hub: &mut SessionHub<ScriptedWorker>,
    session: SessionId,
    owner: &ConnectionCredential,
    changes: u64,
) {
    for change in 0..changes {
        if change % 2 == 0 {
            hub.release_control(session, owner).unwrap();
        } else {
            hub.acquire_control(session, owner).unwrap();
        }
    }
}

// Read events until none left (must not overflow)
fn read_events(hub: &mut SessionHub<ScriptedWorker>, subscription: &mut Subscription) -> Vec<u64> {
    let mut read = Vec::new();
    loop {
        match hub.read(subscription).unwrap() {
            Delivery::Events(batch) if batch.is_empty() => return read,
            Delivery::Events(batch) => read.extend(seqs(&batch)),
            Delivery::Overflowed(notice) => panic!("overflowed: {notice:?}"),
        }
    }
}

fn overflow_of(
    hub: &mut SessionHub<ScriptedWorker>,
    subscription: &mut Subscription,
) -> OverflowNotice {
    match hub.read(subscription).unwrap() {
        Delivery::Overflowed(notice) => notice,
        Delivery::Events(events) => panic!("no overflow: {events:?}"),
    }
}

fn user_halt() -> WorkerCommand {
    WorkerCommand::Halt { timeout_ms: 100 }
}

// Stopped subscriber gets one notice: lost range, halts and recoveries
// missed before and after overflow, then nothing until it resubscribes
#[test]
fn a_stopped_subscriber_gets_one_overflow_notice_with_what_it_missed() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut stopped) = hub.subscribe(&ConnectionCredential::issue());
    let start = hub.last_event_seq();
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugHalt, user_halt())
        .unwrap();
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugStep,
        WorkerCommand::Step,
    )
    .unwrap();
    churn_control(&mut hub, session, &owner, OVERFLOW_LAG);
    // Overflowed: poll before notice reads nothing (never a gap)
    assert!(hub.poll(&mut stopped).unwrap().is_empty());
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugRun,
        WorkerCommand::Run,
    )
    .unwrap();
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugHalt, user_halt())
        .unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let notice = overflow_of(&mut hub, &mut stopped);
    assert_eq!(notice.first_lost, start + 1);
    assert_eq!(notice.last_lost, hub.last_event_seq());
    assert_eq!(
        notice.sessions,
        [MissedInSession {
            session_id: session,
            missed: Missed {
                halts: vec![(StopReason::UserHalt, 2), (StopReason::Step, 1)],
                recoveries: 1,
            },
        }]
    );
    assert_eq!(notice.other_sessions, Missed::default());
    // Subscription ended
    hub.acquire_control(session, &owner).unwrap();
    churn_control(&mut hub, session, &owner, 4);
    assert_eq!(
        hub.read(&mut stopped).unwrap(),
        Delivery::Events(Vec::new())
    );
}

// Reader keeping up or exactly OVERFLOW_LAG behind gets all, no notice
#[test]
fn a_reader_at_most_the_limit_behind_gets_every_event() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut keeping_up) = hub.subscribe(&ConnectionCredential::issue());
    let (_, mut at_limit) = hub.subscribe(&ConnectionCredential::issue());
    let start = hub.last_event_seq();
    let (mut kept, mut limited) = (Vec::new(), Vec::new());
    let batch = MAX_EVENTS_PER_POLL as u64;
    for _ in 0..3 {
        for _ in 0..OVERFLOW_LAG / batch {
            churn_control(&mut hub, session, &owner, batch);
            kept.extend(read_events(&mut hub, &mut keeping_up));
        }
        let read_up_to = limited.last().copied().unwrap_or(start);
        assert_eq!(hub.last_event_seq() - read_up_to, OVERFLOW_LAG);
        limited.extend(read_events(&mut hub, &mut at_limit));
    }
    let every: Vec<_> = (start + 1..=hub.last_event_seq()).collect();
    assert_eq!(kept, every);
    assert_eq!(limited, every);
}

// Overflow ends only that subscription, lease, queue, observers stay
// Other subscriber gets every event
#[test]
fn an_overflow_ends_only_that_subscription() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", Some("B"))]);
    let owner = ConnectionCredential::issue();
    let busy = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let elsewhere = attached_on(&mut hub, "b", &busy);
    let (_, mut stopped) = hub.subscribe(&owner);
    let (_, mut other) = hub.subscribe(&ConnectionCredential::issue());
    let observers = |hub: &SessionHub<_>| {
        hub.snapshots()
            .into_iter()
            .find(|snapshot| snapshot.session_id == session)
            .unwrap()
            .observers
    };
    let before = observers(&hub);
    hub.queue_operation(
        session,
        &owner,
        Method::DebugHalt,
        command_policy(&WorkerCommand::Halt { timeout_ms: 100 }),
    )
    .unwrap();
    let start = hub.last_event_seq();
    let batch = MAX_EVENTS_PER_POLL as u64;
    let mut read = Vec::new();
    for _ in 0..=OVERFLOW_LAG / batch {
        churn_control(&mut hub, elsewhere, &busy, batch);
        read.extend(read_events(&mut hub, &mut other));
    }
    overflow_of(&mut hub, &mut stopped);
    assert_eq!(hub.leases.owner(session), Some(owner.connection_id()));
    assert_eq!(hub.queued_len(session).unwrap(), 1);
    assert_eq!(observers(&hub), before);
    assert_eq!(read, (start + 1..=hub.last_event_seq()).collect::<Vec<_>>());
}

// After notice new subscribe gives snapshot, events follow gap-free
#[test]
fn a_resubscribe_after_an_overflow_continues_gap_free() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let reader = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut first) = hub.subscribe(&reader);
    churn_control(&mut hub, session, &owner, OVERFLOW_LAG + 2);
    overflow_of(&mut hub, &mut first);
    let (snapshots, mut fresh) = hub.subscribe(&reader);
    let start = hub.last_event_seq();
    assert_eq!(snapshots[0].event_seq, start);
    churn_control(&mut hub, session, &owner, 10);
    assert_eq!(
        read_events(&mut hub, &mut fresh),
        (start + 1..=hub.last_event_seq()).collect::<Vec<_>>()
    );
}

// Sessions past listed maximum
const FOLDED_SESSIONS: usize = 3;

// Notice lists MAX_OVERFLOW_SESSIONS sessions, rest folded in one total
// (counts add up)
#[test]
fn an_overflow_lists_the_session_maximum_and_folds_the_rest() {
    let count = MAX_OVERFLOW_SESSIONS + FOLDED_SESSIONS;
    let selectors: Vec<_> = (0..count).map(|n| format!("p{n}")).collect();
    let probes = selectors
        .iter()
        .map(|selector| probe(selector, Some(&selector.to_uppercase())))
        .collect();
    let mut hub = test_hub(probes);
    let owner = ConnectionCredential::issue();
    let sessions: Vec<_> = selectors
        .iter()
        .map(|selector| attached_on(&mut hub, selector, &owner))
        .collect();
    let (_, mut stopped) = hub.subscribe(&ConnectionCredential::issue());
    for session in &sessions {
        test_driver::handle_loss(&mut hub, *session, HubLoss::WorkerCrashed).unwrap();
        hub.acquire_control(*session, &owner).unwrap();
        test_driver::execute_command(&mut hub, *session, &owner, Method::DebugHalt, user_halt())
            .unwrap();
    }
    churn_control(&mut hub, sessions[0], &owner, OVERFLOW_LAG);
    let notice = overflow_of(&mut hub, &mut stopped);
    let once = Missed {
        halts: vec![(StopReason::UserHalt, 1)],
        recoveries: 1,
    };
    let listed: Vec<_> = notice
        .sessions
        .iter()
        .map(|listed| listed.session_id)
        .collect();
    assert_eq!(listed, sessions[..MAX_OVERFLOW_SESSIONS]);
    assert!(notice.sessions.iter().all(|listed| listed.missed == once));
    let folded = FOLDED_SESSIONS as u64;
    assert_eq!(
        notice.other_sessions,
        Missed {
            halts: vec![(StopReason::UserHalt, folded)],
            recoveries: folded,
        }
    );
    let recoveries = notice
        .sessions
        .iter()
        .map(|listed| listed.missed.recoveries)
        .sum::<u64>()
        + notice.other_sessions.recoveries;
    assert_eq!(recoveries, count as u64);
}

// One recovery event (steps reader lag by one)
fn one_recovery(hub: &mut SessionHub<ScriptedWorker>, session: SessionId) {
    hub.emit(
        session,
        SessionEventKind::Recovery {
            cause: HubLoss::WorkerCrashed,
        },
    )
    .unwrap();
}

fn notice_of(delivery: Delivery) -> Option<OverflowNotice> {
    match delivery {
        Delivery::Overflowed(notice) => Some(notice),
        Delivery::Events(_) => None,
    }
}

// Reader exactly OVERFLOW_LAG behind reads all, one more gives notice
// (only for that reader)
#[test]
fn an_overflow_starts_one_event_past_the_limit() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut at_limit) = hub.subscribe(&ConnectionCredential::issue());
    let (_, mut past_limit) = hub.subscribe(&ConnectionCredential::issue());
    let start = hub.last_event_seq();
    for _ in 0..OVERFLOW_LAG {
        one_recovery(&mut hub, session);
    }
    assert_eq!(hub.last_event_seq() - start, OVERFLOW_LAG);
    let mut read = Vec::new();
    loop {
        match hub.read(&mut at_limit).unwrap() {
            Delivery::Events(batch) if batch.is_empty() => break,
            Delivery::Events(batch) => read.extend(batch),
            Delivery::Overflowed(notice) => panic!("at the limit: {notice:?}"),
        }
    }
    assert_eq!(
        seqs(&read),
        (start + 1..=hub.last_event_seq()).collect::<Vec<_>>()
    );
    one_recovery(&mut hub, session);
    let notice = notice_of(hub.read(&mut past_limit).unwrap()).expect("one past the limit");
    assert_eq!(notice.first_lost, start + 1);
    assert_eq!(notice.last_lost, hub.last_event_seq());
    let one = hub.read(&mut at_limit).unwrap();
    assert!(
        matches!(one, Delivery::Events(ref batch) if batch.len() == 1),
        "the reader at the limit reads on"
    );
}

// Untaken notice keeps counting misses, disconnect drops it
// Resubscribe before taken replaces it with fresh gap-free start
#[test]
fn an_untaken_notice_keeps_counting_until_taken_dropped_or_replaced() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let counted = ConnectionCredential::issue();
    let gone = ConnectionCredential::issue();
    let renewed = ConnectionCredential::issue();
    let (_, mut counted_reads) = hub.subscribe(&counted);
    let (_, _gone_reads) = hub.subscribe(&gone);
    let (_, _first) = hub.subscribe(&renewed);
    let start = hub.last_event_seq();
    let extra = 25;
    for _ in 0..=OVERFLOW_LAG + extra {
        one_recovery(&mut hub, session);
    }
    // Stopped readers hold nothing once overflowed
    assert!(hub.events.is_empty(), "{} stored", hub.events.len());

    hub.disconnect(gone.connection_id()).unwrap();
    assert!(!hub.read_positions.contains_key(&gone.connection_id()));

    let (_, mut second) = hub.subscribe(&renewed);
    let fresh = hub.last_event_seq();
    one_recovery(&mut hub, session);
    let delivery = hub.read(&mut second).unwrap();
    assert!(
        matches!(delivery, Delivery::Events(ref batch) if seqs(batch) == vec![fresh + 1]),
        "a resubscribe replaces the untaken notice"
    );

    let notice = notice_of(hub.read(&mut counted_reads).unwrap()).expect("overflowed");
    assert_eq!(notice.first_lost, start + 1);
    assert_eq!(notice.last_lost, hub.last_event_seq());
    let recoveries = notice
        .sessions
        .iter()
        .map(|listed| listed.missed.recoveries)
        .sum::<u64>()
        + notice.other_sessions.recoveries;
    assert_eq!(recoveries, hub.last_event_seq() - start);
    assert!(!hub.read_positions.contains_key(&counted.connection_id()));
    assert!(matches!(
        hub.read(&mut counted_reads).unwrap(),
        Delivery::Events(ref batch) if batch.is_empty()
    ));
}

// Overflowed reader polls nothing while slower reader holds events
// (no gap, no stale events)
#[test]
fn an_overflowed_reader_polls_nothing_while_others_hold_events() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut stopped) = hub.subscribe(&ConnectionCredential::issue());
    for _ in 0..OVERFLOW_LAG / 2 {
        one_recovery(&mut hub, session);
    }
    let (_, mut live) = hub.subscribe(&ConnectionCredential::issue());
    let live_start = hub.last_event_seq();
    for _ in 0..=OVERFLOW_LAG / 2 {
        one_recovery(&mut hub, session);
    }
    assert!(!hub.events.is_empty(), "the live reader holds its events");
    assert!(hub.poll(&mut stopped).unwrap().is_empty());
    let mut read = Vec::new();
    loop {
        let batch = hub.poll(&mut live).unwrap();
        if batch.is_empty() {
            break;
        }
        read.extend(batch);
    }
    assert_eq!(
        seqs(&read),
        (live_start + 1..=hub.last_event_seq()).collect::<Vec<_>>()
    );
    assert!(notice_of(hub.read(&mut stopped).unwrap()).is_some());
}

// Gate stopping discovery or worker start until opi-hub mutex checked
// (from another thread)
#[derive(Debug, Clone)]
struct IoGate {
    entered: Arc<std::sync::Barrier>,
    leave: Arc<std::sync::Barrier>,
}

impl IoGate {
    fn new() -> Self {
        Self {
            entered: Arc::new(std::sync::Barrier::new(2)),
            leave: Arc::new(std::sync::Barrier::new(2)),
        }
    }

    fn pass(&self) {
        self.entered.wait();
        self.leave.wait();
    }
}

#[derive(Debug, Clone)]
struct GatedDiscovery {
    inner: ScriptedDiscoverySource,
    gate: IoGate,
}

impl DiscoverySource for GatedDiscovery {
    fn discover(&self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        self.gate.pass();
        self.inner.discover()
    }
}

#[derive(Debug, Clone)]
struct GatedWorkers {
    inner: ScriptedWorkerFactory,
    gate: IoGate,
}

impl test_driver::RttCommandLog for GatedWorkers {
    fn rtt_sent(&self) -> usize {
        self.inner.rtt_sent()
    }
}

impl SessionWorkerFactory for GatedWorkers {
    type Worker = <ScriptedWorkerFactory as SessionWorkerFactory>::Worker;

    fn start(&mut self, probe: &ProbeRecord) -> Result<Self::Worker, WorkerError> {
        self.gate.pass();
        self.inner.start(probe)
    }
}

#[test]
fn a_driver_attach_does_its_discovery_and_worker_start_with_the_hub_mutex_free() {
    const ATTACH_BOUND: Duration = Duration::from_secs(10);
    const HOLD: Duration = Duration::from_millis(20);
    let gate = IoGate::new();
    let hub = Arc::new(std::sync::Mutex::new(TestHub::new(
        GatedDiscovery {
            inner: ScriptedDiscoverySource::probes(vec![probe("a", Some("A"))]),
            gate: gate.clone(),
        },
        GatedWorkers {
            inner: ScriptedWorkerFactory::default(),
            gate: gate.clone(),
        },
    )));
    let (done, finished) = std::sync::mpsc::channel();
    let attaching = Arc::clone(&hub);
    std::thread::spawn(move || {
        let attached = test_driver::attach(&*attaching, "a", &ConnectionCredential::issue());
        let _ = done.send(attached);
    });
    for step in ["discovery", "worker start"] {
        gate.entered.wait();
        let other = Arc::clone(&hub);
        let held = std::thread::spawn(move || {
            let guard = other.try_lock();
            let free = guard.is_ok();
            std::thread::sleep(HOLD);
            free
        })
        .join()
        .unwrap();
        assert!(
            held,
            "the attach ran its {step} with the opi-hub mutex held"
        );
        gate.leave.wait();
    }
    let session = finished.recv_timeout(ATTACH_BOUND).unwrap().unwrap();
    assert_eq!(hub.lock().unwrap().snapshots()[0].session_id, session);
}

#[test]
fn a_driver_rebuild_that_finds_its_session_gone_stops_and_shuts_its_replacement_down() {
    const REBUILD_BOUND: Duration = Duration::from_secs(10);
    let gate = IoGate::new();
    let workers = ScriptedWorkerFactory::default();
    let script = Arc::clone(workers.script());
    let hub = Arc::new(std::sync::Mutex::new(TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe("a", Some("A"))]),
        GatedWorkers {
            inner: workers,
            gate: gate.clone(),
        },
    )));
    let owner = ConnectionCredential::issue();
    // Attach worker start passes gate too
    let attaching = Arc::clone(&hub);
    let credential = owner.clone();
    let attach = std::thread::spawn(move || test_driver::attach(&*attaching, "a", &credential));
    gate.entered.wait();
    gate.leave.wait();
    let session = attach.join().unwrap().unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let losing = Arc::clone(&hub);
    std::thread::spawn(move || {
        let lost = test_driver::handle_loss(&*losing, session, HubLoss::WorkerCrashed);
        let _ = done.send(lost);
    });
    // Replacement start waits at gate while session detached
    gate.entered.wait();
    // Loss released lease (owner takes it back to detach)
    let closed = {
        let mut held = hub.lock().unwrap();
        held.acquire_control(session, &owner).unwrap();
        held.close_without_worker(session, &owner).unwrap()
    };
    assert!(closed.is_some());
    assert_eq!(script.shutdowns(), 1);
    gate.leave.wait();
    finished.recv_timeout(REBUILD_BOUND).unwrap().unwrap();
    assert!(hub.lock().unwrap().snapshots().is_empty());
    assert_eq!(script.shutdowns(), 2);
}

#[test]
fn a_driver_attach_whose_attach_command_fails_shuts_its_worker_down_and_frees_the_probe() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let script = Arc::clone(hub.workers.script());
    script.set_attach(ScriptedAttach::Fails);
    let attached = test_driver::attach_target(
        &mut hub,
        "a",
        &ConnectionCredential::issue(),
        attach_command(),
    );
    assert!(
        matches!(attached, Err(SessionError::Worker(_))),
        "{attached:?}"
    );
    assert!(hub.snapshots().is_empty());
    assert_eq!(hub.reservations(), 0);
    assert_eq!(script.shutdowns(), 1);
}

// Failed random source
#[derive(Debug)]
struct NoSessionIds;

impl crate::SessionIdSource for NoSessionIds {
    fn next_id(&mut self) -> Result<SessionId, CoordinationError> {
        Err(CoordinationError::SessionIdUnavailable)
    }
}

#[test]
fn a_driver_attach_refused_at_install_shuts_its_worker_down() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]).with_session_ids(Box::new(NoSessionIds));
    let script = Arc::clone(hub.workers.script());
    let attached = test_driver::attach_target(
        &mut hub,
        "a",
        &ConnectionCredential::issue(),
        attach_command(),
    );
    assert!(
        matches!(
            attached,
            Err(SessionError::Coordination(
                CoordinationError::SessionIdUnavailable
            ))
        ),
        "{attached:?}"
    );
    assert!(hub.snapshots().is_empty());
    assert_eq!(hub.reservations(), 0);
    assert_eq!(script.shutdowns(), 1);
}

#[test]
fn an_attach_cancelled_after_its_worker_attached_shuts_that_worker_down() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let script = Arc::clone(hub.workers.script());
    let mut access = &mut hub;
    let (probe, reservation, _) = claim_probe(&mut access, "a").unwrap();
    let exchanged = std::cell::Cell::new(false);
    let attached = attach_claimed(
        &mut access,
        &mut Some(reservation),
        probe,
        &ConnectionCredential::issue(),
        |worker| {
            worker.execute(attach_command())?;
            exchanged.set(true);
            Ok(Attachment::default())
        },
        || true,
        |_, _| panic!("cancelled attach installed"),
        true,
    );
    assert!(exchanged.get());
    assert!(
        matches!(attached, Err(AttachFailure::Cancelled)),
        "{attached:?}"
    );
    assert!(hub.snapshots().is_empty());
    assert_eq!(hub.reservations(), 0);
    assert_eq!(script.shutdowns(), 1);
}

#[test]
fn a_driver_rebuild_whose_start_fails_after_a_detach_ends_with_the_loss_alone() {
    const REBUILD_BOUND: Duration = Duration::from_secs(10);
    let gate = IoGate::new();
    let workers = ScriptedWorkerFactory::default();
    let script = Arc::clone(workers.script());
    let hub = Arc::new(std::sync::Mutex::new(TestHub::new(
        ScriptedDiscoverySource::probes(vec![probe("a", Some("A"))]),
        GatedWorkers {
            inner: workers,
            gate: gate.clone(),
        },
    )));
    let owner = ConnectionCredential::issue();
    let attaching = Arc::clone(&hub);
    let credential = owner.clone();
    let attach = std::thread::spawn(move || test_driver::attach(&*attaching, "a", &credential));
    gate.entered.wait();
    gate.leave.wait();
    let session = attach.join().unwrap().unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let losing = Arc::clone(&hub);
    std::thread::spawn(move || {
        let lost = test_driver::handle_loss(&*losing, session, HubLoss::WorkerCrashed);
        let _ = done.send(lost);
    });
    // Replacement start waits at gate while session detached, then fails
    gate.entered.wait();
    {
        let mut held = hub.lock().unwrap();
        held.acquire_control(session, &owner).unwrap();
        assert!(
            held.close_without_worker(session, &owner)
                .unwrap()
                .is_some()
        );
    }
    script.set_start_fails(true);
    gate.leave.wait();
    // No error abandoning rebuild of closed session
    let lost = finished.recv_timeout(REBUILD_BOUND).unwrap();
    assert!(lost.is_ok(), "{lost:?}");
    assert!(hub.lock().unwrap().snapshots().is_empty());
    // Old worker stopped, no replacement started
    assert_eq!(script.shutdowns(), 1);
}

// One of each worker command (protocol declared order)
#[allow(
    clippy::too_many_lines,
    reason = "one row per worker command, read as a list"
)]
fn every_worker_command() -> Vec<(&'static str, WorkerCommand)> {
    vec![
        ("Hello", WorkerCommand::Hello { parent_pid: 1 }),
        ("Attach", attach_command()),
        ("Detach", WorkerCommand::Detach),
        ("Halt", WorkerCommand::Halt { timeout_ms: 100 }),
        ("Run", WorkerCommand::Run),
        ("Step", WorkerCommand::Step),
        ("Reset", WorkerCommand::Reset),
        ("ResetHalt", WorkerCommand::ResetHalt { timeout_ms: 100 }),
        (
            "ReadMemory",
            WorkerCommand::ReadMemory {
                address: 0x2000_0000,
                length: 4,
                access_width: None,
            },
        ),
        (
            "WriteMemory",
            WorkerCommand::WriteMemory {
                address: 0x2000_0000,
                data: vec![0],
                access_width: None,
            },
        ),
        (
            "ReadRegister",
            WorkerCommand::ReadRegister { name: "r0".into() },
        ),
        (
            "WriteRegister",
            WorkerCommand::WriteRegister {
                name: "r0".into(),
                value: 0,
            },
        ),
        ("ListRegisters", WorkerCommand::ListRegisters),
        ("DescribeTarget", WorkerCommand::DescribeTarget),
        (
            "BreakpointSet",
            WorkerCommand::BreakpointSet {
                address: 0x10,
                kind: BreakpointKind::Hardware,
            },
        ),
        (
            "BreakpointClear",
            WorkerCommand::BreakpointClear { address: 0x10 },
        ),
        (
            "WatchpointSet",
            WorkerCommand::WatchpointSet {
                address: 0x2000_0000,
                access: WatchAccess::Write,
                length: WATCH_WORD,
            },
        ),
        (
            "WatchpointClear",
            WorkerCommand::WatchpointClear {
                address: 0x2000_0000,
            },
        ),
        ("FlashProgram", program_command()),
        ("FlashErase", main_erase()),
        (
            "Cancel",
            WorkerCommand::Cancel {
                target_request_id: 1,
            },
        ),
        ("Shutdown", WorkerCommand::Shutdown),
        (
            "Detect",
            WorkerCommand::Detect {
                transport: Some(TargetTransport::Swd),
            },
        ),
        ("Status", WorkerCommand::Status),
        ("RttAttach", WorkerCommand::RttAttach { scan: RttScan::Ram }),
        (
            "RttPoll",
            WorkerCommand::RttPoll {
                channel: 0,
                max_bytes: RttReadBytes::new(64).unwrap(),
            },
        ),
        (
            "RttWrite",
            WorkerCommand::RttWrite {
                channel: 0,
                data: RttWriteData::new(vec![0]).unwrap(),
            },
        ),
        (
            "FlashEraseRange",
            WorkerCommand::FlashEraseRange {
                address: 0x0800_0000,
                length: 0x800,
            },
        ),
        (
            "LoadDebugInfo",
            WorkerCommand::LoadDebugInfo {
                elf_path: "/tmp/debug.elf".into(),
            },
        ),
        ("StackTrace", WorkerCommand::StackTrace { max_frames: 1 }),
        (
            "FlashVerify",
            WorkerCommand::FlashVerify {
                image_path: "/tmp/image.bin".into(),
                format: opi_protocol::ImageFormat::Raw,
                base_address: Some(0x0800_0000),
                skip_sections: Vec::new(),
            },
        ),
    ]
}

// Place of each command in the list above (new command needs one, so
// the list cannot miss it)
fn worker_command_place(command: &WorkerCommand) -> usize {
    match command {
        WorkerCommand::Hello { .. } => 0,
        WorkerCommand::Attach { .. } => 1,
        WorkerCommand::Detach => 2,
        WorkerCommand::Halt { .. } => 3,
        WorkerCommand::Run => 4,
        WorkerCommand::Step => 5,
        WorkerCommand::Reset => 6,
        WorkerCommand::ResetHalt { .. } => 7,
        WorkerCommand::ReadMemory { .. } => 8,
        WorkerCommand::WriteMemory { .. } => 9,
        WorkerCommand::ReadRegister { .. } => 10,
        WorkerCommand::WriteRegister { .. } => 11,
        WorkerCommand::ListRegisters => 12,
        WorkerCommand::DescribeTarget => 13,
        WorkerCommand::BreakpointSet { .. } => 14,
        WorkerCommand::BreakpointClear { .. } => 15,
        WorkerCommand::WatchpointSet { .. } => 16,
        WorkerCommand::WatchpointClear { .. } => 17,
        WorkerCommand::FlashProgram { .. } => 18,
        WorkerCommand::FlashErase { .. } => 19,
        WorkerCommand::Cancel { .. } => 20,
        WorkerCommand::Shutdown => 21,
        WorkerCommand::Detect { .. } => 22,
        WorkerCommand::Status => 23,
        WorkerCommand::RttAttach { .. } => 24,
        WorkerCommand::RttPoll { .. } => 25,
        WorkerCommand::RttWrite { .. } => 26,
        WorkerCommand::FlashEraseRange { .. } => 27,
        WorkerCommand::LoadDebugInfo { .. } => 28,
        WorkerCommand::StackTrace { .. } => 29,
        WorkerCommand::FlashVerify { .. } => 30,
    }
}

#[test]
fn every_worker_command_has_its_session_policy() {
    use ExecutionEffect::{Halts, None, Read, Resets, Resumes};
    let policy = |destructive, lease_free_read, owned_change, effect| CommandPolicy {
        destructive,
        lease_free_read,
        owned_change,
        effect,
        rtt_after: RttAfter::Nothing,
    };
    // Name, destructive, lease-free read, owned change, execution effect
    // Only halt drains RTT before freeing, refused RTT write drops handle
    let expected = [
        ("Hello", policy(false, false, false, None)),
        ("Attach", policy(false, false, false, None)),
        ("Detach", policy(false, false, false, None)),
        (
            "Halt",
            CommandPolicy {
                rtt_after: RttAfter::CatchUp,
                ..policy(false, false, false, Halts)
            },
        ),
        ("Run", policy(false, false, false, Resumes)),
        ("Step", policy(false, false, false, Halts)),
        ("Reset", policy(false, false, false, Resets)),
        ("ResetHalt", policy(false, false, false, Halts)),
        ("ReadMemory", policy(false, true, false, None)),
        ("WriteMemory", policy(false, false, false, None)),
        ("ReadRegister", policy(false, true, false, None)),
        ("WriteRegister", policy(false, false, false, None)),
        ("ListRegisters", policy(false, true, false, None)),
        ("DescribeTarget", policy(false, true, false, None)),
        ("BreakpointSet", policy(false, false, true, None)),
        ("BreakpointClear", policy(false, false, true, None)),
        ("WatchpointSet", policy(false, false, true, None)),
        ("WatchpointClear", policy(false, false, true, None)),
        ("FlashProgram", policy(true, false, false, Read)),
        ("FlashErase", policy(true, false, false, Read)),
        ("Cancel", policy(false, false, false, None)),
        ("Shutdown", policy(false, false, false, None)),
        ("Detect", policy(false, false, false, None)),
        ("Status", policy(false, false, false, None)),
        // RTT drain reads without the lease, a down channel write needs it
        ("RttAttach", policy(false, true, false, None)),
        ("RttPoll", policy(false, true, false, None)),
        (
            "RttWrite",
            CommandPolicy {
                rtt_after: RttAfter::DropOnRefusal,
                ..policy(false, false, false, None)
            },
        ),
        ("FlashEraseRange", policy(true, false, false, Read)),
        // Plain: lease or one-shot, no flash gate, no core effect
        ("LoadDebugInfo", policy(false, false, false, None)),
        ("StackTrace", policy(false, true, false, None)),
        ("FlashVerify", policy(true, false, false, Read)),
    ];
    let commands = every_worker_command();
    assert_eq!(commands.len(), 31);
    for (index, (name, command)) in commands.iter().enumerate() {
        assert_eq!(worker_command_place(command), index, "{name}");
    }
    assert_eq!(expected.len(), commands.len());
    for ((name, command), (expected_name, expected)) in commands.into_iter().zip(expected) {
        assert_eq!(name, expected_name);
        assert_eq!(command_policy(&command), expected, "{name}");
        assert_eq!(execution_effect(&command), expected.effect, "{name}");
    }
}

// Test driver flash records worker reports as RPC path does
// FlashProgress between issue and result, worker order, fill dropped
#[test]
fn the_test_drivers_flash_records_its_progress_between_issue_and_result() {
    use opi_protocol::FlashStage;
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let id = mutation_session(
        &mut hub,
        &owner,
        Some(with_confidence(Some(IdentityConfidence::Resolved))),
    );
    let report = |stage, bytes_done| WorkerReply::FlashProgress {
        stage,
        bytes_done,
        total_bytes: 4,
    };
    hub.workers.script().set_flash_progress(vec![
        report(FlashStage::Fill, 0),
        report(FlashStage::Erase, 0),
        report(FlashStage::Program, 4),
        report(FlashStage::Verify, 4),
    ]);
    let before = hub.events.len();
    test_driver::execute_command(
        &mut hub,
        id,
        &owner,
        Method::FlashProgram,
        program_command(),
    )
    .unwrap();
    let recorded = &hub.events[before..];
    let SessionEventKind::OperationIssued { operation_id, .. } = recorded[0].kind else {
        panic!("{recorded:?}");
    };
    let progress = |stage, bytes_done| SessionEventKind::FlashProgress {
        operation_id,
        stage,
        bytes_done,
        total_bytes: 4,
    };
    let kinds: Vec<&SessionEventKind> = recorded.iter().map(|event| &event.kind).collect();
    assert_eq!(kinds.len(), 5, "{recorded:?}");
    assert_eq!(
        kinds[1..4],
        [
            &progress(FlashProgressStage::Erase, 0),
            &progress(FlashProgressStage::Program, 4),
            &progress(FlashProgressStage::Verify, 4),
        ],
        "{recorded:?}"
    );
    assert!(
        matches!(kinds[4], SessionEventKind::OperationResult { operation_id: done, .. } if *done == operation_id),
        "{recorded:?}"
    );
    for pair in recorded.windows(2) {
        assert_eq!(pair[1].event_seq, pair[0].event_seq + 1, "{recorded:?}");
    }
}

// Flash, erase and memory commands get the worker watch (cancel line)
// A halt has no stop point, so it runs plain
#[test]
fn a_flash_an_erase_and_memory_commands_are_watched_for_a_cancel_line() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let id = mutation_session(
        &mut hub,
        &owner,
        Some(with_confidence(Some(IdentityConfidence::Resolved))),
    );
    test_driver::execute_command(&mut hub, id, &owner, Method::DebugHalt, user_halt()).unwrap();
    assert!(hub.workers.script().watched().is_empty());
    test_driver::execute_command(
        &mut hub,
        id,
        &owner,
        Method::FlashProgram,
        program_command(),
    )
    .unwrap();
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    test_driver::execute_authorized(
        &mut hub,
        id,
        &owner,
        Method::FlashErase,
        main_erase(),
        Some(&token),
    )
    .unwrap();
    let write = WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![0; 4],
        access_width: None,
    };
    test_driver::execute_command(
        &mut hub,
        id,
        &owner,
        Method::DebugReadMemory,
        read_command(),
    )
    .unwrap();
    test_driver::execute_command(
        &mut hub,
        id,
        &owner,
        Method::DebugWriteMemory,
        write.clone(),
    )
    .unwrap();
    assert_eq!(
        hub.workers.script().watched(),
        [program_command(), main_erase(), read_command(), write]
    );
}

// Session on probe a, resolved target programmable, halted by controller
fn halted_flash_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    let target = with_confidence(Some(IdentityConfidence::Resolved));
    let session = mutation_session(hub, owner, Some(target));
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    test_driver::execute_command(&mut *hub, session, owner, Method::DebugHalt, halt).unwrap();
    session
}

// Flash reply stands whatever status after it gives
// Refused status changes nothing, malformed is loss after flash result
#[test]
fn a_failed_status_after_a_flash_leaves_its_reply() {
    let user_halt = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = halted_flash_session(&mut hub, &owner);
    let (_, mut subscription) = hub.subscribe(&owner);
    hub.workers.script().set_status(Err(WorkerError::Typed {
        code: WorkerErrorCode::CoreStateUnknown,
        message: "scripted".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }));
    let (_, reply) = test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::FlashProgram,
        program_command(),
    )
    .unwrap();
    assert!(
        matches!(
            reply,
            WorkerReply::Ack {
                stop_reason: None,
                ..
            }
        ),
        "{reply:?}"
    );
    let commands = hub.workers.script().commands();
    assert!(
        matches!(
            commands.as_slice(),
            [
                ..,
                WorkerCommand::FlashProgram { .. },
                WorkerCommand::Status
            ]
        ),
        "{commands:?}"
    );
    assert_eq!(execution_now(&hub, session), user_halt);
    let kinds: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .map(|event| event.kind)
        .collect();
    assert!(
        !kinds
            .iter()
            .any(|kind| matches!(kind, SessionEventKind::StateChanged { .. })),
        "{kinds:?}"
    );
    hub.workers
        .script()
        .set_status(Err(WorkerError::Malformed("scripted".into())));
    let starts = hub.workers.starts();
    let (_, reply) = test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::FlashProgram,
        program_command(),
    )
    .unwrap();
    assert!(
        matches!(
            reply,
            WorkerReply::Ack {
                stop_reason: None,
                ..
            }
        ),
        "{reply:?}"
    );
    assert_eq!(hub.workers.starts(), starts + 1);
    let kinds: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .map(|event| event.kind)
        .collect();
    let result_at = kinds
        .iter()
        .position(|kind| matches!(kind, SessionEventKind::OperationResult { .. }));
    let recovery_at = kinds
        .iter()
        .position(|kind| matches!(kind, SessionEventKind::Recovery { .. }));
    assert!(result_at.is_some() && recovery_at > result_at, "{kinds:?}");
}

// Erase keeps the core, so it records the reason status reports after
// One state event after result
#[test]
fn an_erase_records_the_core_state_its_status_reports() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let target = with_confidence(Some(IdentityConfidence::Resolved));
    let session = mutation_session(&mut hub, &owner, Some(target));
    assert_eq!(execution_now(&hub, session), CoreExecution::Running);
    let (_, mut subscription) = hub.subscribe(&owner);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::execute_authorized(
        &mut hub,
        session,
        &owner,
        Method::FlashErase,
        main_erase(),
        Some(&erase_token("STM32F072RB", FlashRegion::Main)),
    )
    .unwrap();
    let breakpoint = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    assert_eq!(execution_now(&hub, session), breakpoint);
    let kinds: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .map(kind_and_execution)
        .collect();
    let state_changes = kinds
        .iter()
        .filter(|(kind, _)| matches!(kind, SessionEventKind::StateChanged { .. }))
        .count();
    assert_eq!(state_changes, 1, "{kinds:?}");
    let result_at = kinds
        .iter()
        .position(|(kind, _)| matches!(kind, SessionEventKind::OperationResult { .. }));
    assert!(result_at.is_some(), "{kinds:?}");
    assert!(
        matches!(
            kinds.last(),
            Some((SessionEventKind::StateChanged { .. }, execution)) if *execution == Some(breakpoint)
        ),
        "{kinds:?}"
    );
}

// Erase that kept the core reads its status (one event)
#[test]
fn an_erase_that_kept_the_core_reads_its_status() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = halted_flash_session(&mut hub, &owner);
    assert_eq!(
        execution_now(&hub, session),
        CoreExecution::Halted {
            stop_reason: StopReason::UserHalt
        }
    );
    let (_, mut subscription) = hub.subscribe(&owner);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::execute_authorized(
        &mut hub,
        session,
        &owner,
        Method::FlashErase,
        main_erase(),
        Some(&erase_token("STM32F072RB", FlashRegion::Main)),
    )
    .unwrap();
    let breakpoint = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    assert_eq!(execution_now(&hub, session), breakpoint);
    let changes: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .filter(|event| matches!(event.kind, SessionEventKind::StateChanged { .. }))
        .map(|event| stored_status(&event).map(|status| status.execution))
        .collect();
    assert_eq!(changes, [Some(breakpoint)]);
}

// Flash result with restarted and warnings as given
fn flash_result(restarted: bool, warnings: &[&str]) -> WorkerReply {
    WorkerReply::FlashResult {
        bytes_written: 0,
        outcome: opi_protocol::FlashOutcome::Programmed,
        restarted,
        rtt_control_block: None,
        lowest_address: None,
        warnings: warnings.iter().map(|line| (*line).to_owned()).collect(),
        reset_halted: false,
        verify_effect: None,
    }
}

// Flash result of a program that left the core at its reset halt
fn flash_left_at_reset() -> WorkerReply {
    let mut reply = flash_result(false, &[]);
    if let WorkerReply::FlashResult { reset_halted, .. } = &mut reply {
        *reset_halted = true;
    }
    reply
}

// Erase kept only on a result without fallback, restart as replied
// (a program asked to run that did not restart is RunMissed)
#[test]
fn flash_restart_of_reads_the_method_and_reply() {
    use FlashRestart::{CoreKept, NotRestarted, Restarted, RunMissed};
    use Method::{FlashErase as Erase, FlashProgram as Program};
    let failed = WorkerReply::Error {
        code: opi_protocol::WorkerErrorCode::FlashEraseFailed,
        message: "erase failed".into(),
        target_state_uncertain: opi_protocol::TargetStateKnowledge::Uncertain,
        flash_unchanged: false,
        verify_effect: None,
    };
    let fallback = opi_protocol::FALLBACK_ERASE_WARNING;
    let ack = WorkerReply::Ack {
        stop_reason: None,
        watchpoints: Vec::new(),
        semihosting: None,
    };
    let verify_failed = WorkerReply::FlashResult {
        bytes_written: 0,
        outcome: opi_protocol::FlashOutcome::VerifyFailed,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: Vec::new(),
        reset_halted: false,
        verify_effect: None,
    };
    let timeout = || Err(WorkerError::Timeout);
    // (method, run reset asked, reply, restart)
    let rows: [(Method, bool, Result<WorkerReply, WorkerError>, FlashRestart); 18] = [
        (Erase, false, Ok(flash_result(false, &[])), CoreKept),
        (
            Erase,
            false,
            Ok(flash_result(false, &[fallback])),
            NotRestarted,
        ),
        (
            Erase,
            false,
            Ok(flash_result(false, &["other erase line"])),
            CoreKept,
        ),
        (Erase, false, Ok(ack.clone()), NotRestarted),
        (Erase, false, timeout(), NotRestarted),
        (Erase, false, Ok(failed), NotRestarted),
        (Program, false, Ok(flash_result(true, &[])), Restarted),
        (Program, false, Ok(flash_result(false, &[])), NotRestarted),
        (Program, false, Ok(ack.clone()), NotRestarted),
        (Program, false, timeout(), NotRestarted),
        (Program, true, Ok(flash_result(false, &[])), RunMissed),
        (Program, true, Ok(verify_failed), RunMissed),
        (Program, true, Ok(flash_result(true, &[])), Restarted),
        (Program, true, Ok(ack.clone()), NotRestarted),
        (Program, true, timeout(), NotRestarted),
        // Run reset does not reach an erase
        (Erase, true, Ok(flash_result(false, &[])), CoreKept),
        (
            Erase,
            true,
            Ok(flash_result(false, &[fallback])),
            NotRestarted,
        ),
        (Method::DebugHalt, false, Ok(ack), NotRestarted),
    ];
    for (method, run_reset, replied, restart) in rows {
        assert_eq!(
            FlashRestart::of(method, run_reset, &replied),
            restart,
            "{method:?} run_reset {run_reset} {replied:?}"
        );
    }
}

// Program the worker says restarted reads the halt its status reports
// (breakpoint replaces the user halt, one state event)
#[test]
fn a_restarted_program_from_a_user_halt_reads_the_breakpoint_its_status_reports() {
    let breakpoint = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    assert_eq!(
        program_from_a_user_halt(opi_protocol::ResetAfterProgram::Run, true),
        [Some(breakpoint)]
    );
}

// Program asked to run that did not restart reads the halt its
// status reports (breakpoint replaces the user halt)
#[test]
fn a_program_whose_run_reset_did_not_happen_reads_the_breakpoint_its_status_reports() {
    let breakpoint = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    assert_eq!(
        program_from_a_user_halt(opi_protocol::ResetAfterProgram::Run, false),
        [Some(breakpoint)]
    );
}

// Program asked to halt reads reset whatever its status reports
#[test]
fn a_program_asked_to_halt_reads_reset_when_its_status_reports_a_breakpoint() {
    let reset = CoreExecution::Halted {
        stop_reason: StopReason::Reset,
    };
    assert_eq!(
        program_from_a_user_halt(opi_protocol::ResetAfterProgram::Halt, false),
        [Some(reset)]
    );
}

// Program from debug.halt with breakpoint status, given reset and reply
//   return: state changes after it (session ends at the last)
fn program_from_a_user_halt(
    reset: opi_protocol::ResetAfterProgram,
    restarted: bool,
) -> Vec<Option<CoreExecution>> {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = halted_flash_session(&mut hub, &owner);
    assert_eq!(
        execution_now(&hub, session),
        CoreExecution::Halted {
            stop_reason: StopReason::UserHalt
        }
    );
    let (_, mut subscription) = hub.subscribe(&owner);
    hub.workers
        .script()
        .set_program_reply(WorkerReply::FlashResult {
            bytes_written: 1,
            outcome: opi_protocol::FlashOutcome::Verified,
            restarted,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: reset == opi_protocol::ResetAfterProgram::Halt,
            verify_effect: None,
        });
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    let mut command = program_command();
    if let WorkerCommand::FlashProgram { reset: asked, .. } = &mut command {
        *asked = reset;
    }
    test_driver::execute_command(&mut hub, session, &owner, Method::FlashProgram, command).unwrap();
    let changes: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .filter(|event| matches!(event.kind, SessionEventKind::StateChanged { .. }))
        .map(|event| stored_status(&event).map(|status| status.execution))
        .collect();
    assert_eq!(changes.last(), Some(&Some(execution_now(&hub, session))));
    changes
}

// Session on probe a, resolved target programmable, attached by attach
fn flash_session_attached_by(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
    attach: WorkerCommand,
) -> SessionId {
    let reservation = test_driver::reserve_probe(&mut *hub, "a").unwrap();
    let record = discovered(hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut *hub, &reservation, &record).unwrap();
    hub.install_reserved(
        reservation,
        record,
        Attachment {
            target: Some(with_confidence(Some(IdentityConfidence::Resolved))),
            // Facts of the scripted attach (with its default flash step)
            facts: Some(SessionFacts {
                under_reset: matches!(
                    attach,
                    WorkerCommand::Attach {
                        under_reset: true,
                        ..
                    }
                ),
                ..echo_facts()
            }),
            command: Some(attach),
            reported: None,
        },
        worker,
        owner,
        true,
    )
    .unwrap()
}

// Lost flash rebuilds session (unknown if flash reset core before loss)
// The rebuild attaches hot, so an under-reset session reads unknown too
#[test]
fn a_lost_flash_reads_an_unknown_halt_whatever_the_first_attach_asked() {
    for attach in [attach_command(), under_reset_attach()] {
        let stop_reason = StopReason::Unknown;
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = flash_session_attached_by(&mut hub, &owner, attach.clone());
        hub.workers.script().set_status(Ok(WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason: Some(StopReason::Breakpoint),
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }));
        hub.workers.script().set_lose_commands(true);
        let starts = hub.workers.starts();
        let lost = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::FlashProgram,
            program_command(),
        );
        assert!(
            matches!(
                lost,
                Err(SessionError::Worker(WorkerError::Typed {
                    code: WorkerErrorCode::FlashFailed,
                    target_state_uncertain: TargetStateKnowledge::Uncertain,
                    ..
                }))
            ),
            "{attach:?}: {lost:?}"
        );
        assert_eq!(hub.workers.starts(), starts + 1, "{attach:?}");
        assert_eq!(
            state_of(&hub, session),
            SessionState::Connected,
            "{attach:?}"
        );
        assert_eq!(
            execution_now(&hub, session),
            CoreExecution::Halted { stop_reason },
            "{attach:?}"
        );
    }
}

// Target-refused flash touched nothing (debug.halt reason kept)
// Any later status reported, no state event sent
#[test]
fn a_flash_refused_known_keeps_the_earlier_halt_reason() {
    let user_halt = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = halted_flash_session(&mut hub, &owner);
    assert_eq!(execution_now(&hub, session), user_halt);
    let (_, mut subscription) = hub.subscribe(&owner);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    hub.workers.script().set_refuse_flash(true);
    let refused = test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::FlashProgram,
        program_command(),
    );
    assert!(
        matches!(
            refused,
            Err(SessionError::Worker(WorkerError::Typed {
                target_state_uncertain: TargetStateKnowledge::Known,
                ..
            }))
        ),
        "{refused:?}"
    );
    assert_eq!(execution_now(&hub, session), user_halt);
    let kinds: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .map(|event| event.kind)
        .collect();
    assert!(
        !kinds
            .iter()
            .any(|kind| matches!(kind, SessionEventKind::StateChanged { .. })),
        "{kinds:?}"
    );
}

// Only lost flash drops halt reason
// Rebuild after lost read, status or no exchange: reported breakpoint
#[test]
fn a_rebuild_after_a_non_flash_loss_keeps_the_reported_breakpoint() {
    let breakpoint = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    for lost in ["read", "status", "none"] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let target = with_confidence(Some(IdentityConfidence::Resolved));
        let session = mutation_session(&mut hub, &owner, Some(target));
        hub.workers.script().set_status(Ok(WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason: Some(StopReason::Breakpoint),
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }));
        let starts = hub.workers.starts();
        match lost {
            "read" => {
                hub.workers.script().set_lose_commands(true);
                let read = test_driver::execute_command(
                    &mut hub,
                    session,
                    &owner,
                    Method::DebugReadMemory,
                    read_command(),
                );
                assert!(
                    matches!(
                        read,
                        Err(SessionError::Worker(WorkerError::Typed {
                            target_state_uncertain: TargetStateKnowledge::Uncertain,
                            ..
                        }))
                    ),
                    "{read:?}"
                );
            }
            "status" => {
                hub.workers.script().lose_next_status();
                let _ = test_driver::refresh_status(&mut hub, session, &owner);
                let statuses = hub
                    .workers
                    .script()
                    .commands()
                    .into_iter()
                    .filter(|command| matches!(command, WorkerCommand::Status))
                    .count();
                // Lost status and replacement status
                assert_eq!(statuses, 2);
            }
            _ => test_driver::handle_loss(&mut hub, session, HubLoss::OutcomeUncertain).unwrap(),
        }
        assert_eq!(hub.workers.starts(), starts + 1, "{lost}");
        assert_eq!(state_of(&hub, session), SessionState::Connected, "{lost}");
        assert_eq!(execution_now(&hub, session), breakpoint, "{lost}");
    }
}

// Status follows only flash worker answered
// hub-refused erase (no token) sends nothing, worker refusal gets status
#[test]
fn a_status_follows_a_flash_only_when_the_worker_answered_it() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let target = with_confidence(Some(IdentityConfidence::Resolved));
    let session = mutation_session(&mut hub, &owner, Some(target));
    let before = hub.workers.script().commands();
    assert_eq!(
        test_driver::execute_authorized(
            &mut hub,
            session,
            &owner,
            Method::FlashErase,
            main_erase(),
            None
        ),
        Err(SessionError::MutationRefused(
            MutationRefusal::EraseTokenMismatch
        ))
    );
    assert_eq!(hub.workers.script().commands(), before);
    hub.workers.script().set_refuse_flash(true);
    let refused = test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::FlashProgram,
        program_command(),
    );
    assert!(
        matches!(
            refused,
            Err(SessionError::Worker(WorkerError::Typed { .. }))
        ),
        "{refused:?}"
    );
    let commands = hub.workers.script().commands();
    assert!(
        matches!(
            &commands[before.len()..],
            [WorkerCommand::FlashProgram { .. }, WorkerCommand::Status]
        ),
        "{commands:?}"
    );
}

// Loopback address as attach binds it (lib tests open no socket)
fn gdb_address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

// Session of owner with recorded GDB door
fn session_with_gdb_door(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> (SessionId, GdbEndpoint) {
    let session = test_driver::attach(&mut *hub, "a", owner).unwrap();
    hub.open_gdb_door(session, gdb_address(50001), false);
    let door = hub.gdb_endpoint(session).unwrap();
    (session, door)
}

// Snapshot status of session
fn status_of_session(hub: &SessionHub<ScriptedWorker>, session: SessionId) -> SessionStatus {
    hub.snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap()
        .status()
}

// No door until recorded, then every connection reads same address
// Status shows it, other session door own, closed is UnknownSession
#[test]
fn a_sessions_gdb_door_reads_the_same_for_every_connection_and_shows_in_its_status() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    assert_eq!(hub.gdb_door(session, None), Ok(None));
    assert_eq!(hub.gdb_endpoint(session), None);
    assert_eq!(status_of_session(&hub, session).gdb_address, None);
    let id = hub.open_gdb_door(session, gdb_address(50002), false);
    assert_eq!(hub.gdb_door(session, None), Ok(Some(gdb_address(50002))));
    assert_eq!(hub.gdb_door(session, None), Ok(Some(gdb_address(50002))));
    assert_eq!(
        hub.gdb_endpoint(session),
        Some(GdbEndpoint {
            id,
            address: gdb_address(50002),
            label: None,
            port_fallback: false,
        })
    );
    assert_eq!(
        status_of_session(&hub, session).gdb_address,
        Some(gdb_address(50002))
    );
    let other = test_driver::attach(&mut hub, "b", &owner).unwrap();
    let second = hub.open_gdb_door(other, gdb_address(50003), false);
    assert_ne!(second, id);
    assert_eq!(hub.gdb_door(session, None), Ok(Some(gdb_address(50002))));
    hub.close_session(other).unwrap();
    assert_eq!(hub.gdb_door(other, None), Err(SessionError::UnknownSession));
    assert_eq!(
        hub.gdb_door(other, Some("bench-gdb")),
        Err(SessionError::UnknownSession)
    );
}

// Door label kept whole as sent until GDB enters
// Later label replaces it, read without one leaves it
#[test]
fn a_door_label_is_kept_as_sent_until_replaced() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, _) = session_with_gdb_door(&mut hub, &owner);
    let long = "é".repeat(40);
    hub.gdb_door(session, Some(&long)).unwrap();
    assert_eq!(hub.gdb_endpoint(session).unwrap().label, Some(long));
    hub.gdb_door(session, Some("bench-gdb")).unwrap();
    hub.gdb_door(session, None).unwrap();
    assert_eq!(
        hub.gdb_endpoint(session).unwrap().label.as_deref(),
        Some("bench-gdb")
    );
}

// Door survives every control change (release, disconnect, force)
#[test]
fn the_controllers_release_keeps_the_gdb_door() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, door) = session_with_gdb_door(&mut hub, &owner);
    hub.release_control(session, &owner).unwrap();
    assert_eq!(hub.gdb_endpoint(session), Some(door));
}

#[test]
fn the_controllers_disconnect_keeps_the_gdb_door() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, door) = session_with_gdb_door(&mut hub, &owner);
    hub.disconnect(owner.connection_id()).unwrap();
    assert_eq!(hub.gdb_endpoint(session), Some(door));
}

#[test]
fn another_connections_force_keeps_the_gdb_door() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let taker = ConnectionCredential::issue();
    let (session, door) = session_with_gdb_door(&mut hub, &owner);
    hub.force_control(session, &taker, Some("bench reset".into()))
        .unwrap();
    assert_eq!(hub.gdb_endpoint(session), Some(door));
}

#[test]
fn closing_the_session_closes_its_gdb_endpoint() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, _) = session_with_gdb_door(&mut hub, &owner);
    hub.close_session(session).unwrap();
    assert_eq!(hub.gdb_endpoint(session), None);
}

#[test]
fn a_loss_closes_the_gdb_endpoint() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, _) = session_with_gdb_door(&mut hub, &owner);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(hub.gdb_endpoint(session), None);
}

// Loss keeping worker (cancel or disconnect) takes control, keeps door
// Same id, status still shows address
#[test]
fn a_loss_that_keeps_the_worker_keeps_the_gdb_door() {
    for cause in [HubLoss::OperationCancelled, HubLoss::ClientDisconnected] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let (session, door) = session_with_gdb_door(&mut hub, &owner);
        test_driver::handle_loss(&mut hub, session, cause).unwrap();
        assert_eq!(hub.leases.owner(session), None, "{cause:?}");
        assert_eq!(hub.gdb_endpoint(session), Some(door.clone()), "{cause:?}");
        assert_eq!(
            status_of_session(&hub, session).gdb_address,
            Some(door.address),
            "{cause:?}"
        );
    }
}

// After loss session stays without door (no address in status or door)
// Unit driver binds no rebuild door (NoDoor)
#[test]
fn a_loss_leaves_the_session_with_no_gdb_address() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, door) = session_with_gdb_door(&mut hub, &owner);
    assert_eq!(
        status_of_session(&hub, session).gdb_address,
        Some(door.address)
    );
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(status_of_session(&hub, session).gdb_address, None);
    assert_eq!(hub.gdb_door(session, None), Ok(None));
}

// Closing session last status has no door (door open up to close)
#[test]
fn the_last_status_of_a_closed_session_has_no_gdb_address() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, door) = session_with_gdb_door(&mut hub, &owner);
    assert_eq!(
        status_of_session(&hub, session).gdb_address,
        Some(door.address)
    );
    let mut subscription = recording(&mut hub);
    hub.poll(&mut subscription).unwrap();
    hub.close_session(session).unwrap();
    let events = hub.poll(&mut subscription).unwrap();
    let last = events
        .iter()
        .rev()
        .find_map(stored_status)
        .expect("a closing session sends its last status");
    assert_eq!(last.state, SessionState::Detached);
    assert_eq!(last.gdb_address, None);
}

// Ended listener closes own door only (stale id keeps newer door)
#[test]
fn an_endpoint_closes_by_its_id_and_a_stale_id_closes_nothing() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (session, first) = session_with_gdb_door(&mut hub, &owner);
    hub.close_gdb_endpoint(session, first.id);
    assert_eq!(hub.gdb_endpoint(session), None);
    let second = hub.open_gdb_door(session, gdb_address(50002), false);
    assert_ne!(second, first.id);
    hub.close_gdb_endpoint(session, first.id);
    assert_eq!(hub.gdb_door(session, None), Ok(Some(gdb_address(50002))));
}

// GDB into held session told holder, into Free one takes it as gdb
// Disconnect releases control, keeps door, non-open door entry refused
#[test]
fn a_gdb_entering_a_free_session_takes_the_control_and_a_held_one_moves_nothing() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let mut subscription = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let gdb = ConnectionCredential::issue();
    hub.set_label(owner.connection_id(), "alpha");
    let (session, door) = session_with_gdb_door(&mut hub, &owner);
    assert_eq!(
        hub.enter_for_gdb(session, door.id + 1, &gdb),
        Err(SessionError::Lease {
            error: LeaseError::Unowned,
            holder: None
        })
    );
    hub.poll(&mut subscription).unwrap();
    let held = hub.enter_for_gdb(session, door.id, &gdb).unwrap();
    assert!(
        matches!(&held, GdbEntry::Held(holder)
            if holder.owner == hub.client_ref(owner.connection_id())
                && holder.owner.client_id.as_deref() == Some("alpha")),
        "{held:?}"
    );
    assert_eq!(hub.leases.owner(session), Some(owner.connection_id()));
    assert_eq!(hub.client_ref(gdb.connection_id()).kind, OwnerKind::Rpc);
    assert!(hub.controls(session, owner.connection_id()));
    assert!(!hub.controls(session, gdb.connection_id()));
    assert!(hub.poll(&mut subscription).unwrap().is_empty());

    hub.release_control(session, &owner).unwrap();
    hub.poll(&mut subscription).unwrap();
    assert_eq!(
        hub.enter_for_gdb(session, door.id, &gdb),
        Ok(GdbEntry::Entered)
    );
    assert_eq!(hub.leases.owner(session), Some(gdb.connection_id()));
    assert!(hub.controls(session, gdb.connection_id()));
    assert_eq!(hub.client_ref(gdb.connection_id()).kind, OwnerKind::Gdb);
    assert_eq!(hub.client_ref(owner.connection_id()).kind, OwnerKind::Rpc);
    let seized: Vec<_> = hub
        .poll(&mut subscription)
        .unwrap()
        .into_iter()
        .filter(|event| matches!(event.kind, SessionEventKind::ControlChanged { .. }))
        .map(|event| event.kind)
        .collect();
    assert_eq!(
        seized,
        vec![SessionEventKind::ControlChanged {
            from: None,
            to: Some(hub.client_ref(gdb.connection_id())),
            reason: None,
            how: ControlHow::Acquire,
        }]
    );
    hub.disconnect(gdb.connection_id()).unwrap();
    assert_eq!(hub.leases.owner(session), None);
    assert_eq!(hub.gdb_endpoint(session), Some(door));
    assert_eq!(hub.client_ref(gdb.connection_id()).kind, OwnerKind::Rpc);
}

// Door label names only next GDB entering (one after has none)
// Label over client label limit cut on character boundary
#[test]
fn the_door_label_names_the_next_gdb_only_and_is_cut_as_any_label() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let first = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let (session, door) = session_with_gdb_door(&mut hub, &owner);
    hub.release_control(session, &owner).unwrap();
    // 35 two-byte characters: 70 bytes, cut to 32 (64 bytes)
    let long = "é".repeat(35);
    hub.gdb_door(session, Some(&long)).unwrap();
    hub.enter_for_gdb(session, door.id, &first).unwrap();
    let named = hub.client_ref(first.connection_id());
    assert_eq!(named.client_id, Some("é".repeat(32)));
    assert_eq!(hub.gdb_endpoint(session).unwrap().label, None);
    hub.disconnect(first.connection_id()).unwrap();
    hub.enter_for_gdb(session, door.id, &second).unwrap();
    assert_eq!(hub.client_ref(second.connection_id()).client_id, None);
}

// Failed entry gives nothing (no gdb kind, no label, door label kept)
#[test]
fn a_failed_gdb_entry_leaves_no_gdb_kind_and_keeps_the_door_label() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let gdb = ConnectionCredential::issue();
    let (_, door) = session_with_gdb_door(&mut hub, &owner);
    // Door left on gone session (entry finds no session)
    let gone = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.close_session(gone).unwrap();
    let left = GdbEndpoint {
        label: Some("bench-gdb".into()),
        ..door
    };
    hub.gdb_endpoints.insert(gone, left.clone());
    assert_eq!(
        hub.enter_for_gdb(gone, left.id, &gdb),
        Err(SessionError::UnknownSession)
    );
    assert_eq!(hub.gdb_endpoint(gone), Some(left));
    let named = hub.client_ref(gdb.connection_id());
    assert_eq!(named.kind, OwnerKind::Rpc);
    assert_eq!(named.client_id, None);
}

// Door off probe fixed port shows fallback in endpoint, snapshot, status
// Door on its port shows none, closing status clears it with address
#[test]
fn a_door_off_its_fixed_port_shows_the_fallback_until_the_session_closes() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", Some("B"))]);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    assert!(!status_of_session(&hub, session).gdb_port_fallback);
    let id = hub.open_gdb_door(session, gdb_address(50004), true);
    assert_eq!(
        hub.gdb_endpoint(session),
        Some(GdbEndpoint {
            id,
            address: gdb_address(50004),
            label: None,
            port_fallback: true,
        })
    );
    let snapshot = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap();
    assert!(snapshot.gdb_port_fallback);
    assert!(status_of_session(&hub, session).gdb_port_fallback);
    let fixed = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.open_gdb_door(fixed, gdb_address(50005), false);
    assert!(!status_of_session(&hub, fixed).gdb_port_fallback);
    assert!(status_of_session(&hub, session).gdb_port_fallback);

    let mut subscription = recording(&mut hub);
    hub.poll(&mut subscription).unwrap();
    hub.close_session(session).unwrap();
    let events = hub.poll(&mut subscription).unwrap();
    let last = events
        .iter()
        .rev()
        .find_map(stored_status)
        .expect("a closing session sends its last status");
    assert_eq!(last.gdb_address, None);
    assert!(!last.gdb_port_fallback);
}

// Claim says if probe serial is own in its discovery
// Unique, missing or shared (holding claim and joining claim alike)
#[test]
fn a_claim_says_whether_the_probes_serial_is_its_own_in_that_discovery() {
    let probes = || {
        vec![
            probe("u", Some("U")),
            probe("n", None),
            probe("d1", Some("DUP")),
            probe("d2", Some("DUP")),
            probe("m", None),
        ]
    };
    for (selector, expected) in [
        ("u", ProbeSerial::Unique("U".into())),
        ("n", ProbeSerial::Missing),
        ("d1", ProbeSerial::Shared),
        ("d2", ProbeSerial::Shared),
    ] {
        let mut hub = test_hub(probes());
        let mut access = &mut hub;
        let (record, reservation, serial) = claim_probe(&mut access, selector).unwrap();
        assert_eq!(record.selector, selector);
        assert_eq!(serial, expected, "{selector}");
        assert!(hub.release_probe(reservation));
        let mut access = &mut hub;
        let Ok(Claim::Reserved(record, _, serial)) =
            claim_or_join(&mut access, selector, |_, _| panic!("a free probe joined"))
        else {
            panic!("{selector}: a free probe was not reserved");
        };
        assert_eq!(record.selector, selector);
        assert_eq!(serial, expected, "{selector} (may join)");
    }
}

// What test EventSink was handed, in order
#[derive(Debug, Clone, PartialEq)]
enum Handed {
    Recorded(Box<SessionEvent>),
    Closed(SessionId),
    Rtt(SessionId, RttLogLine),
}

#[derive(Debug)]
struct HandedSink(Arc<std::sync::Mutex<Vec<Handed>>>);

impl EventSink for HandedSink {
    fn recorded(&mut self, event: &SessionEvent) {
        self.0
            .lock()
            .unwrap()
            .push(Handed::Recorded(Box::new(event.clone())));
    }

    fn closed(&mut self, session: SessionId) {
        self.0.lock().unwrap().push(Handed::Closed(session));
    }

    fn rtt_logged(&mut self, session: SessionId, _: u64, line: &RttLogLine) {
        self.0
            .lock()
            .unwrap()
            .push(Handed::Rtt(session, line.clone()));
    }
}

#[test]
fn the_event_sink_gets_each_stored_event_once_in_order_and_each_close_after_it() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", Some("B"))]);
    let handed = Arc::new(std::sync::Mutex::new(Vec::new()));
    hub.set_event_sink(Box::new(HandedSink(Arc::clone(&handed))));
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let (_, mut subscription) = hub.subscribe(&observer);
    let a = test_driver::attach(&mut hub, "a", &owner).unwrap();
    let b = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.release_control(a, &owner).unwrap();
    hub.acquire_control(a, &observer).unwrap();
    hub.force_control(b, &observer, Some("bench reset".into()))
        .unwrap();
    hub.close_session(a).unwrap();
    hub.close_session(b).unwrap();
    let stored = hub.poll(&mut subscription).unwrap();
    assert!(stored.len() >= 5, "{stored:?}");
    let handed = handed.lock().unwrap().clone();
    let recorded: Vec<SessionEvent> = handed
        .iter()
        .filter_map(|item| match item {
            Handed::Recorded(event) => Some((**event).clone()),
            Handed::Closed(_) | Handed::Rtt(..) => None,
        })
        .collect();
    assert_eq!(recorded, stored, "stamped as stored, once each, in order");
    for session in [a, b] {
        let closes: Vec<usize> = handed
            .iter()
            .enumerate()
            .filter(|(_, item)| **item == Handed::Closed(session))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(closes.len(), 1, "{session}: {handed:?}");
        let last = handed
            .iter()
            .rposition(
                |item| matches!(item, Handed::Recorded(event) if event.session_id == session),
            )
            .unwrap();
        assert!(closes[0] > last, "{session}: {handed:?}");
    }
}

// Up channels the scripted RTT target lists (one name each)
fn rtt_channels(numbers: &[u32]) -> Vec<opi_protocol::RttUpChannel> {
    numbers
        .iter()
        .map(|&number| opi_protocol::RttUpChannel {
            number,
            name: Some(format!("up{number}")),
            size: 1024,
            mode: opi_protocol::RttChannelMode::Skip.into(),
        })
        .collect()
}

// Attach answer of a target with no down channel
fn up_only(up: Vec<opi_protocol::RttUpChannel>) -> super::rtt::RttChannels {
    super::rtt::RttChannels {
        up,
        down: Vec::new(),
    }
}

// Running session whose scripted target lists up channels 0 and 1
fn rtt_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    let session = attached_session(hub, owner);
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
    session
}

fn target_writes(
    hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    channel: u32,
    bytes: &[u8],
) {
    hub.workers
        .script()
        .rtt()
        .pending
        .entry(channel)
        .or_default()
        .extend(bytes);
}

fn sent_count(hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>) -> usize {
    hub.workers.script().commands().len()
}

fn sent_since(
    hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    from: usize,
) -> Vec<WorkerCommand> {
    hub.workers.script().commands()[from..].to_vec()
}

// Channel and size of an rtt_poll (panics on another command)
fn polled(command: &WorkerCommand) -> (u32, usize) {
    match command {
        WorkerCommand::RttPoll { channel, max_bytes } => (*channel, max_bytes.get()),
        command => panic!("expected rtt_poll, got {command:?}"),
    }
}

fn is_rtt(command: &WorkerCommand) -> bool {
    matches!(
        command,
        WorkerCommand::RttAttach { .. }
            | WorkerCommand::RttPoll { .. }
            | WorkerCommand::RttWrite { .. }
    )
}

fn subscribe_ram(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
    who: &ConnectionCredential,
    channel: u32,
) -> opi_protocol::RttSubscribed {
    test_driver::rtt_subscribe(hub, session, who, channel, RttScan::Ram).unwrap()
}

// Bytes, lost and epoch a subscriber reads from an offset
fn read_rtt(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
    who: &ConnectionCredential,
    channel: u32,
    from: u64,
) -> (Vec<u8>, u64, u64) {
    let (window, _, _) = test_driver::rtt_window(&mut *hub, session, who, channel, from).unwrap();
    (window.bytes, window.lost, window.epoch)
}

fn tick(hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>, session: SessionId) {
    test_driver::poll_tick(&mut *hub, session).unwrap();
}

// Tick: Status, then one rtt_poll per subscribed channel within the
// tick budget, a channel later each tick, none without a subscriber
#[test]
fn a_tick_drains_each_subscribed_channel_after_status_within_its_budget() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Status]);
    let reply = subscribe_ram(&mut hub, session, &owner, 1);
    assert_eq!((reply.channel, reply.epoch), (1, 1));
    assert_eq!(reply.channels, rtt_channels(&[0, 1]));
    subscribe_ram(&mut hub, session, &owner, 0);
    target_writes(&hub, 0, b"hello");
    target_writes(&hub, 1, b"world");
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(sent[0], WorkerCommand::Status);
    let polls: Vec<_> = sent[1..].iter().map(polled).collect();
    assert_eq!(polls.iter().map(|poll| poll.0).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(polls[0].1, RTT_DRAIN_BYTES_PER_TICK);
    assert_eq!(polls[1].1, RTT_DRAIN_BYTES_PER_TICK - 5);
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0),
        (b"hello".to_vec(), 0, 1)
    );
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 1, 0),
        (b"world".to_vec(), 0, 1)
    );
    // Channel 1 comes first now, channel 0 takes the rest of the budget
    let long = vec![b'x'; RTT_DRAIN_BYTES_PER_TICK + 100];
    target_writes(&hub, 0, &long);
    target_writes(&hub, 1, b"!");
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    let polls: Vec<_> = sent[1..].iter().map(polled).collect();
    assert_eq!(
        polls,
        [
            (1, RTT_DRAIN_BYTES_PER_TICK),
            (0, RTT_DRAIN_BYTES_PER_TICK - 1)
        ]
    );
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    let polls: Vec<_> = sent[1..].iter().map(polled).collect();
    assert_eq!(
        polls,
        [
            (0, RTT_DRAIN_BYTES_PER_TICK),
            (1, RTT_DRAIN_BYTES_PER_TICK - 101)
        ]
    );
    let (bytes, _, _) = read_rtt(&mut hub, session, &owner, 0, 5);
    assert_eq!(bytes, long);
    // After the last unsubscribe a tick sends status only
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    hub.rtt_unsubscribe(session, owner.connection_id(), 1)
        .unwrap();
    // Not subscribed is a no-op success
    hub.rtt_unsubscribe(session, owner.connection_id(), 1)
        .unwrap();
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Status]);
}

// Channel 0 fills every drain: channel 1 is read by the second one
// Tick and back-to-back drains take turns, each within the budget
#[test]
fn a_full_channel_zero_does_not_starve_channel_one() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    subscribe_ram(&mut hub, session, &owner, 1);
    let (mut zero, mut one) = (0, 0);
    for drain in 1..=6 {
        target_writes(&hub, 0, &[b'x'; RTT_DRAIN_BYTES_PER_TICK]);
        if drain % 2 == 1 {
            target_writes(&hub, 1, b"one");
            tick(&mut hub, session);
        } else {
            assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
        }
        let from_zero = read_rtt(&mut hub, session, &owner, 0, zero).0;
        let from_one = read_rtt(&mut hub, session, &owner, 1, one).0;
        assert_eq!(
            from_zero.len() + from_one.len(),
            RTT_DRAIN_BYTES_PER_TICK,
            "drain {drain}"
        );
        if drain % 2 == 0 {
            assert_eq!(from_one, b"one", "drain {drain}");
        }
        zero += from_zero.len() as u64;
        one += from_one.len() as u64;
    }
}

// Disconnect of the last subscriber ends the drain
#[test]
fn a_tick_after_the_last_subscriber_disconnects_sends_no_rtt_poll() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &observer, 0);
    hub.disconnect(observer.connection_id()).unwrap();
    assert!(!hub.rtt_subscribed(session));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Status]);
    assert!(matches!(
        test_driver::rtt_window(&mut hub, session, &observer, 0, 0),
        Err(SessionError::RttNotSubscribed)
    ));
}

// Tick that first reports the halt drains once, later ticks none
// Holder status request never drains
#[test]
fn the_halt_reporting_tick_drains_once_and_a_status_request_never() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    target_writes(&hub, 0, b"last words");
    let from = sent_count(&hub);
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Status]);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(polled(&sent[1]).0, 0);
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0).0,
        b"last words".to_vec()
    );
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert!(sent_since(&hub, from).is_empty());
}

// Holder and observer on one channel: one poll a tick, same bytes
// Subscribing twice from one connection changes nothing
#[test]
fn a_holder_and_an_observer_on_one_channel_share_one_poll_and_its_bytes() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    let from = sent_count(&hub);
    let again = subscribe_ram(&mut hub, session, &observer, 0);
    assert_eq!(again.epoch, 1);
    subscribe_ram(&mut hub, session, &observer, 0);
    assert!(sent_since(&hub, from).is_empty(), "attached once");
    target_writes(&hub, 0, b"shared");
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(sent.iter().filter(|command| is_rtt(command)).count(), 1);
    let holder = read_rtt(&mut hub, session, &owner, 0, 0);
    assert_eq!(holder, read_rtt(&mut hub, session, &observer, 0, 0));
    assert_eq!(holder.0, b"shared".to_vec());
    // One leaving keeps the drain of the other
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(sent.len(), 2);
    assert_eq!(polled(&sent[1]), (0, RTT_DRAIN_BYTES_PER_TICK));
}

// After a command that may restart the target the next tick attaches
// again: epoch rises by 1, the ring keeps the older bytes
#[test]
fn a_restarting_command_drops_the_handle_and_the_next_tick_attaches_again() {
    let owner = ConnectionCredential::issue();
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    let restarts: [(Method, Vec<WorkerCommand>); 4] = [
        (Method::DebugReset, vec![WorkerCommand::Reset]),
        (
            Method::DebugResetHalt,
            vec![
                WorkerCommand::ResetHalt { timeout_ms: 100 },
                WorkerCommand::Run,
            ],
        ),
        (Method::FlashProgram, vec![program_command()]),
        (Method::FlashErase, vec![main_erase()]),
    ];
    for (method, commands) in restarts {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = mutation_session(
            &mut hub,
            &owner,
            Some(with_confidence(Some(IdentityConfidence::Resolved))),
        );
        hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0])));
        subscribe_ram(&mut hub, session, &owner, 0);
        target_writes(&hub, 0, b"before");
        tick(&mut hub, session);
        for (index, command) in commands.into_iter().enumerate() {
            let kind = if index == 0 { method } else { Method::DebugRun };
            let erase = (kind == Method::FlashErase).then_some(&token);
            test_driver::execute_authorized(&mut hub, session, &owner, kind, command, erase)
                .unwrap();
        }
        let (_, epoch, attached) =
            test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
        assert_eq!((epoch, attached), (1, false), "{method:?}");
        target_writes(&hub, 0, b"after");
        let from = sent_count(&hub);
        tick(&mut hub, session);
        let sent = sent_since(&hub, from);
        assert!(
            matches!(sent[1], WorkerCommand::RttAttach { scan } if scan == first_step()),
            "{method:?}: {sent:?}"
        );
        let (_, epoch, attached) =
            test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
        assert_eq!((epoch, attached), (2, true), "{method:?}");
        tick(&mut hub, session);
        assert_eq!(
            read_rtt(&mut hub, session, &owner, 0, 0),
            (b"before".to_vec(), 0, 1),
            "{method:?}"
        );
        assert_eq!(
            read_rtt(&mut hub, session, &owner, 0, 6),
            (b"after".to_vec(), 0, 2),
            "{method:?}"
        );
    }
}

// Rebuild after a lost worker drops the handle (next tick attaches)
// A lost poll recovers as a lost status does
#[test]
fn a_rebuild_or_a_lost_poll_drops_the_handle_and_the_next_tick_attaches_again() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert!(matches!(
        sent_since(&hub, from)[1],
        WorkerCommand::RttAttach { .. }
    ));
    let (_, epoch, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert_eq!((epoch, attached), (2, true));
    let starts = hub.workers.starts();
    hub.workers.script().rtt().poll_error = Some(WorkerError::Typed {
        code: WorkerErrorCode::ReadFailed,
        message: "scripted lost poll".into(),
        target_state_uncertain: TargetStateKnowledge::Uncertain,
        flash_unchanged: false,
        verify_effect: None,
    });
    // Lost poll: the poll thread drops the answer of its tick
    let _ = test_driver::poll_tick(&mut hub, session);
    hub.workers.script().rtt().poll_error = None;
    assert_eq!(hub.workers.starts(), starts + 1, "lost poll rebuilds");
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert!(matches!(
        sent_since(&hub, from)[1],
        WorkerCommand::RttAttach { .. }
    ));
    let (_, epoch, _) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert_eq!(epoch, 3);
}

// Poll answering not_attached or corrupted drops the handle, another
// refusal keeps it and skips the other polls of the tick
#[test]
fn a_poll_refusal_drops_the_handle_only_when_it_says_the_block_is_gone() {
    let refusal = |code| WorkerError::Typed {
        code,
        message: "scripted poll refusal".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    for (code, drops) in [
        (WorkerErrorCode::RttNotAttached, true),
        (WorkerErrorCode::RttCorrupted, true),
        (WorkerErrorCode::RttChannelMissing, false),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &owner, 0);
        subscribe_ram(&mut hub, session, &owner, 1);
        hub.workers.script().rtt().poll_error = Some(refusal(code));
        let from = sent_count(&hub);
        tick(&mut hub, session);
        hub.workers.script().rtt().poll_error = None;
        let sent = sent_since(&hub, from);
        assert_eq!(sent.len(), 2, "{code:?}: {sent:?}");
        assert_eq!(polled(&sent[1]).0, 0);
        let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
        assert_eq!(attached, !drops, "{code:?}");
        assert_eq!(state_of(&hub, session), SessionState::Connected);
        let from = sent_count(&hub);
        tick(&mut hub, session);
        let sent = sent_since(&hub, from);
        if drops {
            assert!(
                matches!(sent[1], WorkerCommand::RttAttach { .. }),
                "{sent:?}"
            );
        } else {
            let polls: Vec<_> = sent[1..].iter().map(|poll| polled(poll).0).collect();
            // Channel 0 came first last tick
            assert_eq!(polls, [1, 0], "{code:?}");
        }
    }
}

// Failed re-attach: no next attach before the interval, one after it
#[test]
fn a_failed_reattach_is_tried_again_only_after_the_interval() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReset,
        WorkerCommand::Reset,
    )
    .unwrap();
    hub.workers.script().rtt().attach = None;
    let attaches = |hub: &TestHub<_, ScriptedWorkerFactory>, from| {
        sent_since(hub, from)
            .iter()
            .filter(|command| matches!(command, WorkerCommand::RttAttach { .. }))
            .count()
    };
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let failed = std::time::Instant::now();
    assert_eq!(attaches(&hub, from), 1);
    let from = sent_count(&hub);
    tick(&mut hub, session);
    tick(&mut hub, session);
    assert!(failed.elapsed() < RTT_REATTACH_INTERVAL);
    assert_eq!(attaches(&hub, from), 0);
    std::thread::sleep(RTT_REATTACH_INTERVAL);
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0])));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert_eq!(attaches(&hub, from), 1);
    let (_, epoch, handle) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert_eq!((epoch, handle), (2, true));
}

// Halt with a subscriber drains one poll before its slot frees,
// a step drains nothing
#[test]
fn a_halt_drains_once_before_its_slot_frees_and_a_step_never() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    target_writes(&hub, 0, b"halted here");
    let from = sent_count(&hub);
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugHalt, halt.clone())
        .unwrap();
    let sent = sent_since(&hub, from);
    assert_eq!(sent[0], halt);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(polled(&sent[1]), (0, RTT_DRAIN_BYTES_PER_TICK));
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0).0,
        b"halted here".to_vec()
    );
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugStep,
        WorkerCommand::Step,
    )
    .unwrap();
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Step]);
}

// Tick refused by a waiting controller command marks a drain due, the
// next controller command sends one poll first, channels taking turns
#[test]
fn a_starved_drain_runs_before_the_next_controller_command_on_alternate_channels() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = std::time::Duration::from_secs(5);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    subscribe_ram(&mut hub, session, &owner, 1);
    let read = WorkerCommand::ReadRegister { name: "pc".into() };
    let mut channels = Vec::new();
    for _ in 0..3 {
        hub.set_command_waiting(session, true).unwrap();
        assert!(hub.begin_poll(session).unwrap().is_none());
        hub.set_command_waiting(session, false).unwrap();
        let from = sent_count(&hub);
        let started = std::time::Instant::now();
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugReadRegister,
            read.clone(),
        )
        .unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let sent = sent_since(&hub, from);
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert_eq!(sent[1], read);
        let (channel, bytes) = polled(&sent[0]);
        assert_eq!(bytes, RTT_DRAIN_BYTES_PER_TICK);
        channels.push(channel);
    }
    assert_eq!(channels, [0, 1, 0]);
    // No refused tick: nothing due
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReadRegister,
        read.clone(),
    )
    .unwrap();
    assert_eq!(sent_since(&hub, from), [read]);
}

// Lost count of a poll is a gap the next read reports
#[test]
fn a_poll_lost_count_shows_as_the_next_reads_lost() {
    const LOST: u64 = 5;
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    target_writes(&hub, 0, b"ab");
    hub.workers.script().rtt().lost = LOST;
    tick(&mut hub, session);
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0),
        (b"ab".to_vec(), LOST, 1)
    );
}

// Refused attach or missing channel: no subscription, no ring, no poll
// Another block on the session is refused before any worker call
#[test]
fn a_refused_subscribe_leaves_no_subscription_ring_or_poll() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    hub.workers.script().rtt().attach = None;
    let refused = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
    assert!(
        matches!(
            &refused,
            Err(SessionError::Worker(WorkerError::Typed {
                code: WorkerErrorCode::RttNotFound,
                ..
            }))
        ),
        "{refused:?}"
    );
    assert!(!hub.rtt_subscribed(session));
    assert!(
        hub.runtime(session).unwrap().rtt.feed(0).is_none(),
        "ring kept"
    );
    assert!(matches!(
        test_driver::rtt_window(&mut hub, session, &owner, 0, 0),
        Err(SessionError::RttNotSubscribed)
    ));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Status]);
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
    assert!(matches!(
        test_driver::rtt_subscribe(&mut hub, session, &owner, 3, RttScan::Ram),
        Err(SessionError::RttChannelMissing)
    ));
    assert!(!hub.rtt_subscribed(session));
    assert!(
        hub.runtime(session).unwrap().rtt.feed(3).is_none(),
        "ring kept"
    );
    assert!(matches!(
        test_driver::rtt_window(&mut hub, session, &owner, 3, 0),
        Err(SessionError::RttNotSubscribed)
    ));
    let observer = ConnectionCredential::issue();
    subscribe_ram(&mut hub, session, &owner, 0);
    let from = sent_count(&hub);
    let other = RttScan::Exact {
        address: 0x2000_1000,
    };
    assert!(matches!(
        test_driver::rtt_subscribe(&mut hub, session, &observer, 0, other),
        Err(SessionError::RttBlockMismatch(_))
    ));
    assert!(sent_since(&hub, from).is_empty());
    assert!(matches!(
        test_driver::rtt_window(&mut hub, session, &observer, 0, 0),
        Err(SessionError::RttNotSubscribed)
    ));
    // A channel listed later than the first subscribe needs no attach
    let from = sent_count(&hub);
    subscribe_ram(&mut hub, session, &observer, 1);
    assert!(sent_since(&hub, from).is_empty());
}

// Text of a refused subscribe (panics on any other answer)
fn block_refusal_text(refused: Result<opi_protocol::RttSubscribed, SessionError>) -> String {
    match refused {
        Err(error @ SessionError::RttBlockMismatch(_)) => error.to_string(),
        other => panic!("expected rtt block mismatch, got {other:?}"),
    }
}

// An exact joiner at the block the session's RAM scan found joins and reads
// the same channel; the session's scan stays the first subscriber's RAM scan
#[test]
fn an_exact_joiner_at_the_found_block_joins_and_reads_the_same_channel() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    // The scripted RAM attach finds the block at the start of its default RAM
    subscribe_ram(&mut hub, session, &owner, 0);
    let joiner = ConnectionCredential::issue();
    let found = RttScan::Exact {
        address: 0x2000_0000,
    };
    let join_result = test_driver::rtt_subscribe(&mut hub, session, &joiner, 0, found);
    assert!(join_result.is_ok(), "{join_result:?}");
    target_writes(&hub, 0, b"same stream");
    tick(&mut hub, session);
    let (owner_bytes, _, _) = read_rtt(&mut hub, session, &owner, 0, 0);
    let (joiner_bytes, _, _) = read_rtt(&mut hub, session, &joiner, 0, 0);
    assert_eq!(owner_bytes, b"same stream");
    assert_eq!(joiner_bytes, owner_bytes);
    // The recorded scan did not become the joiner's: RAM still joins, and a
    // refusal still names the RAM scan
    let third = ConnectionCredential::issue();
    subscribe_ram(&mut hub, session, &third, 1);
    let other = RttScan::Exact {
        address: 0x2000_1000,
    };
    let refused = test_driver::rtt_subscribe(&mut hub, session, &third, 0, other);
    assert_eq!(
        block_refusal_text(refused),
        "control_block exact 0x20001000 differs from the RTT block of this session: \
         RAM scan, found at 0x20000000"
    );
}

// An exact joiner at another block is refused before any worker call and
// subscribes nothing; the refusal names the session's scan and its found
// block, or says not found yet while the session has no block
#[test]
fn an_exact_joiner_at_another_block_is_refused_naming_the_session_block() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    let joiner = ConnectionCredential::issue();
    let other = RttScan::Exact {
        address: 0x2000_1000,
    };
    let from = sent_count(&hub);
    let refused = test_driver::rtt_subscribe(&mut hub, session, &joiner, 0, other);
    assert_eq!(
        block_refusal_text(refused),
        "control_block exact 0x20001000 differs from the RTT block of this session: \
         RAM scan, found at 0x20000000"
    );
    assert!(sent_since(&hub, from).is_empty());
    assert!(matches!(
        test_driver::rtt_window(&mut hub, session, &joiner, 0, 0),
        Err(SessionError::RttNotSubscribed)
    ));
    // A poll refusal saying the block is gone drops the handle; the owner stays
    hub.workers.script().rtt().poll_error = Some(WorkerError::Typed {
        code: WorkerErrorCode::RttNotAttached,
        message: "scripted poll refusal".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    });
    tick(&mut hub, session);
    hub.workers.script().rtt().poll_error = None;
    let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert!(!attached);
    let found_before = RttScan::Exact {
        address: 0x2000_0000,
    };
    let from = sent_count(&hub);
    let early = test_driver::rtt_subscribe(&mut hub, session, &joiner, 0, found_before);
    assert_eq!(
        block_refusal_text(early),
        "control_block exact 0x20000000 differs from the RTT block of this session: \
         RAM scan, not found yet"
    );
    assert!(sent_since(&hub, from).is_empty());
    assert!(matches!(
        test_driver::rtt_window(&mut hub, session, &joiner, 0, 0),
        Err(SessionError::RttNotSubscribed)
    ));
    // Once the session's scan finds the block again, the same joiner joins
    tick(&mut hub, session);
    let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert!(attached);
    let join_result = test_driver::rtt_subscribe(&mut hub, session, &joiner, 0, found_before);
    assert!(join_result.is_ok(), "{join_result:?}");
}

// After a rebuild, before the new attach answers, the session has not
// found its block: an exact joiner at the old block is refused "not found
// yet"; a member that joined there and subscribes again is refused the same
// way and keeps its subscription
#[test]
fn an_exact_joiner_after_a_rebuild_is_refused_until_the_new_attach() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    let found = RttScan::Exact {
        address: 0x2000_0000,
    };
    let member = ConnectionCredential::issue();
    let join_result = test_driver::rtt_subscribe(&mut hub, session, &member, 0, found);
    assert!(join_result.is_ok(), "{join_result:?}");
    let generation = hub.generation(session).unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert!(hub.generation(session).unwrap() > generation);
    let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert!(
        !attached,
        "attached before the new generation's attach answered"
    );
    let not_yet = "control_block exact 0x20000000 differs from the RTT block of this session: \
                   RAM scan, not found yet";
    let joiner = ConnectionCredential::issue();
    let from = sent_count(&hub);
    let refused = test_driver::rtt_subscribe(&mut hub, session, &joiner, 0, found);
    assert_eq!(block_refusal_text(refused), not_yet);
    let again = test_driver::rtt_subscribe(&mut hub, session, &member, 0, found);
    assert_eq!(block_refusal_text(again), not_yet);
    assert!(sent_since(&hub, from).is_empty());
    assert!(matches!(
        test_driver::rtt_window(&mut hub, session, &joiner, 0, 0),
        Err(SessionError::RttNotSubscribed)
    ));
    let kept = test_driver::rtt_window(&mut hub, session, &member, 0, 0);
    assert!(kept.is_ok(), "the refusal dropped the member: {kept:?}");
}

// When the block is lost and the session's next scan finds another one, a
// member that joined at the old exact address stays subscribed and reads
// the new block; the old address no longer joins
#[test]
fn an_exact_member_follows_the_block_the_next_scan_finds() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = ram_session(&mut hub, &owner, h743_ram(vec![DTCM_BLOCK]));
    subscribe_ram(&mut hub, session, &owner, 0);
    let member = ConnectionCredential::issue();
    let old = RttScan::Exact {
        address: DTCM_BLOCK,
    };
    let join_result = test_driver::rtt_subscribe(&mut hub, session, &member, 0, old);
    assert!(join_result.is_ok(), "{join_result:?}");
    // The block moves, then a poll refusal says the old one is gone
    hub.workers.script().rtt().ram = Some(h743_ram(vec![AXI_BLOCK]));
    hub.workers.script().rtt().poll_error = Some(WorkerError::Typed {
        code: WorkerErrorCode::RttNotAttached,
        message: "scripted poll refusal".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    });
    tick(&mut hub, session);
    hub.workers.script().rtt().poll_error = None;
    // The poll scans again one step a tick, then attaches at the block the
    // pass found: one pass of steps and one tick more
    let pass = steps_over(&H743_RAM).len();
    for step in 0.. {
        let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &member, 0, 0).unwrap();
        if attached {
            break;
        }
        assert!(step <= pass, "the next scan did not attach in one pass");
        tick(&mut hub, session);
    }
    target_writes(&hub, 0, b"new block");
    tick(&mut hub, session);
    let (member_bytes, _, _) = read_rtt(&mut hub, session, &member, 0, 0);
    assert_eq!(member_bytes, b"new block");
    let joiner = ConnectionCredential::issue();
    let refused = test_driver::rtt_subscribe(&mut hub, session, &joiner, 0, old);
    assert_eq!(
        block_refusal_text(refused),
        "control_block exact 0x20002000 differs from the RTT block of this session: \
         RAM scan, found at 0x24001000"
    );
    let new = RttScan::Exact { address: AXI_BLOCK };
    let join_result = test_driver::rtt_subscribe(&mut hub, session, &joiner, 0, new);
    assert!(join_result.is_ok(), "{join_result:?}");
}

// The refusal text names the asked block and the session's, as the D3 table
#[test]
fn an_rtt_block_refusal_names_the_asked_block_and_the_session_block() {
    let a = 0x2000_0000;
    let b = 0x2000_1000;
    let exact = |address| RttScan::Exact { address };
    let range = |start, end| RttScan::Range(opi_protocol::RttRange::new(start, end).unwrap());
    let held_range = range(0x2000_0000, 0x2001_0000);
    let asked_range = range(0x2001_0000, 0x2002_0000);
    let prefix =
        |asked: &str| format!("control_block {asked} differs from the RTT block of this session: ");
    for (asked, held, found, text) in [
        (
            exact(b),
            RttScan::Ram,
            Some(a),
            prefix("exact 0x20001000") + "RAM scan, found at 0x20000000",
        ),
        (
            exact(a),
            RttScan::Ram,
            None,
            prefix("exact 0x20000000") + "RAM scan, not found yet",
        ),
        (
            exact(b),
            held_range,
            Some(a),
            prefix("exact 0x20001000") + "range 0x20000000..0x20010000, found at 0x20000000",
        ),
        (
            exact(a),
            held_range,
            None,
            prefix("exact 0x20000000") + "range 0x20000000..0x20010000, not found yet",
        ),
        (
            exact(b),
            exact(a),
            Some(a),
            prefix("exact 0x20001000") + "exact 0x20000000",
        ),
        (
            RttScan::Ram,
            exact(a),
            Some(a),
            prefix("absent (RAM scan)") + "exact 0x20000000",
        ),
        (
            asked_range,
            RttScan::Ram,
            Some(a),
            prefix("range 0x20010000..0x20020000") + "RAM scan, found at 0x20000000",
        ),
    ] {
        let refusal = RttBlockRefusal { asked, held, found };
        assert_eq!(refusal.to_string(), text, "{refusal:?}");
        assert_eq!(SessionError::RttBlockMismatch(refusal).to_string(), text);
    }
}

// Subscriber gone before its first attach answers leaves no block
#[test]
fn a_subscriber_gone_before_its_attach_answers_leaves_the_block_free() {
    for lost in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_session(&mut hub, &owner);
        let gone = ConnectionCredential::issue();
        let started = hub
            .rtt_subscribe(session, gone.connection_id(), 0, RttScan::Ram)
            .unwrap();
        assert!(matches!(started, RttSubscribe::Attach));
        let generation = hub.generation(session).unwrap();
        hub.disconnect(gone.connection_id()).unwrap();
        if lost {
            test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        }
        let _ = hub.rtt_attached(
            session,
            gone.connection_id(),
            0,
            generation,
            Ok(up_only(rtt_channels(&[0, 1]))),
        );
        assert!(!hub.rtt_subscribed(session), "lost: {lost}");
        let other = RttScan::Exact {
            address: 0x2000_0000,
        };
        let from = sent_count(&hub);
        let accepted = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, other);
        assert!(accepted.is_ok(), "lost: {lost}: {accepted:?}");
        assert!(
            sent_since(&hub, from).contains(&WorkerCommand::RttAttach { scan: other }),
            "lost: {lost}"
        );
        assert!(hub.rtt_subscribed(session));
    }
}

// Refused re-subscribe keeps the ring a past subscriber left
#[test]
fn a_refused_resubscribe_keeps_the_old_ring_and_its_offsets() {
    for missing in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &owner, 0);
        target_writes(&hub, 0, b"kept");
        tick(&mut hub, session);
        hub.rtt_unsubscribe(session, owner.connection_id(), 0)
            .unwrap();
        hub.workers.script().rtt().attach = if missing {
            Some(Ok(rtt_channels(&[1])))
        } else {
            None
        };
        let refused = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
        if missing {
            assert!(
                matches!(refused, Err(SessionError::RttChannelMissing)),
                "{refused:?}"
            );
        } else {
            assert!(
                matches!(
                    &refused,
                    Err(SessionError::Worker(WorkerError::Typed {
                        code: WorkerErrorCode::RttNotFound,
                        ..
                    }))
                ),
                "{refused:?}"
            );
        }
        hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
        subscribe_ram(&mut hub, session, &owner, 0);
        target_writes(&hub, 0, b"more");
        tick(&mut hub, session);
        let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
        assert_eq!((bytes, lost), (b"kept".to_vec(), 0), "missing: {missing}");
        let (window, _, _) = test_driver::rtt_window(&mut hub, session, &owner, 0, 4).unwrap();
        assert_eq!(
            (window.bytes.as_slice(), window.start, window.lost),
            (&b"more"[..], 4, 0),
            "missing: {missing}"
        );
    }
}

// Due drain never runs before a detach (a lost poll cannot stop it)
#[test]
fn a_detach_with_a_drain_due_sends_no_poll_and_the_session_closes() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = std::time::Duration::from_secs(5);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    hub.set_command_waiting(session, true).unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.set_command_waiting(session, false).unwrap();
    hub.workers.script().rtt().poll_error = Some(WorkerError::Crashed);
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::SessionDetach,
        WorkerCommand::Detach,
    )
    .unwrap();
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Detach]);
    drop(hub.close_session(session).unwrap());
    assert!(hub.generation(session).is_err());
}

// Tick refused during an observer read or a halt leaves nothing due:
// the next step sends no rtt_poll
#[test]
fn a_tick_refused_during_an_observer_read_or_a_halt_adds_no_poll_to_a_step() {
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    for during_halt in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &owner, 0);
        if during_halt {
            let mut timing = CommandTiming::default();
            let pending = begin_waiting(
                &mut &mut hub,
                session,
                &owner,
                Method::DebugHalt,
                &halt,
                None,
                None,
                &mut timing,
            )
            .unwrap();
            assert!(hub.begin_poll(session).unwrap().is_none());
            let replied =
                super::long_op::run_command(&mut &mut hub, session, &pending, halt.clone());
            let result = replied
                .as_ref()
                .map(|reply| execution_of(execution_effect(&halt), reply));
            end_command(
                &mut &mut hub,
                session,
                pending,
                result,
                None,
                FlashRestart::NotRestarted,
                FlashedBlock(None, true),
            )
            .unwrap();
        } else {
            test_driver::execute_command(
                &mut hub,
                session,
                &owner,
                Method::DebugHalt,
                halt.clone(),
            )
            .unwrap();
            let observer = ConnectionCredential::issue();
            let read = WorkerCommand::ReadMemory {
                address: 0x2000_0000,
                length: 4,
                access_width: None,
            };
            let pending = hub
                .begin_command(session, &observer, Method::DebugReadMemory, &read)
                .unwrap();
            assert!(hub.begin_poll(session).unwrap().is_none());
            hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
                .unwrap();
        }
        let from = sent_count(&hub);
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugStep,
            WorkerCommand::Step,
        )
        .unwrap();
        assert_eq!(
            sent_since(&hub, from),
            [WorkerCommand::Step],
            "during halt: {during_halt}"
        );
    }
}

// Status wait of the waited-command tests, shortened from the default
const WAITED_STATUS: Duration = Duration::from_millis(400);
// Holder status keeps the slot this long, inside its wait deadline
const WAITED_HOLD: Duration = Duration::from_millis(300);
// Thread start, lock turns and the mock reply after the slot frees
const WAITED_SLACK: Duration = Duration::from_millis(200);

type Scripted = TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>;

// Tick skipped behind a waiting controller command marks a drain due
fn mark_drain_due(hub: &mut Scripted, session: SessionId) {
    hub.set_command_waiting(session, true).unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.set_command_waiting(session, false).unwrap();
    assert!(hub.runtime(session).unwrap().rtt.drain_due);
}

// Command sent while a holder status keeps the slot for WAITED_HOLD
//   return: hub, command result, time from the call to its return
fn waited_command(
    mut hub: Scripted,
    session: SessionId,
    owner: &ConnectionCredential,
    kind: Method,
    command: WorkerCommand,
) -> (Scripted, Result<(u64, WorkerReply), SessionError>, Duration) {
    let status = hub
        .begin_status(session, owner)
        .unwrap()
        .expect("slot free for the holder status");
    let held = std::sync::Mutex::new(hub);
    let started = std::time::Instant::now();
    let (result, took) = std::thread::scope(|scope| {
        let sent = scope.spawn(|| {
            let result = test_driver::execute_command(&held, session, owner, kind, command);
            (result, started.elapsed())
        });
        // Counted waiting means it was refused at least once
        while held.lock().unwrap().commands_waiting(session).unwrap() == 0 {
            assert!(started.elapsed() < WAITED_HOLD, "command never waited");
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(WAITED_HOLD.saturating_sub(started.elapsed()));
        held.lock()
            .unwrap()
            .finish_status(session, &status, Ok(None))
            .unwrap();
        sent.join().unwrap()
    });
    (held.into_inner().unwrap(), result, took)
}

// Running session with a channel 0 subscriber and short status wait
fn waiting_rtt_session(owner: &ConnectionCredential) -> (Scripted, SessionId) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = WAITED_STATUS;
    let session = rtt_session(&mut hub, owner);
    subscribe_ram(&mut hub, session, owner, 0);
    (hub, session)
}

fn read_word() -> WorkerCommand {
    WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    }
}

// Halt that waited for its slot, owing its catch-up after it
fn waited_halt(hub: Scripted, session: SessionId, owner: &ConnectionCredential) -> Scripted {
    let from = sent_count(&hub);
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let (hub, result, _) = waited_command(hub, session, owner, Method::DebugHalt, halt.clone());
    result.unwrap();
    assert_eq!(sent_since(&hub, from), [halt]);
    assert!(hub.catch_up_owed(session).unwrap());
    hub
}

// Halted tick that claims the slot, status reports core still halted
// A first tick may start the interval
fn halted_tick(hub: &mut Scripted, session: SessionId) -> Vec<WorkerCommand> {
    hub.set_halted_poll(Duration::ZERO);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::UserHalt),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    let from = sent_count(hub);
    tick(hub, session);
    if sent_count(hub) == from {
        tick(hub, session);
    }
    let sent = sent_since(hub, from);
    assert_eq!(sent.first(), Some(&WorkerCommand::Status), "{sent:?}");
    sent
}

// Command that waited for its slot sends no due poll before it
// and is sent within the status wait plus slack
#[test]
fn a_command_that_waited_for_its_slot_sends_no_due_poll_before_it() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = waiting_rtt_session(&owner);
    target_writes(&hub, 0, b"left for the next tick");
    mark_drain_due(&mut hub, session);
    let from = sent_count(&hub);
    let (hub, result, took) =
        waited_command(hub, session, &owner, Method::DebugReadMemory, read_word());
    result.unwrap();
    assert_eq!(sent_since(&hub, from), [read_word()]);
    assert!(took >= WAITED_HOLD, "never waited: {took:?}");
    assert!(took < WAITED_STATUS + WAITED_SLACK, "{took:?}");
}

// Command with a drain due and a free slot sends the due poll first
#[test]
fn a_command_with_a_drain_due_and_a_free_slot_sends_the_due_poll_first() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = waiting_rtt_session(&owner);
    target_writes(&hub, 0, b"due");
    mark_drain_due(&mut hub, session);
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReadMemory,
        read_word(),
    )
    .unwrap();
    let sent = sent_since(&hub, from);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(polled(&sent[0]), (0, RTT_DRAIN_BYTES_PER_TICK));
    assert_eq!(sent[1], read_word());
    assert_eq!(read_rtt(&mut hub, session, &owner, 0, 0).0, b"due".to_vec());
}

// Halt that waited for its slot sends no due poll and no catch-up
#[test]
fn a_halt_that_waited_for_its_slot_sends_no_rtt_poll() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = waiting_rtt_session(&owner);
    target_writes(&hub, 0, b"before the halt");
    mark_drain_due(&mut hub, session);
    let hub = waited_halt(hub, session, &owner);
    assert!(!hub.runtime(session).unwrap().rtt.drain_due);
}

// Halt with no wait never takes the due poll and drains once after
// with a drain due or not, the mark clear after it
#[test]
fn a_halt_with_no_wait_sends_one_catch_up_poll_and_never_the_due_poll() {
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    for due in [true, false] {
        let owner = ConnectionCredential::issue();
        let (mut hub, session) = waiting_rtt_session(&owner);
        target_writes(&hub, 0, b"before the halt");
        if due {
            mark_drain_due(&mut hub, session);
        }
        let from = sent_count(&hub);
        test_driver::execute_command(&mut hub, session, &owner, Method::DebugHalt, halt.clone())
            .unwrap();
        let sent = sent_since(&hub, from);
        assert_eq!(sent.len(), 2, "due {due}: {sent:?}");
        assert_eq!(sent[0], halt, "due {due}");
        assert_eq!(polled(&sent[1]), (0, RTT_DRAIN_BYTES_PER_TICK), "due {due}");
        assert!(!hub.runtime(session).unwrap().rtt.drain_due, "due {due}");
        assert!(!hub.catch_up_owed(session).unwrap(), "due {due}");
        assert_eq!(
            read_rtt(&mut hub, session, &owner, 0, 0).0,
            b"before the halt".to_vec()
        );
    }
}

// Due drain a waited command skipped is drained by the next running
// tick, nothing dropped, and the next command sends no poll for it
#[test]
fn a_due_drain_skipped_after_a_wait_is_drained_by_the_next_running_tick() {
    const WRITTEN: &[u8] = b"skipped by the wait";
    let owner = ConnectionCredential::issue();
    let (mut hub, session, handed) = logged_rtt_session(&owner);
    hub.wait_deadlines.status = WAITED_STATUS;
    target_writes(&hub, 0, WRITTEN);
    mark_drain_due(&mut hub, session);
    let (mut hub, result, _) =
        waited_command(hub, session, &owner, Method::DebugReadMemory, read_word());
    result.unwrap();
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0], WorkerCommand::Status);
    assert_eq!(polled(&sent[1]).0, 0);
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0).0,
        WRITTEN.to_vec()
    );
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReadMemory,
        read_word(),
    )
    .unwrap();
    assert_eq!(sent_since(&hub, from), [read_word()]);
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    assert_eq!(summed(&handed), (WRITTEN.len() as u64, 0));
}

// Halt that waited leaves its catch-up to the next halted tick:
// nothing dropped, flag clear, and the tick after drains nothing
#[test]
fn a_catch_up_a_waited_halt_owes_is_drained_by_the_next_halted_tick() {
    const WRITTEN: &[u8] = b"written before the halt";
    let owner = ConnectionCredential::issue();
    let (mut hub, session, handed) = logged_rtt_session(&owner);
    hub.wait_deadlines.status = WAITED_STATUS;
    target_writes(&hub, 0, WRITTEN);
    let mut hub = waited_halt(hub, session, &owner);
    let sent = halted_tick(&mut hub, session);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(polled(&sent[1]), (0, RTT_DRAIN_BYTES_PER_TICK));
    assert!(!hub.catch_up_owed(session).unwrap());
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0).0,
        WRITTEN.to_vec()
    );
    assert_eq!(halted_tick(&mut hub, session), [WorkerCommand::Status]);
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    assert_eq!(summed(&handed), (WRITTEN.len() as u64, 0));
}

// Command with no wait before the halted tick drains the owed
// catch-up first, once, and the tick drains nothing
#[test]
fn an_owed_catch_up_is_drained_once_by_a_command_that_did_not_wait() {
    let owner = ConnectionCredential::issue();
    let (hub, session) = waiting_rtt_session(&owner);
    target_writes(&hub, 0, b"owed");
    let mut hub = waited_halt(hub, session, &owner);
    let read = WorkerCommand::ReadRegister { name: "pc".into() };
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReadRegister,
        read.clone(),
    )
    .unwrap();
    let sent = sent_since(&hub, from);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(polled(&sent[0]), (0, RTT_DRAIN_BYTES_PER_TICK));
    assert_eq!(sent[1], read);
    assert!(!hub.catch_up_owed(session).unwrap());
    assert_eq!(halted_tick(&mut hub, session), [WorkerCommand::Status]);
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0).0,
        b"owed".to_vec()
    );
}

// Command that waited between the halt and the drain sends no poll
// and keeps the flag, a later halted tick still drains it
#[test]
fn a_command_that_waited_keeps_the_owed_catch_up_for_the_halted_tick() {
    let owner = ConnectionCredential::issue();
    let (hub, session) = waiting_rtt_session(&owner);
    target_writes(&hub, 0, b"owed");
    let hub = waited_halt(hub, session, &owner);
    let read = WorkerCommand::ReadRegister { name: "pc".into() };
    let from = sent_count(&hub);
    let (mut hub, result, _) = waited_command(
        hub,
        session,
        &owner,
        Method::DebugReadRegister,
        read.clone(),
    );
    result.unwrap();
    assert_eq!(sent_since(&hub, from), [read]);
    assert!(hub.catch_up_owed(session).unwrap());
    let sent = halted_tick(&mut hub, session);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(polled(&sent[1]), (0, RTT_DRAIN_BYTES_PER_TICK));
    assert!(!hub.catch_up_owed(session).unwrap());
    assert_eq!(
        read_rtt(&mut hub, session, &owner, 0, 0).0,
        b"owed".to_vec()
    );
}

// Command ending the RTT handle before the owed drain clears the flag
// with the handle and sends no poll
#[test]
fn a_command_ending_the_rtt_handle_clears_the_owed_catch_up() {
    let owner = ConnectionCredential::issue();
    let (hub, session) = waiting_rtt_session(&owner);
    target_writes(&hub, 0, b"lost with the handle");
    let mut hub = waited_halt(hub, session, &owner);
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReset,
        WorkerCommand::Reset,
    )
    .unwrap();
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Reset]);
    assert!(!hub.catch_up_owed(session).unwrap());
}

// Loss in the catch-up after a halt or an owed one on a halted tick
// rebuilds the session and writes one hub-rebuild line (timing on)
#[test]
fn a_catch_up_loss_after_a_halt_or_on_a_halted_tick_writes_its_rebuild_line() {
    if std::env::var_os(REBUILD_LINE_CHILD).is_some() {
        let owner = ConnectionCredential::issue();
        let (mut hub, session) = waiting_rtt_session(&owner);
        hub.workers.script().rtt().poll_error = Some(WorkerError::Crashed);
        let halted = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugHalt,
            WorkerCommand::Halt { timeout_ms: 100 },
        );
        assert!(halted.is_ok(), "the halt reply stands: {halted:?}");
        eprintln!("case halt done");
        let (hub, session) = waiting_rtt_session(&owner);
        let mut hub = waited_halt(hub, session, &owner);
        hub.workers.script().rtt().poll_error = Some(WorkerError::Crashed);
        halted_tick(&mut hub, session);
        eprintln!("case owed done");
        return;
    }
    let stderr = crate::test_child::child_stderr(
        "sessions::tests::a_catch_up_loss_after_a_halt_or_on_a_halted_tick_writes_its_rebuild_line",
        REBUILD_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        true,
    );
    let mut from = 0;
    for case in ["halt", "owed"] {
        let end = stderr
            .find(&format!("case {case} done"))
            .unwrap_or_else(|| panic!("no {case} case: {stderr}"));
        let rebuilds: Vec<&str> = stderr[from..end]
            .lines()
            .filter_map(|line| line.find("TIMING hub-rebuild ").map(|at| &line[at..]))
            .collect();
        assert_eq!(rebuilds.len(), 1, "{case}: {stderr}");
        assert!(
            rebuilds[0].contains(" cause=WorkerCrashed "),
            "{case}: {}",
            rebuilds[0]
        );
        from = end;
    }
}

// Ring outlives its subscribers until the session ends
#[test]
fn a_channel_ring_keeps_its_bytes_after_its_last_subscriber_leaves() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    target_writes(&hub, 0, b"kept");
    tick(&mut hub, session);
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    subscribe_ram(&mut hub, session, &owner, 0);
    let (bytes, lost, epoch) = read_rtt(&mut hub, session, &owner, 0, 0);
    assert_eq!((bytes, lost, epoch), (b"kept".to_vec(), 0, 1));
}

// Driver guard: an RTT command with no subscriber fails the row
#[test]
fn the_test_driver_fails_a_row_whose_hub_sends_rtt_without_a_subscriber() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    // Same script as the session worker (as a hub drain would send)
    let worker = hub.workers.clone().start(&probe("a", Some("A"))).unwrap();
    worker
        .execute(WorkerCommand::RttAttach { scan: RttScan::Ram })
        .unwrap();
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tick(&mut hub, session);
    }))
    .unwrap_err();
    let message = failed.downcast_ref::<String>().unwrap();
    assert!(
        message.contains("sent while no client subscribed"),
        "{message}"
    );
}

// Failed rebuild (detached) or close ends every ring feed and wakes it
#[test]
fn a_failed_rebuild_or_a_close_ends_the_sessions_rtt_feeds() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    let (feed, _, _) = hub.rtt_feed(session, owner.connection_id(), 0).unwrap();
    let mut woken = feed.woken();
    woken.borrow_and_update();
    hub.workers.script().set_start_fails(true);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed);
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert!(feed.has_ended());
    assert!(woken.has_changed().unwrap_or(true));
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    let (feed, _, _) = hub.rtt_feed(session, owner.connection_id(), 0).unwrap();
    assert!(!feed.has_ended());
    hub.close_session(session).unwrap();
    assert!(feed.has_ended());
}

fn rtt_write(len: usize) -> WorkerCommand {
    WorkerCommand::RttWrite {
        channel: 0,
        data: RttWriteData::new(vec![b'w'; len]).unwrap(),
    }
}

fn rtt_refusal(code: WorkerErrorCode) -> WorkerError {
    WorkerError::Typed {
        code,
        message: "scripted rtt refusal".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

// Short write answers what the target took: one rtt_write, no retry
#[test]
fn a_write_sends_one_rtt_write_and_answers_what_the_target_took() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 1);
    hub.workers.script().rtt().write_room = Some(16);
    for (len, taken) in [(10, 10), (20, 16)] {
        let from = sent_count(&hub);
        let (_, reply) = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::RttWrite,
            rtt_write(len),
        )
        .unwrap();
        assert_eq!(
            reply,
            WorkerReply::RttWritten {
                channel: 0,
                bytes_written: taken
            }
        );
        let sent = sent_since(&hub, from);
        assert_eq!(sent.last(), Some(&rtt_write(len)), "{sent:?}");
        let writes = sent
            .iter()
            .filter(|command| matches!(command, WorkerCommand::RttWrite { .. }))
            .count();
        assert_eq!(writes, 1, "{sent:?}");
    }
}

// Observer or stranger write is refused before any worker command
#[test]
fn an_observer_write_is_refused_and_sends_no_worker_command() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 1);
    let from = sent_count(&hub);
    for who in [ConnectionCredential::issue(), ConnectionCredential::issue()] {
        let refused =
            test_driver::execute_command(&mut hub, session, &who, Method::RttWrite, rtt_write(4));
        assert!(
            matches!(refused, Err(SessionError::ObserverMutation(_))),
            "{refused:?}"
        );
    }
    assert_eq!(sent_since(&hub, from), []);
}

// Write refused not_attached or corrupted drops the handle: the next
// tick attaches, epoch +1, short or channel_missing keeps it
#[test]
fn a_write_refusal_drops_the_handle_only_when_it_says_the_block_is_gone() {
    let cases = [
        (Some(WorkerErrorCode::RttNotAttached), true),
        (Some(WorkerErrorCode::RttCorrupted), true),
        (Some(WorkerErrorCode::RttChannelMissing), false),
        (None, false),
    ];
    for (code, drops) in cases {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &owner, 0);
        hub.workers.script().rtt().write_room = Some(2);
        hub.workers.script().rtt().write_error = code.map(rtt_refusal);
        let written =
            test_driver::execute_command(&mut hub, session, &owner, Method::RttWrite, rtt_write(4));
        match code {
            Some(code) => assert!(
                matches!(
                    &written,
                    Err(SessionError::Worker(WorkerError::Typed { code: got, .. })) if *got == code
                ),
                "{written:?}"
            ),
            None => assert_eq!(
                written.unwrap().1,
                WorkerReply::RttWritten {
                    channel: 0,
                    bytes_written: 2
                }
            ),
        }
        hub.workers.script().rtt().write_error = None;
        let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
        assert_eq!(attached, !drops, "{code:?}");
        let from = sent_count(&hub);
        tick(&mut hub, session);
        let sent = sent_since(&hub, from);
        let sends_attach = matches!(sent[1], WorkerCommand::RttAttach { .. });
        assert_eq!(sends_attach, drops, "{code:?}: {sent:?}");
        if !drops {
            assert_eq!(polled(&sent[1]).0, 0, "{code:?}");
        }
        let (_, epoch, attached) =
            test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
        assert_eq!(
            (epoch, attached),
            (if drops { 2 } else { 1 }, true),
            "{code:?}"
        );
        assert_eq!(state_of(&hub, session), SessionState::Connected);
    }
}

// Write refusal begun before a rebuild drops nothing on the new one
#[test]
fn a_stale_write_refusal_keeps_the_rebuilt_sessions_handle() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    let write = rtt_write(4);
    let stale = hub
        .begin_command(session, &owner, Method::RttWrite, &write)
        .unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    tick(&mut hub, session);
    let (_, epoch, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert_eq!((epoch, attached), (2, true));
    let refusal = rtt_refusal(WorkerErrorCode::RttNotAttached);
    let _ = end_command(
        &mut &mut hub,
        session,
        stale,
        Err(&refusal),
        None,
        FlashRestart::NotRestarted,
        FlashedBlock(None, true),
    );
    let (_, epoch, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert_eq!((epoch, attached), (2, true));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(polled(&sent[1]).0, 0, "{sent:?}");
}

// Attach refused corrupted under a subscribe leaves the held handle:
// the next tick polls, no new attach
#[test]
fn a_refused_attach_under_subscribe_leaves_the_held_handle() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    hub.workers.script().rtt().attach = Some(Err(rtt_refusal(WorkerErrorCode::RttCorrupted)));
    let refused = test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::RttSubscribe,
        WorkerCommand::RttAttach { scan: RttScan::Ram },
    );
    assert!(refused.is_err(), "{refused:?}");
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(polled(&sent[1]).0, 0, "{sent:?}");
    let (_, epoch, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert_eq!((epoch, attached), (1, true));
}

// Drained and dropped summed over every summary line the sink got
fn summed(handed: &std::sync::Mutex<Vec<Handed>>) -> (u64, u64) {
    let handed = handed.lock().unwrap();
    let summaries = handed.iter().filter_map(|item| match item {
        Handed::Rtt(_, RttLogLine::Summary { drained, dropped }) => Some((*drained, *dropped)),
        _ => None,
    });
    summaries.fold((0, 0), |(drained, dropped), (d, p)| {
        (drained + d, dropped + p)
    })
}

// RTT session whose summary lines go to a recording sink
fn logged_rtt_session(
    owner: &ConnectionCredential,
) -> (
    TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    SessionId,
    Arc<std::sync::Mutex<Vec<Handed>>>,
) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let handed = Arc::new(std::sync::Mutex::new(Vec::new()));
    hub.set_event_sink(Box::new(HandedSink(Arc::clone(&handed))));
    let session = rtt_session(&mut hub, owner);
    subscribe_ram(&mut hub, session, owner, 0);
    (hub, session, handed)
}

// The summary lines count every drained byte and nothing as dropped
#[test]
fn the_rtt_summary_lines_count_the_drained_bytes() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session, handed) = logged_rtt_session(&owner);
    target_writes(&hub, 0, b"hello");
    tick(&mut hub, session);
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    assert_eq!(summed(&handed), (5, 0));
}

// Bytes past the ring cap count as dropped in the summary lines
#[test]
fn the_rtt_summary_lines_count_the_bytes_the_ring_dropped() {
    const OVER: usize = 100;
    let owner = ConnectionCredential::issue();
    let (mut hub, session, handed) = logged_rtt_session(&owner);
    let total = RTT_RING_BYTES + OVER;
    target_writes(&hub, 0, &vec![b'x'; total]);
    for _ in 0..total.div_ceil(RTT_DRAIN_BYTES_PER_TICK) {
        tick(&mut hub, session);
    }
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    assert_eq!(summed(&handed), (total as u64, OVER as u64));
}

// Subscribe refused before its attach (slot busy) leaves no ring and
// no block: a subscribe naming another block is accepted after it
#[test]
fn a_subscribe_refused_before_its_attach_leaves_no_ring_and_frees_the_block() {
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    let mut timing = CommandTiming::default();
    let pending = begin_waiting(
        &mut &mut hub,
        session,
        &owner,
        Method::DebugHalt,
        &halt,
        None,
        None,
        &mut timing,
    )
    .unwrap();
    let refused = test_driver::rtt_subscribe(&mut hub, session, &observer, 0, RttScan::Ram);
    assert!(
        matches!(refused, Err(SessionError::OperationInFlight)),
        "{refused:?}"
    );
    let replied = super::long_op::run_command(&mut &mut hub, session, &pending, halt.clone());
    let result = replied
        .as_ref()
        .map(|reply| execution_of(execution_effect(&halt), reply));
    end_command(
        &mut &mut hub,
        session,
        pending,
        result,
        None,
        FlashRestart::NotRestarted,
        FlashedBlock(None, true),
    )
    .unwrap();
    assert!(
        hub.runtime(session).unwrap().rtt.feed(0).is_none(),
        "ring kept"
    );
    let other = RttScan::Exact {
        address: 0x2000_0000,
    };
    let accepted = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, other);
    assert!(accepted.is_ok(), "{accepted:?}");
}

// Re-subscribe whose attach answers after a worker restart keeps the
// ring a past subscriber left
#[test]
fn a_resubscribe_answered_after_a_worker_restart_keeps_the_old_ring() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    target_writes(&hub, 0, b"kept");
    tick(&mut hub, session);
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    let started = hub
        .rtt_subscribe(session, owner.connection_id(), 0, RttScan::Ram)
        .unwrap();
    assert!(matches!(started, RttSubscribe::Attach));
    let generation = hub.generation(session).unwrap();
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let stale = hub.rtt_attached(
        session,
        owner.connection_id(),
        0,
        generation,
        Ok(up_only(rtt_channels(&[0, 1]))),
    );
    assert!(stale.is_err(), "{stale:?}");
    let feed = hub
        .runtime(session)
        .unwrap()
        .rtt
        .feed(0)
        .expect("ring dropped");
    assert_eq!(feed.with_ring(|ring| ring.window(0, 64).bytes), b"kept");
}

// Two first attaches on one channel: second joins the run, gets answer
// Refused first leaves the ring and drain to the other
#[test]
fn a_refused_first_attach_keeps_the_ring_of_another_attach_on_its_channel() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let first = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    let generation = hub.generation(session).unwrap();
    let started = hub
        .rtt_subscribe(session, first.connection_id(), 0, RttScan::Ram)
        .unwrap();
    assert!(matches!(started, RttSubscribe::Attach));
    let joined = hub
        .rtt_subscribe(session, second.connection_id(), 0, RttScan::Ram)
        .unwrap();
    let RttSubscribe::Join {
        generation: joined_at,
        answer,
    } = joined
    else {
        panic!("second subscriber did not join: {joined:?}");
    };
    assert_eq!(joined_at, generation);
    let refused = hub.rtt_attached(
        session,
        first.connection_id(),
        0,
        generation,
        Err(WorkerError::Timeout),
    );
    assert!(refused.is_err(), "{refused:?}");
    assert!(matches!(answer.try_recv(), Ok(Err(WorkerError::Timeout))));
    hub.rtt_attached(
        session,
        second.connection_id(),
        0,
        generation,
        Ok(up_only(rtt_channels(&[0, 1]))),
    )
    .unwrap();
    target_writes(&hub, 0, b"after");
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert_eq!(
        polled(&sent_since(&hub, from)[1]),
        (0, RTT_DRAIN_BYTES_PER_TICK)
    );
    assert_eq!(
        read_rtt(&mut hub, session, &second, 0, 0),
        (b"after".to_vec(), 0, 1)
    );
}

// Refused subscribe to a missing channel keeps the handle of the others
#[test]
fn a_subscribe_to_a_missing_channel_keeps_the_handle_of_the_subscribed_ones() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    assert!(matches!(
        test_driver::rtt_subscribe(&mut hub, session, &owner, 5, RttScan::Ram),
        Err(SessionError::RttChannelMissing)
    ));
    let (_, epoch, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert_eq!((epoch, attached), (1, true));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(polled(&sent[1]), (0, RTT_DRAIN_BYTES_PER_TICK));
}

// Tick refused by a status poll in flight marks no drain, refused by
// a command the controller sent it marks one before the next command
#[test]
fn only_a_tick_refused_by_a_controller_command_drains_before_the_next_command() {
    let read = WorkerCommand::ReadRegister { name: "pc".into() };
    for by_command in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.wait_deadlines.status = std::time::Duration::from_secs(5);
        let owner = ConnectionCredential::issue();
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &owner, 0);
        if by_command {
            let pending = hub
                .begin_command(session, &owner, Method::DebugReadRegister, &read)
                .unwrap();
            assert!(hub.begin_poll(session).unwrap().is_none());
            hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
                .unwrap();
        } else {
            let status = hub.begin_poll(session).unwrap().unwrap();
            assert!(hub.begin_poll(session).unwrap().is_none());
            assert_eq!(hub.finish_status(session, &status, Ok(None)), Ok(None));
        }
        let from = sent_count(&hub);
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugReadRegister,
            read.clone(),
        )
        .unwrap();
        let sent = sent_since(&hub, from);
        if by_command {
            assert_eq!(sent.len(), 2, "{sent:?}");
            assert_eq!(polled(&sent[0]), (0, RTT_DRAIN_BYTES_PER_TICK));
            assert_eq!(sent[1], read);
        } else {
            assert_eq!(sent, std::slice::from_ref(&read));
        }
    }
}

// Set only in rebuild-line child process (opi-hub lines to its stderr)
const REBUILD_LINE_CHILD: &str = "OPI_HUB_TEST_REBUILD_LINE_CHILD";

// Loss in a due RTT drain or a subscribe attach rebuilds the session
// and each rebuild writes its hub-rebuild line (timing on)
#[test]
fn a_due_drain_or_subscribe_loss_writes_its_rebuild_line() {
    if std::env::var_os(REBUILD_LINE_CHILD).is_some() {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.wait_deadlines.status = std::time::Duration::from_secs(5);
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &owner, 0);
        // Poll skipped behind a command marks the drain due
        hub.set_command_waiting(session, true).unwrap();
        assert!(hub.begin_poll(session).unwrap().is_none());
        hub.set_command_waiting(session, false).unwrap();
        hub.workers.script().rtt().poll_error = Some(WorkerError::Crashed);
        let read = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugReadRegister,
            WorkerCommand::ReadRegister { name: "pc".into() },
        );
        assert!(
            matches!(read, Err(SessionError::StaleGeneration)),
            "{read:?}"
        );
        eprintln!("case drain done");
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = rtt_session(&mut hub, &owner);
        hub.workers.script().rtt().attach = Some(Err(WorkerError::Crashed));
        let subscribed = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
        assert!(subscribed.is_err(), "{subscribed:?}");
        eprintln!("case subscribe done");
        return;
    }
    let stderr = crate::test_child::child_stderr(
        "sessions::tests::a_due_drain_or_subscribe_loss_writes_its_rebuild_line",
        REBUILD_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        true,
    );
    let mut from = 0;
    for case in ["drain", "subscribe"] {
        let end = stderr
            .find(&format!("case {case} done"))
            .unwrap_or_else(|| panic!("no {case} case: {stderr}"));
        let rebuilds: Vec<&str> = stderr[from..end]
            .lines()
            .filter_map(|line| line.find("TIMING hub-rebuild ").map(|at| &line[at..]))
            .collect();
        assert_eq!(rebuilds.len(), 1, "{case}: {stderr}");
        assert!(
            rebuilds[0].contains(" cause=WorkerCrashed "),
            "{case}: {}",
            rebuilds[0]
        );
        from = end;
    }
}

// Subscriber change gives its whole hub-rtt line, a summary none
#[test]
fn a_subscriber_change_gives_its_hub_rtt_line() {
    use super::control::subscriber_line;
    let session = SessionId::from_be_bytes(7_u128.to_be_bytes());
    let at = 1_700_000_000_123;
    let subscribed = RttLogLine::Subscribed {
        connection: 7,
        channel: 1,
    };
    assert_eq!(
        subscriber_line(at, session, &subscribed, 1).as_deref(),
        Some(
            format!(
                "TIMING hub-rtt at_unix_ms=1700000000123 session={session} connection=7 channel=1 event=subscribed subscribers=1"
            )
            .as_str()
        )
    );
    let unsubscribed = RttLogLine::Unsubscribed {
        connection: 7,
        channel: 1,
    };
    let line = subscriber_line(at, session, &unsubscribed, 0).unwrap();
    assert!(
        line.ends_with(" event=unsubscribed subscribers=0"),
        "{line}"
    );
    let summary = RttLogLine::Summary {
        drained: 3,
        dropped: 0,
    };
    assert_eq!(subscriber_line(at, session, &summary, 0), None);
}

// Set only in subscriber-line child (opi-hub lines go to its stderr)
const SUBSCRIBER_LINE_CHILD: &str = "OPI_HUB_TEST_SUBSCRIBER_LINE_CHILD";

// Subscribe, unsubscribe, close and a shared channel each log the
// count after their change, and only with timing on
#[test]
fn subscriber_changes_write_hub_rtt_lines_only_with_timing_on() {
    const TEST: &str =
        "sessions::tests::subscriber_changes_write_hub_rtt_lines_only_with_timing_on";
    if std::env::var_os(SUBSCRIBER_LINE_CHILD).is_some() {
        let owner = ConnectionCredential::issue();
        let observer = ConnectionCredential::issue();
        let second = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &observer, 0);
        subscribe_ram(&mut hub, session, &observer, 1);
        hub.rtt_unsubscribe(session, observer.connection_id(), 1)
            .unwrap();
        subscribe_ram(&mut hub, session, &observer, 1);
        hub.disconnect(observer.connection_id()).unwrap();
        subscribe_ram(&mut hub, session, &owner, 0);
        subscribe_ram(&mut hub, session, &second, 0);
        eprintln!("case shared done");
        return;
    }
    let stderr = crate::test_child::child_stderr(
        TEST,
        SUBSCRIBER_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        true,
    );
    // Event and count of each hub-rtt line, in log order
    let changes: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("TIMING hub-rtt "))
        .filter_map(|line| line.find(" event=").map(|at| &line[at + 1..]))
        .collect();
    let subscribe = [
        "event=subscribed subscribers=1",
        "event=subscribed subscribers=2",
        "event=unsubscribed subscribers=1",
        "event=subscribed subscribers=2",
    ];
    let close = [
        "event=unsubscribed subscribers=1",
        "event=unsubscribed subscribers=0",
    ];
    // Two connections on one channel count twice
    let shared = [
        "event=subscribed subscribers=1",
        "event=subscribed subscribers=2",
    ];
    assert_eq!(
        changes,
        [&subscribe[..], &close, &shared].concat(),
        "{stderr}"
    );
    let stderr = crate::test_child::child_stderr(
        TEST,
        SUBSCRIBER_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        false,
    );
    assert!(stderr.contains("case shared done"), "{stderr}");
    assert!(!stderr.contains("TIMING hub-rtt "), "{stderr}");
}

// Replacement that cannot start leaves the session detached and says
// why on the hub log, beside its start-failed rebuild line
#[test]
fn a_replacement_that_cannot_start_logs_its_detach() {
    if std::env::var_os(REBUILD_LINE_CHILD).is_some() {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        hub.workers.script().set_start_fails(true);
        eprintln!("case start session {session}");
        let lost = test_driver::handle_loss(&mut hub, session, HubLoss::ProbeDisconnected);
        assert!(lost.is_err(), "{lost:?}");
        assert_eq!(state_of(&hub, session), SessionState::Detached);
        eprintln!("case start done");
        return;
    }
    let stderr = crate::test_child::child_stderr(
        "sessions::tests::a_replacement_that_cannot_start_logs_its_detach",
        REBUILD_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        true,
    );
    let start = stderr.find("case start session ").expect(&stderr);
    let end = stderr.find("case start done").expect(&stderr);
    let session = stderr[start..].lines().next().unwrap()["case start session ".len()..].trim();
    let reason = serde_json::to_string(&ReattachFailure::WorkerStartFailed {
        error: "worker IPC failed: scripted start failure".into(),
    })
    .unwrap();
    let detached: Vec<&str> = stderr[start..end]
        .lines()
        .filter_map(|line| line.find("rebuild: session ").map(|at| &line[at..]))
        .collect();
    assert_eq!(
        detached,
        [format!("rebuild: session {session} detached {reason}")],
        "{stderr}"
    );
    let rebuilds: Vec<&str> = stderr[start..end]
        .lines()
        .filter(|line| line.contains("TIMING hub-rebuild "))
        .collect();
    assert_eq!(rebuilds.len(), 1, "{stderr}");
    assert!(
        rebuilds[0].contains(" outcome=start-failed"),
        "{}",
        rebuilds[0]
    );
}

// Third crash with a budget of 2 detaches and logs one detach line,
// crashes 1 and 2 rebuild and log none
#[test]
fn a_spent_crash_budget_logs_one_detach_line_on_the_third_crash() {
    const BUDGET: u32 = 2;
    if std::env::var_os(REBUILD_LINE_CHILD).is_some() {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.crash_rebuilds = Some(BUDGET);
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        eprintln!("case budget session {session}");
        for crash in 1..=BUDGET + 1 {
            eprintln!("case crash {crash}");
            let _ = test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed);
        }
        assert_eq!(state_of(&hub, session), SessionState::Detached);
        eprintln!("case budget done");
        return;
    }
    let stderr = crate::test_child::child_stderr(
        "sessions::tests::a_spent_crash_budget_logs_one_detach_line_on_the_third_crash",
        REBUILD_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        true,
    );
    let start = stderr.find("case budget session ").expect(&stderr);
    let end = stderr.find("case budget done").expect(&stderr);
    let session = stderr[start..].lines().next().unwrap()["case budget session ".len()..].trim();
    let reason =
        serde_json::to_string(&ReattachFailure::RestartBudgetSpent { rebuilds: BUDGET }).unwrap();
    // Each detach line with the crash it follows
    let mut crash = String::new();
    let mut detached = Vec::new();
    for line in stderr[start..end].lines() {
        if let Some(at) = line.find("case crash ") {
            crash = line[at..].to_owned();
        } else if let Some(at) = line.find("rebuild: session ")
            && line.contains(" detached ")
        {
            detached.push((crash.clone(), line[at..].to_owned()));
        }
    }
    assert_eq!(
        detached,
        [(
            "case crash 3".to_owned(),
            format!("rebuild: session {session} detached {reason}")
        )],
        "{stderr}"
    );
}

// Access closing the session at its Nth opi-hub access, before running
// (a close landing while the worker answers, outside the lock)
struct ClosesAt<'a> {
    hub: &'a mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
    access: usize,
    accesses: usize,
}

impl HubAccess<ScriptedWorker> for ClosesAt<'_> {
    type Door = NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        self.accesses += 1;
        let (session, close) = (self.session, self.accesses == self.access);
        (&mut *self.hub).with(|h| {
            if close {
                drop(h.close_session(session).unwrap());
            }
            f(h)
        })
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (&mut *self.hub).discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        (&mut *self.hub).start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        self.hub.wait_deadlines
    }
}

// Access that runs one step on the hub when a rebuild starts its
// replacement (old worker stopped, session recovering, opi-hub unlocked)
struct DuringStart<'a, F> {
    hub: &'a mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    during: Option<F>,
}

impl<F> HubAccess<ScriptedWorker> for DuringStart<'_, F>
where
    F: FnOnce(&mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>),
{
    type Door = NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        (&mut *self.hub).with(f)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (&mut *self.hub).discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        if let Some(during) = self.during.take() {
            during(&mut *self.hub);
        }
        (&mut *self.hub).start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        self.hub.wait_deadlines
    }
}

fn recoveries(hub: &mut SessionHub<ScriptedWorker>, subscription: &mut Subscription) -> usize {
    hub.poll(subscription)
        .unwrap()
        .iter()
        .filter(|event| matches!(event.kind, SessionEventKind::Recovery { .. }))
        .count()
}

// Bench order: drain loses its outcome, read lands during replacement
// start, reattach succeeds: read refused, session rebuilds once
#[test]
fn a_command_during_a_rebuild_is_refused_and_the_session_rebuilds_once() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = draining_session(&mut hub, &owner, RTT_DRAIN_BYTES_PER_TICK);
    let starts = hub.workers.starts();
    let mut subscription = recording(&mut hub);
    hub.workers.script().rtt().poll_error = Some(WorkerError::Typed {
        code: WorkerErrorCode::ReadFailed,
        message: "scripted lost drain".into(),
        target_state_uncertain: TargetStateKnowledge::Uncertain,
        flash_unchanged: false,
        verify_effect: None,
    });
    let mut during = None;
    let mut reached = None;
    {
        let mut access = DuringStart {
            hub: &mut hub,
            during: Some(
                |hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>| {
                    hub.workers.script().rtt().poll_error = None;
                    // Stopped worker loses whatever still reaches it
                    hub.workers.script().set_lose_commands(true);
                    let from = sent_count(hub);
                    during = Some(test_driver::execute_command(
                        &mut *hub,
                        session,
                        &owner,
                        Method::DebugReadMemory,
                        read_command(),
                    ));
                    reached = Some(sent_since(hub, from).len());
                    hub.workers.script().set_lose_commands(false);
                },
            ),
        };
        let _ = exchange_poll(&mut access, session);
    }
    assert!(
        matches!(during, Some(Err(SessionError::TargetRecovering))),
        "{during:?}"
    );
    assert_eq!(reached, Some(0));
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(hub.workers.starts(), starts + 1);
    assert_eq!(recoveries(&mut hub, &mut subscription), 1);
}

// A loss reported while the session recovers plans no second rebuild
// and changes nothing (queue, lease, budget, events)
#[test]
fn a_loss_while_the_session_recovers_plans_no_second_rebuild_and_changes_nothing() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let other = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let generation = hub.generation(session).unwrap();
    let loss = |cause| SessionLoss {
        generation,
        cause,
        after_flash: false,
    };
    assert!(
        hub.begin_loss(session, loss(HubLoss::OutcomeUncertain))
            .unwrap()
            .is_some()
    );
    // Taken during recovering: control, one queued operation
    hub.acquire_control(session, &other).unwrap();
    hub.queue_operation(
        session,
        &other,
        Method::DebugRun,
        command_policy(&WorkerCommand::Run),
    )
    .unwrap();
    let queued = hub.queued_len(session).unwrap();
    let hold = hub.leases.hold(session);
    let crash_rebuilds = hub.runtime(session).unwrap().crash_rebuilds;
    let seq = hub.last_event_seq();
    for cause in [
        HubLoss::WorkerCrashed,
        HubLoss::OutcomeUncertain,
        HubLoss::ClientDisconnected,
    ] {
        assert!(
            hub.begin_loss(session, loss(cause)).unwrap().is_none(),
            "{cause:?}"
        );
    }
    assert_eq!(state_of(&hub, session), SessionState::Recovering);
    assert_eq!(hub.queued_len(session).unwrap(), queued);
    assert_eq!(hub.leases.hold(session), hold);
    assert_eq!(hub.runtime(session).unwrap().crash_rebuilds, crash_rebuilds);
    assert_eq!(hub.last_event_seq(), seq);
    // A flash job is refused before it stages its image
    assert_eq!(
        hub.check_session_write(
            session,
            &other,
            Method::FlashProgram,
            &program_command(),
            None
        ),
        Err(SessionError::TargetRecovering)
    );
    // The write check lets a detach through (the command start refuses
    // it, and the detach closes the session instead)
    assert_eq!(
        hub.check_session_write(
            session,
            &other,
            Method::SessionDetach,
            &WorkerCommand::Detach,
            None
        ),
        Ok(())
    );
}

// Detach reaching command start of recovering session is refused, no
// slot, queue, id, event or worker command, then closes without worker
#[test]
fn a_detach_command_never_starts_on_a_recovering_session() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    test_driver::begin_loss(&mut *hub, session, HubLoss::OutcomeUncertain).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Recovering);
    let sent = hub.workers.script().commands().len();
    let next = hub.next_operation_id;
    let seq = hub.last_event_seq();
    let begun = hub.begin_authorized_command(
        session,
        &owner,
        Method::SessionDetach,
        &WorkerCommand::Detach,
        None,
        None,
    );
    assert!(
        matches!(begun, Err(SessionError::TargetRecovering)),
        "{begun:?}"
    );
    let runtime = hub.runtime(session).unwrap();
    assert!(!runtime.slot.holds_command() && !runtime.slot.holds_status());
    assert_eq!(hub.queued_len(session).unwrap(), 0);
    assert_eq!(hub.next_operation_id, next);
    assert_eq!(hub.last_event_seq(), seq);
    assert_eq!(hub.workers.script().commands().len(), sent);
    let (_, _, reason) = hub.close_without_worker(session, &owner).unwrap().unwrap();
    assert_eq!(reason, DetachResultReason::SessionRecovering);
    assert_eq!(hub.workers.script().commands().len(), sent);
}

// Commands are refused while the rebuild runs, then served when it
// connects and refused as detached when it detaches
#[test]
fn commands_during_a_rebuild_are_refused_then_answered_by_how_it_ends() {
    for detaches in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        let halt = || WorkerCommand::Halt { timeout_ms: 100 };
        let mut during = Vec::new();
        {
            let access = DuringStart {
                hub: &mut hub,
                during: Some(
                    |hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>| {
                        if detaches {
                            hub.workers.script().set_attach(ScriptedAttach::OtherProbe);
                        }
                        let from = sent_count(hub);
                        for (kind, command) in [
                            (Method::DebugHalt, halt()),
                            (Method::DebugReadMemory, read_command()),
                        ] {
                            let refused = test_driver::execute_command(
                                &mut *hub, session, &owner, kind, command,
                            )
                            .err();
                            during.push((refused, sent_since(hub, from).len()));
                        }
                    },
                ),
            };
            test_driver::handle_loss(access, session, HubLoss::WorkerCrashed).unwrap();
        }
        let refused = || (Some(SessionError::TargetRecovering), 0);
        assert_eq!(during, [refused(), refused()], "{detaches}");
        for (kind, command) in [
            (Method::DebugHalt, halt()),
            (Method::DebugReadMemory, read_command()),
        ] {
            let answer = test_driver::execute_command(&mut hub, session, &owner, kind, command);
            if detaches {
                assert_eq!(
                    answer.err(),
                    Some(SessionError::SessionDetached {
                        under_reset_hint: false,
                    }),
                    "{kind:?}"
                );
            } else {
                assert!(answer.is_ok(), "{kind:?}: {answer:?}");
            }
        }
    }
}

// Session closed while its worker answers the status: the request
// answers unknown session (the finish error is not dropped)
#[test]
fn a_session_closed_while_its_status_is_answered_answers_unknown_session() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let sent = hub.workers.script().commands().len();
    // Access 1 claims the slot, access 2 finishes the exchange
    let mut closing = ClosesAt {
        hub: &mut hub,
        session,
        access: 2,
        accesses: 0,
    };
    assert_eq!(
        exchange_status(&mut closing, session, &owner),
        Err(SessionError::UnknownSession)
    );
    assert_eq!(closing.accesses, 2);
    assert!(matches!(
        hub.workers.script().commands()[sent..],
        [WorkerCommand::Status, ..]
    ));
    assert!(!hub.session_exists(session));
}

// Next drain after a tick, as the poll thread asks for it
fn next_drain(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
) -> NextDrain {
    exchange_next_drain(&mut &mut *hub, session).unwrap()
}

// Running session subscribed on channel 0 with bytes waiting
fn draining_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
    waiting: usize,
) -> SessionId {
    let session = rtt_session(hub, owner);
    subscribe_ram(hub, session, owner, 0);
    target_writes(hub, 0, &vec![b'x'; waiting]);
    session
}

// Drain filling its budget runs the next one at once, a short one
// ends the run, exactly the budget re-polls, one byte less does not
#[test]
fn a_drain_that_fills_its_budget_runs_the_next_at_once_and_a_short_one_ends_the_run() {
    const FULL_DRAINS: usize = 5;
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let short = RTT_DRAIN_BYTES_PER_TICK - 1;
    let session = draining_session(
        &mut hub,
        &owner,
        FULL_DRAINS * RTT_DRAIN_BYTES_PER_TICK + short,
    );
    tick(&mut hub, session);
    for drain in 1..=FULL_DRAINS {
        let from = sent_count(&hub);
        assert_eq!(
            next_drain(&mut hub, session),
            NextDrain::Ran,
            "drain {drain}"
        );
        let sent = sent_since(&hub, from);
        assert_eq!(sent.len(), 1, "drain {drain}: {sent:?}");
        assert_eq!(polled(&sent[0]), (0, RTT_DRAIN_BYTES_PER_TICK));
    }
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
    assert!(sent_since(&hub, from).is_empty());
    for (waiting, polls) in [(RTT_DRAIN_BYTES_PER_TICK, 1), (short, 0)] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = draining_session(&mut hub, &owner, waiting);
        tick(&mut hub, session);
        let from = sent_count(&hub);
        if polls == 1 {
            assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
        }
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
        assert_eq!(sent_since(&hub, from).len(), polls, "waiting {waiting}");
    }
}

// No back-to-back drain without a subscriber, however much the
// target holds
#[test]
fn no_drain_follows_a_tick_without_a_subscriber() {
    let waiting = 4 * RTT_DRAIN_BYTES_PER_TICK;
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    target_writes(&hub, 0, &vec![b'x'; waiting]);
    tick(&mut hub, session);
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
    assert!(sent_since(&hub, from).is_empty());
}

// Backlog a target wrote before its halt: four full drains and a short
// one, each byte numbered so a gap or a reorder shows
const HELD_AT_HALT: usize = 4 * RTT_DRAIN_BYTES_PER_TICK + 100;

fn held_at_halt() -> Vec<u8> {
    (0..=250u8).cycle().take(HELD_AT_HALT).collect()
}

// The ways a core is first seen halted
#[derive(Debug, Clone, Copy)]
enum HaltPath {
    Command,
    Breakpoint,
    WaitedCommand,
    Status,
}

const HALT_PATHS: [HaltPath; 4] = [
    HaltPath::Command,
    HaltPath::Breakpoint,
    HaltPath::WaitedCommand,
    HaltPath::Status,
];

// Halts the core by the path, its own drain included, no halted tick
fn halt_by(
    path: HaltPath,
    hub: Scripted,
    session: SessionId,
    owner: &ConnectionCredential,
) -> Scripted {
    match path {
        HaltPath::Command => {
            let mut hub = hub;
            test_driver::execute_command(
                &mut hub,
                session,
                owner,
                Method::DebugHalt,
                WorkerCommand::Halt { timeout_ms: 100 },
            )
            .unwrap();
            hub
        }
        HaltPath::Breakpoint | HaltPath::Status => {
            let mut hub = hub;
            hub.workers.script().set_status(Ok(WorkerReply::Status {
                run_state: WorkerRunState::Halted,
                stop_reason: Some(StopReason::Breakpoint),
                reset_seen: false,
                semihosting: None,
                watchpoints: Vec::new(),
            }));
            if matches!(path, HaltPath::Status) {
                test_driver::refresh_status(&mut hub, session, owner).unwrap();
            } else {
                tick(&mut hub, session);
            }
            hub
        }
        HaltPath::WaitedCommand => waited_halt(hub, session, owner),
    }
}

// Back-to-back drains the poll thread asks for until the run ends
fn drain_run(hub: &mut Scripted, session: SessionId, path: HaltPath) {
    for _ in 0..=HELD_AT_HALT / RTT_DRAIN_BYTES_PER_TICK + 1 {
        if next_drain(hub, session) == NextDrain::Ended {
            return;
        }
    }
    panic!("{path:?}: the drain run never ended");
}

fn rtt_polls(sent: &[WorkerCommand]) -> Vec<(u32, usize)> {
    sent.iter()
        .filter(|command| matches!(command, WorkerCommand::RttPoll { .. }))
        .map(polled)
        .collect()
}

// Halt with a backlog past one drain: the halt's drain and the run
// after it bring all of it, in order and in full polls, to the owner
// and an observer while the core stays halted
#[test]
fn every_halt_path_brings_the_whole_rtt_backlog_to_every_subscriber() {
    for path in HALT_PATHS {
        let owner = ConnectionCredential::issue();
        let observer = ConnectionCredential::issue();
        let (mut hub, session) = waiting_rtt_session(&owner);
        subscribe_ram(&mut hub, session, &observer, 0);
        target_writes(&hub, 0, &held_at_halt());
        let from = sent_count(&hub);
        let mut hub = halt_by(path, hub, session, &owner);
        drain_run(&mut hub, session, path);
        let sent = sent_since(&hub, from);
        assert_eq!(
            rtt_polls(&sent),
            vec![(0, RTT_DRAIN_BYTES_PER_TICK); HELD_AT_HALT.div_ceil(RTT_DRAIN_BYTES_PER_TICK)],
            "{path:?}: {sent:?}"
        );
        assert!(
            !sent
                .iter()
                .any(|command| matches!(command, WorkerCommand::Run | WorkerCommand::Step)),
            "{path:?}: {sent:?}"
        );
        assert!(hub.halted(session).unwrap(), "{path:?}");
        for who in [&owner, &observer] {
            let (bytes, lost, _) = read_rtt(&mut hub, session, who, 0, 0);
            assert_eq!((bytes.len(), lost), (HELD_AT_HALT, 0), "{path:?}");
            assert!(bytes == held_at_halt(), "{path:?}: bytes out of order");
        }
    }
}

// Halted core with nothing written: a tick's full drain ends the run;
// a halt command's catch-up (one channel) is followed by one empty
// full drain; a waited halt or a status runs one empty full drain.
// Then a later halted tick sends status only, and a step runs one
// empty full drain
#[test]
fn a_halt_with_an_empty_rtt_buffer_ends_its_drain_run_at_once() {
    for path in HALT_PATHS {
        let owner = ConnectionCredential::issue();
        let (hub, session) = waiting_rtt_session(&owner);
        let from = sent_count(&hub);
        let mut hub = halt_by(path, hub, session, &owner);
        let (run_drains, polls) = match path {
            HaltPath::Breakpoint => (0, 1),
            HaltPath::Command => (1, 2),
            HaltPath::WaitedCommand | HaltPath::Status => (1, 1),
        };
        for _ in 0..run_drains {
            assert_eq!(next_drain(&mut hub, session), NextDrain::Ran, "{path:?}");
        }
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ended, "{path:?}");
        let sent = sent_since(&hub, from);
        assert_eq!(
            rtt_polls(&sent),
            vec![(0, RTT_DRAIN_BYTES_PER_TICK); polls],
            "{path:?}: {sent:?}"
        );
        assert_eq!(
            halted_tick(&mut hub, session),
            [WorkerCommand::Status],
            "{path:?}"
        );
        // A step ends halted for a new reason: that halt is read once
        let from = sent_count(&hub);
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugStep,
            WorkerCommand::Step,
        )
        .unwrap();
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ran, "{path:?}");
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ended, "{path:?}");
        assert_eq!(
            rtt_polls(&sent_since(&hub, from)),
            [(0, RTT_DRAIN_BYTES_PER_TICK)],
            "{path:?}"
        );
    }
}

// Halt with a short backlog on channel 0 and a long one on channel 1:
// both channels reach the subscriber whole while the core stays halted
#[test]
fn every_halt_path_brings_every_subscribed_channel_whole() {
    const SHORT: usize = 100;
    for path in HALT_PATHS {
        let owner = ConnectionCredential::issue();
        let (mut hub, session) = waiting_rtt_session(&owner);
        subscribe_ram(&mut hub, session, &owner, 1);
        let short: Vec<u8> = held_at_halt()[..SHORT].iter().rev().copied().collect();
        target_writes(&hub, 0, &short);
        target_writes(&hub, 1, &held_at_halt());
        let from = sent_count(&hub);
        let mut hub = halt_by(path, hub, session, &owner);
        drain_run(&mut hub, session, path);
        let sent = sent_since(&hub, from);
        let polls = rtt_polls(&sent);
        let on_channel = |channel| polls.iter().filter(|(c, _)| *c == channel).count();
        assert_eq!(
            on_channel(1),
            HELD_AT_HALT.div_ceil(RTT_DRAIN_BYTES_PER_TICK),
            "{path:?}: {sent:?}"
        );
        // Channel 0 at most once per drain: the catch-up and each run drain
        assert!(on_channel(0) <= on_channel(1) + 1, "{path:?}: {sent:?}");
        assert!(hub.halted(session).unwrap(), "{path:?}");
        for (channel, written) in [(0, short), (1, held_at_halt())] {
            let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, channel, 0);
            assert_eq!(lost, 0, "{path:?} channel {channel}");
            assert!(
                bytes == written,
                "{path:?} channel {channel}: {} bytes",
                bytes.len()
            );
        }
    }
}

// Short tail at a halt (one drain holds it) reaches the owner and an
// observer whole while the core stays halted
#[test]
fn a_short_rtt_tail_at_a_halt_reaches_every_subscriber() {
    const TAIL: &[u8] = b"last words, 20 bytes";
    for path in [HaltPath::Command, HaltPath::Breakpoint] {
        let owner = ConnectionCredential::issue();
        let observer = ConnectionCredential::issue();
        let (mut hub, session) = waiting_rtt_session(&owner);
        subscribe_ram(&mut hub, session, &observer, 0);
        target_writes(&hub, 0, TAIL);
        let mut hub = halt_by(path, hub, session, &owner);
        drain_run(&mut hub, session, path);
        assert!(hub.halted(session).unwrap(), "{path:?}");
        for who in [&owner, &observer] {
            let (bytes, lost, _) = read_rtt(&mut hub, session, who, 0, 0);
            assert_eq!((bytes.as_slice(), lost), (TAIL, 0), "{path:?}");
        }
    }
}

// Halt with a backlog and no subscriber polls nothing and runs no drain
#[test]
fn a_halt_with_no_subscriber_polls_no_rtt() {
    for path in [HaltPath::Command, HaltPath::Breakpoint] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = rtt_session(&mut hub, &owner);
        target_writes(&hub, 0, &held_at_halt());
        let from = sent_count(&hub);
        let mut hub = halt_by(path, hub, session, &owner);
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ended, "{path:?}");
        let sent = sent_since(&hub, from);
        assert!(!sent.iter().any(is_rtt), "{path:?}: {sent:?}");
    }
}

// Subscribe on a halted core reads the whole backlog while the core
// stays halted: the first subscribe with no subscriber at the halt, the
// first after the last unsubscribe once the halt's run ended (both attach
// on the halted core), and a new channel on a handle the run drained
#[test]
fn a_subscribe_on_a_halted_core_brings_the_whole_backlog() {
    // (subscribed at the halt, handle kept)
    for case @ (subscribed, has_handle) in [(false, false), (true, false), (true, true)] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = rtt_session(&mut hub, &owner);
        if subscribed {
            subscribe_ram(&mut hub, session, &owner, 0);
        }
        let mut hub = halt_by(HaltPath::Command, hub, session, &owner);
        drain_run(&mut hub, session, HaltPath::Command);
        if subscribed && !has_handle {
            hub.rtt_unsubscribe(session, owner.connection_id(), 0)
                .unwrap();
        }
        let channel = u32::from(has_handle);
        target_writes(&hub, channel, &held_at_halt());
        let from = sent_count(&hub);
        subscribe_ram(&mut hub, session, &owner, channel);
        drain_run(&mut hub, session, HaltPath::Command);
        let sent = sent_since(&hub, from);
        let attached = sent
            .iter()
            .any(|command| matches!(command, WorkerCommand::RttAttach { .. }));
        assert_eq!(attached, !has_handle, "{case:?}: {sent:?}");
        assert!(
            !sent
                .iter()
                .any(|command| matches!(command, WorkerCommand::Run | WorkerCommand::Step)),
            "{case:?}: {sent:?}"
        );
        assert!(hub.halted(session).unwrap(), "{case:?}");
        let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, channel, 0);
        assert_eq!(lost, 0, "{case:?}");
        assert!(bytes == held_at_halt(), "{case:?}: {} bytes", bytes.len());
    }
}

// Status of a core halted for this reason, no reset seen
fn halted_status(stop_reason: StopReason) -> WorkerReply {
    WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(stop_reason),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }
}

// Session attached under reset with a resolved target (a flash may run)
fn attached_under_reset(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Reset)));
    let attach = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    let reservation = test_driver::reserve_probe(&mut *hub, "a").unwrap();
    let record = discovered(hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut *hub, &reservation, &record).unwrap();
    let reply = worker.execute(attach.clone()).unwrap();
    let facts = SessionFacts::from_attached(&attach, &reply);
    let reported = status_of(worker.execute(WorkerCommand::Status)).unwrap();
    let session = hub
        .install_reserved(
            reservation,
            record,
            Attachment {
                target: Some(selected_target()),
                command: Some(attach),
                facts,
                reported,
            },
            worker,
            owner,
            true,
        )
        .unwrap();
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
    session
}

// The ways a core is first subscribed while halted, with no subscriber
// at the halt
#[derive(Debug, Clone, Copy, PartialEq)]
enum HaltedAtSubscribe {
    AttachUnderReset,
    ResetHalt,
    BreakpointThenResetHalt,
    // Stepped after an attach under reset, then programmed without a run
    FlashWithoutRestart,
    Breakpoint,
}

// Subscribe on a core the hub left at its reset (attach under reset, a
// reset-halt, a reset-halt after a breakpoint halt, a flash without
// restart) polls no RTT: the firmware has not run since the reset. The
// first subscribe attaches (handle set), a second channel on that handle
// is ready. Halted at a breakpoint, both bring the whole backlog.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one route per way a core is left at its reset, read as a list"
)]
fn a_subscribe_on_a_core_halted_at_reset_polls_no_rtt() {
    for route in [
        HaltedAtSubscribe::AttachUnderReset,
        HaltedAtSubscribe::ResetHalt,
        HaltedAtSubscribe::BreakpointThenResetHalt,
        HaltedAtSubscribe::FlashWithoutRestart,
        HaltedAtSubscribe::Breakpoint,
    ] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let at_attach = match route {
            HaltedAtSubscribe::AttachUnderReset => Some((StopReason::Reset, true)),
            HaltedAtSubscribe::Breakpoint => Some((StopReason::Breakpoint, false)),
            _ => None,
        };
        let session = if let Some((stop_reason, under_reset)) = at_attach {
            hub.workers
                .script()
                .set_status(Ok(halted_status(stop_reason)));
            let attach = WorkerCommand::Attach {
                target: Some("STM32F072RB".into()),
                transport: Some(opi_protocol::TargetTransport::Swd),
                under_reset,
                speed_khz: None,
                semihosting: false,
                client_running: false,
            };
            let session = test_driver::attach_target(&mut hub, "a", &owner, attach).unwrap();
            hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
            session
        } else if route == HaltedAtSubscribe::FlashWithoutRestart {
            let session = attached_under_reset(&mut hub, &owner);
            let mut program = program_command();
            if let WorkerCommand::FlashProgram { reset, .. } = &mut program {
                *reset = opi_protocol::ResetAfterProgram::Halt;
            }
            test_driver::execute_command(
                &mut hub,
                session,
                &owner,
                Method::DebugStep,
                WorkerCommand::Step,
            )
            .unwrap();
            hub.workers
                .script()
                .set_program_reply(flash_left_at_reset());
            // The vector catch reads as a fault
            hub.workers
                .script()
                .set_status(Ok(halted_status(StopReason::Fault)));
            test_driver::execute_command(&mut hub, session, &owner, Method::FlashProgram, program)
                .unwrap();
            session
        } else {
            let session = rtt_session(&mut hub, &owner);
            if route == HaltedAtSubscribe::BreakpointThenResetHalt {
                hub = halt_by(HaltPath::Breakpoint, hub, session, &owner);
                drain_run(&mut hub, session, HaltPath::Breakpoint);
            }
            test_driver::execute_command(
                &mut hub,
                session,
                &owner,
                Method::DebugResetHalt,
                WorkerCommand::ResetHalt { timeout_ms: 100 },
            )
            .unwrap();
            session
        };
        let drains = route == HaltedAtSubscribe::Breakpoint;
        // One plain halted status read before the subscribe keeps the mark
        // (the vector catch reads as a fault)
        let reason = if drains {
            StopReason::Breakpoint
        } else {
            StopReason::Fault
        };
        hub.workers.script().set_status(Ok(halted_status(reason)));
        hub.set_halted_poll(Duration::ZERO);
        let from = sent_count(&hub);
        tick(&mut hub, session);
        tick(&mut hub, session);
        let sent = sent_since(&hub, from);
        assert!(sent.contains(&WorkerCommand::Status), "{route:?}: {sent:?}");
        let stop_reason = if drains {
            StopReason::Breakpoint
        } else {
            StopReason::Reset
        };
        assert_eq!(
            execution_of_session(&hub, session),
            CoreExecution::Halted { stop_reason },
            "{route:?}"
        );
        target_writes(&hub, 0, &held_at_halt());
        target_writes(&hub, 1, &held_at_halt());
        // (channel, attaches: no handle yet)
        for case @ (channel, attaches) in [(0, true), (1, false)] {
            let from = sent_count(&hub);
            subscribe_ram(&mut hub, session, &owner, channel);
            drain_run(&mut hub, session, HaltPath::Breakpoint);
            let sent = sent_since(&hub, from);
            let attached = sent
                .iter()
                .any(|command| matches!(command, WorkerCommand::RttAttach { .. }));
            assert_eq!(attached, attaches, "{route:?} {case:?}: {sent:?}");
            assert_eq!(
                !rtt_polls(&sent).is_empty(),
                drains,
                "{route:?} {case:?}: {sent:?}"
            );
            assert!(hub.halted(session).unwrap(), "{route:?} {case:?}");
            let (bytes, _, _) = read_rtt(&mut hub, session, &owner, channel, 0);
            let expected = if drains { held_at_halt() } else { Vec::new() };
            assert!(
                bytes == expected,
                "{route:?} {case:?}: {} bytes",
                bytes.len()
            );
        }
    }
}

// Halt command on a core attached under reset, with a handle: the core
// still has not run since the reset, so neither the halt's catch-up nor
// a later subscribe on a second channel reads RTT
#[test]
fn a_halt_on_a_core_halted_at_reset_reads_no_rtt_after_it() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Reset)));
    let attach = WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    };
    let session = test_driver::attach_target(&mut hub, "a", &owner, attach).unwrap();
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
    target_writes(&hub, 0, &held_at_halt());
    target_writes(&hub, 1, &held_at_halt());
    subscribe_ram(&mut hub, session, &owner, 0);
    drain_run(&mut hub, session, HaltPath::Breakpoint);
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugHalt,
        WorkerCommand::Halt { timeout_ms: 100 },
    )
    .unwrap();
    drain_run(&mut hub, session, HaltPath::Command);
    let sent = sent_since(&hub, from);
    assert!(rtt_polls(&sent).is_empty(), "halt: {sent:?}");
    let from = sent_count(&hub);
    subscribe_ram(&mut hub, session, &owner, 1);
    drain_run(&mut hub, session, HaltPath::Command);
    let sent = sent_since(&hub, from);
    assert!(rtt_polls(&sent).is_empty(), "subscribe: {sent:?}");
    assert!(hub.halted(session).unwrap());
    for channel in [0, 1] {
        let (bytes, _, _) = read_rtt(&mut hub, session, &owner, channel, 0);
        assert!(bytes.is_empty(), "channel {channel}: {} bytes", bytes.len());
    }
}

// What a core attached under reset does before the subscribe
#[derive(Debug, Clone, Copy)]
enum SinceReset {
    Step,
    RunThenHalt,
    ResetAndRunThenHalt,
    // Program with run, the firmware at a breakpoint by the status read
    FlashRestartedToBreakpoint,
    // Program with run, the status after it refused, then a breakpoint
    FlashRestartedStatusLostThenBreakpoint,
    // Program with run whose run failed (it may have started)
    FlashRunMissed,
    // Program without run, the status after it refused, then a breakpoint
    FlashWithoutRestartStatusLostThenBreakpoint,
    // Worker lost, the rebuild finds the core running, then a breakpoint
    RebuildRunningThenBreakpoint,
    // Worker lost (a run lost with it), the rebuild finds a breakpoint
    RebuildFindsBreakpoint,
    // Seen running with no command (another tool ran it), then a breakpoint
    RunningSeenThenBreakpoint,
    // Core held at reset, an outside reset seen halted
    OutsideResetHeldAtReset,
    // Run, an outside reset, a panic before the next status
    RunThenOutsideResetToBreakpoint,
    // As above, then one more halted status
    RunThenOutsideResetThenHaltedStatus,
    // Run, an outside reset, a halt before the next status reports it
    RunThenHaltThenOutsideReset,
}

// Core attached under reset that then steps, runs (run, reset and run, a
// flash that restarted it whether or not its status came back, one whose
// run failed, one without restart whose status was lost, a rebuild, seen
// running, an outside reset) and halts may have run since its reset: a
// subscribe brings the whole backlog while it stays halted
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one route per way a core may run after its reset, read as a list"
)]
fn a_core_that_ran_since_its_reset_drains_on_subscribe() {
    let outside_reset = |stop_reason| WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(stop_reason),
        reset_seen: true,
        semihosting: None,
        watchpoints: Vec::new(),
    };
    let refused = || {
        Err(WorkerError::Typed {
            code: WorkerErrorCode::CoreStateUnknown,
            message: "scripted".into(),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        })
    };
    let breakpoint = || halted_status(StopReason::Breakpoint);
    let running = || WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    };
    for route in [
        SinceReset::Step,
        SinceReset::RunThenHalt,
        SinceReset::ResetAndRunThenHalt,
        SinceReset::FlashRestartedToBreakpoint,
        SinceReset::FlashRestartedStatusLostThenBreakpoint,
        SinceReset::FlashRunMissed,
        SinceReset::FlashWithoutRestartStatusLostThenBreakpoint,
        SinceReset::RebuildRunningThenBreakpoint,
        SinceReset::RebuildFindsBreakpoint,
        SinceReset::RunningSeenThenBreakpoint,
        SinceReset::OutsideResetHeldAtReset,
        SinceReset::RunThenOutsideResetToBreakpoint,
        SinceReset::RunThenOutsideResetThenHaltedStatus,
        SinceReset::RunThenHaltThenOutsideReset,
    ] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = attached_under_reset(&mut hub, &owner);
        assert_eq!(
            execution_of_session(&hub, session),
            CoreExecution::Halted {
                stop_reason: StopReason::Reset
            },
            "{route:?}"
        );
        let run = || (Method::DebugRun, WorkerCommand::Run);
        let halt = || (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 });
        let flash = |hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
                     restarted,
                     status| {
            hub.workers
                .script()
                .set_program_reply(flash_result(restarted, &[]));
            hub.workers.script().set_status(status);
            vec![(Method::FlashProgram, program_command())]
        };
        // Statuses the ticks after the commands read
        let mut later = Vec::new();
        let commands = match route {
            SinceReset::Step => vec![(Method::DebugStep, WorkerCommand::Step)],
            SinceReset::RunThenHalt => vec![run(), halt()],
            SinceReset::ResetAndRunThenHalt => {
                vec![(Method::DebugReset, WorkerCommand::Reset), halt()]
            }
            SinceReset::FlashRestartedToBreakpoint => flash(&mut hub, true, Ok(breakpoint())),
            SinceReset::FlashRestartedStatusLostThenBreakpoint => {
                later.push(breakpoint());
                flash(&mut hub, true, refused())
            }
            SinceReset::FlashRunMissed => flash(&mut hub, false, Ok(breakpoint())),
            SinceReset::FlashWithoutRestartStatusLostThenBreakpoint => {
                later.push(breakpoint());
                let mut commands = flash(&mut hub, false, refused());
                hub.workers
                    .script()
                    .set_program_reply(flash_left_at_reset());
                if let (_, WorkerCommand::FlashProgram { reset, .. }) = &mut commands[0] {
                    *reset = opi_protocol::ResetAfterProgram::Halt;
                }
                commands
            }
            SinceReset::RebuildRunningThenBreakpoint | SinceReset::RebuildFindsBreakpoint => {
                let found = if let SinceReset::RebuildFindsBreakpoint = route {
                    breakpoint()
                } else {
                    later.push(breakpoint());
                    running()
                };
                hub.workers.script().set_status(Ok(found));
                test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
                hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
                Vec::new()
            }
            SinceReset::RunningSeenThenBreakpoint => {
                later.extend([running(), breakpoint()]);
                Vec::new()
            }
            SinceReset::OutsideResetHeldAtReset => {
                // The vector catch reads as a fault
                later.push(outside_reset(StopReason::Fault));
                Vec::new()
            }
            SinceReset::RunThenOutsideResetToBreakpoint => {
                later.push(outside_reset(StopReason::Breakpoint));
                vec![run()]
            }
            SinceReset::RunThenOutsideResetThenHaltedStatus => {
                later.extend([outside_reset(StopReason::Breakpoint), breakpoint()]);
                vec![run()]
            }
            SinceReset::RunThenHaltThenOutsideReset => {
                hub.workers
                    .script()
                    .set_status(Ok(halted_status(StopReason::UserHalt)));
                later.push(outside_reset(StopReason::UserHalt));
                vec![run(), halt()]
            }
        };
        for (method, command) in commands {
            test_driver::execute_command(&mut hub, session, &owner, method, command).unwrap();
            drain_run(&mut hub, session, HaltPath::Command);
        }
        // Each status read by a tick (a halted core once its interval passed)
        hub.set_halted_poll(Duration::ZERO);
        for status in later {
            hub.workers.script().set_status(Ok(status));
            let from = sent_count(&hub);
            tick(&mut hub, session);
            if !sent_since(&hub, from).contains(&WorkerCommand::Status) {
                tick(&mut hub, session);
            }
            let sent = sent_since(&hub, from);
            let read = sent.iter().filter(|c| **c == WorkerCommand::Status).count();
            assert_eq!(read, 1, "{route:?}: {sent:?}");
        }
        assert!(hub.halted(session).unwrap(), "{route:?}");
        target_writes(&hub, 0, &held_at_halt());
        subscribe_ram(&mut hub, session, &owner, 0);
        drain_run(&mut hub, session, HaltPath::Command);
        assert!(hub.halted(session).unwrap(), "{route:?}");
        let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
        assert_eq!(lost, 0, "{route:?}");
        assert!(bytes == held_at_halt(), "{route:?}: {} bytes", bytes.len());
    }
}

// Subscribe on a core attached under reset polls nothing and pauses the
// drain run (not ended): a Step or Run after it reads the whole backlog
#[test]
fn a_subscribe_at_the_reset_then_a_step_or_run_reads_the_backlog() {
    for (method, command) in [
        (Method::DebugStep, WorkerCommand::Step),
        (Method::DebugRun, WorkerCommand::Run),
    ] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = attached_under_reset(&mut hub, &owner);
        target_writes(&hub, 0, &held_at_halt());
        let from = sent_count(&hub);
        subscribe_ram(&mut hub, session, &owner, 0);
        drain_run(&mut hub, session, HaltPath::Command);
        let sent = sent_since(&hub, from);
        assert!(rtt_polls(&sent).is_empty(), "{command:?}: {sent:?}");
        test_driver::execute_command(&mut hub, session, &owner, method, command.clone()).unwrap();
        drain_run(&mut hub, session, HaltPath::Command);
        let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
        assert_eq!(lost, 0, "{command:?}");
        assert!(
            bytes == held_at_halt(),
            "{command:?}: {} bytes",
            bytes.len()
        );
    }
}

// Retry attach for a missing subscribed channel, due in a halted drain
// run: answered, the run goes on and brings the whole backlog; failed,
// the handle and the run end and the rest waits in the target (limit)
#[test]
fn a_retry_attach_keeps_a_halted_drain_run_and_a_failed_one_ends_it() {
    for fails in [false, true] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = rtt_session(&mut hub, &owner);
        subscribe_ram(&mut hub, session, &owner, 0);
        subscribe_ram(&mut hub, session, &owner, 1);
        hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0])));
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugReset,
            WorkerCommand::Reset,
        )
        .unwrap();
        tick(&mut hub, session);
        let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
        assert!(attached, "fails {fails}");
        target_writes(&hub, 0, &held_at_halt());
        let mut hub = halt_by(HaltPath::Command, hub, session, &owner);
        std::thread::sleep(RTT_REATTACH_INTERVAL);
        hub.workers.script().rtt().exact_misses = u32::from(fails);
        let from = sent_count(&hub);
        drain_run(&mut hub, session, HaltPath::Command);
        let sent = sent_since(&hub, from);
        let retries = sent
            .iter()
            .filter(|command| {
                matches!(
                    command,
                    WorkerCommand::RttAttach {
                        scan: RttScan::Exact { .. },
                        ..
                    }
                )
            })
            .count();
        assert_eq!(retries, 1, "fails {fails}: {sent:?}");
        assert!(hub.halted(session).unwrap(), "fails {fails}");
        let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
        assert_eq!(lost, 0, "fails {fails}");
        if fails {
            assert_eq!(bytes.len(), RTT_DRAIN_BYTES_PER_TICK, "{sent:?}");
        } else {
            assert!(bytes == held_at_halt(), "{} bytes", bytes.len());
        }
    }
}

// Command begun right after the halt holds the drain run off until it
// completes, and the run after it still brings the whole backlog
#[test]
fn a_command_right_after_a_halt_goes_before_the_drain_run() {
    let register = WorkerCommand::ReadRegister { name: "pc".into() };
    for path in HALT_PATHS {
        let owner = ConnectionCredential::issue();
        let (hub, session) = waiting_rtt_session(&owner);
        target_writes(&hub, 0, &held_at_halt());
        let mut hub = halt_by(path, hub, session, &owner);
        let command = hub
            .begin_command(session, &owner, Method::DebugReadRegister, &register)
            .unwrap();
        let from = sent_count(&hub);
        assert_eq!(
            next_drain(&mut hub, session),
            NextDrain::Refused,
            "{path:?}"
        );
        assert!(sent_since(&hub, from).is_empty(), "{path:?}");
        hub.complete_command(session, command, CommandOutcome::Succeeded(None))
            .unwrap();
        drain_run(&mut hub, session, path);
        let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
        assert_eq!((bytes.len(), lost), (HELD_AT_HALT, 0), "{path:?}");
    }
}

// Next drain waits for every command, read and status (waiting or in
// flight) and for a due poll, and never makes the poll due itself
#[test]
fn a_next_drain_waits_for_every_command_read_status_and_due_poll() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = draining_session(&mut hub, &owner, 64 * RTT_DRAIN_BYTES_PER_TICK);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let register = WorkerCommand::ReadRegister { name: "pc".into() };
    tick(&mut hub, session);
    let refused = |hub: &mut TestHub<_, _>, case: &str| {
        let from = sent_count(hub);
        assert_eq!(next_drain(hub, session), NextDrain::Refused, "{case}");
        assert!(sent_since(hub, from).is_empty(), "{case}");
    };
    // Observer read begins after each refusal: the poll is not due
    let read_begins = |hub: &mut TestHub<_, _>, case: &str| {
        let pending = hub
            .begin_command(session, &observer, Method::DebugReadMemory, &read)
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
            .unwrap();
    };
    let command = hub
        .begin_command(session, &owner, Method::DebugReadRegister, &register)
        .unwrap();
    refused(&mut hub, "command in flight");
    hub.complete_command(session, command, CommandOutcome::Succeeded(None))
        .unwrap();
    read_begins(&mut hub, "command in flight");
    hub.set_command_waiting(session, true).unwrap();
    refused(&mut hub, "command waiting");
    hub.set_command_waiting(session, false).unwrap();
    read_begins(&mut hub, "command waiting");
    let reading = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    refused(&mut hub, "read in flight");
    hub.complete_command(session, reading, CommandOutcome::Succeeded(None))
        .unwrap();
    // Two reads waiting: one leaving still keeps the drain out
    hub.set_observer_read_waiting(session, true).unwrap();
    hub.set_observer_read_waiting(session, true).unwrap();
    refused(&mut hub, "two reads waiting");
    hub.set_observer_read_waiting(session, false).unwrap();
    refused(&mut hub, "one read still waiting");
    hub.set_observer_read_waiting(session, false).unwrap();
    hub.set_observer_read_waiting(session, false).unwrap();
    read_begins(&mut hub, "reads waiting");
    let status = hub.begin_poll(session).unwrap().unwrap();
    refused(&mut hub, "status in flight");
    assert_eq!(hub.finish_status(session, &status, Ok(None)), Ok(None));
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
    // Read in flight refuses the tick and keeps it due
    let reading = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.complete_command(session, reading, CommandOutcome::Succeeded(None))
        .unwrap();
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::TickDue);
    assert!(sent_since(&hub, from).is_empty());
    let status = hub.begin_poll(session).unwrap().unwrap();
    assert_eq!(hub.finish_status(session, &status, Ok(None)), Ok(None));
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
}

// Rebuild ends the drain run: the next drain waits for the tick
#[test]
fn a_rebuild_ends_the_drain_run_until_the_next_tick() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = draining_session(&mut hub, &owner, 64 * RTT_DRAIN_BYTES_PER_TICK);
    tick(&mut hub, session);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
    assert!(sent_since(&hub, from).is_empty());
}

// Reset mid-run ends the run: the next drain sends nothing and the
// attach waits for the tick, the last unsubscribe ends it as well
#[test]
fn a_reset_or_the_last_unsubscribe_ends_the_drain_run_until_the_next_tick() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = mutation_session(
        &mut hub,
        &owner,
        Some(with_confidence(Some(IdentityConfidence::Resolved))),
    );
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0])));
    subscribe_ram(&mut hub, session, &owner, 0);
    target_writes(&hub, 0, &vec![b'x'; 64 * RTT_DRAIN_BYTES_PER_TICK]);
    tick(&mut hub, session);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
    test_driver::execute_authorized(
        &mut hub,
        session,
        &owner,
        Method::DebugReset,
        WorkerCommand::Reset,
        None,
    )
    .unwrap();
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
    assert!(sent_since(&hub, from).is_empty());
    tick(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert!(
        matches!(
            sent[..],
            [
                WorkerCommand::Status,
                WorkerCommand::RttAttach { scan },
                ..
            ] if scan == first_step()
        ),
        "{sent:?}"
    );

    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = draining_session(&mut hub, &owner, 64 * RTT_DRAIN_BYTES_PER_TICK);
    tick(&mut hub, session);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    subscribe_ram(&mut hub, session, &owner, 0);
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
    assert!(sent_since(&hub, from).is_empty());
}

// Block-gone refusal mid-run (a write between drains, or the poll of
// a drain) ends the run: the next drain sends nothing
#[test]
fn a_block_gone_refusal_ends_the_drain_run_until_the_next_tick() {
    let owner = ConnectionCredential::issue();
    for code in [
        WorkerErrorCode::RttNotAttached,
        WorkerErrorCode::RttCorrupted,
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = draining_session(&mut hub, &owner, 64 * RTT_DRAIN_BYTES_PER_TICK);
        tick(&mut hub, session);
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
        hub.workers.script().rtt().write_error = Some(rtt_refusal(code));
        test_driver::execute_command(&mut hub, session, &owner, Method::RttWrite, rtt_write(4))
            .unwrap_err();
        hub.workers.script().rtt().write_error = None;
        let from = sent_count(&hub);
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ended, "{code:?}");
        assert!(sent_since(&hub, from).is_empty(), "{code:?}");

        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = draining_session(&mut hub, &owner, 64 * RTT_DRAIN_BYTES_PER_TICK);
        tick(&mut hub, session);
        hub.workers.script().rtt().poll_error = Some(rtt_refusal(code));
        next_drain(&mut hub, session);
        hub.workers.script().rtt().poll_error = None;
        let from = sent_count(&hub);
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ended, "{code:?}");
        assert!(sent_since(&hub, from).is_empty(), "{code:?}");
    }
}

// Re-attach mid-run without the subscribed channel: next drain ends run,
// so a later subscribe to a listed channel waits for the tick
#[test]
fn a_drain_with_nothing_to_drain_ends_the_run_until_the_next_tick() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = draining_session(&mut hub, &owner, 64 * RTT_DRAIN_BYTES_PER_TICK);
    tick(&mut hub, session);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
    hub.workers.script().rtt().write_error = Some(rtt_refusal(WorkerErrorCode::RttNotAttached));
    test_driver::execute_command(&mut hub, session, &owner, Method::RttWrite, rtt_write(4))
        .unwrap_err();
    hub.workers.script().rtt().write_error = None;
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[1])));
    let other = ConnectionCredential::issue();
    let missing = test_driver::rtt_subscribe(&mut hub, session, &other, 0, RttScan::Ram);
    assert_eq!(missing.unwrap_err(), SessionError::RttChannelMissing);
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
    assert!(sent_since(&hub, from).is_empty());
    subscribe_ram(&mut hub, session, &other, 1);
    target_writes(&hub, 1, &vec![b'y'; RTT_DRAIN_BYTES_PER_TICK]);
    let from = sent_count(&hub);
    assert_eq!(next_drain(&mut hub, session), NextDrain::Ended);
    assert!(sent_since(&hub, from).is_empty());
}

// Tick yields once to a waiting observer read with nothing in flight,
// a read in flight makes it due, a due or yielded tick claims
#[test]
fn a_tick_yields_once_to_a_waiting_observer_read_unless_the_poll_is_due() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let begin_read = |hub: &mut SessionHub<_>| {
        hub.begin_command(session, &observer, Method::DebugReadMemory, &read)
    };
    hub.set_observer_read_waiting(session, true).unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    // Yield left the poll not due: the waiting read takes the slot
    let first = begin_read(&mut hub).unwrap();
    hub.complete_command(session, first, CommandOutcome::Succeeded(None))
        .unwrap();
    let after_yield = hub.begin_poll(session).unwrap().unwrap();
    hub.finish_status(session, &after_yield, Ok(None)).unwrap();
    // Read in flight and one waiting: refused and due
    let in_flight = begin_read(&mut hub).unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.complete_command(session, in_flight, CommandOutcome::Succeeded(None))
        .unwrap();
    assert!(matches!(
        begin_read(&mut hub),
        Err(SessionError::StatusInFlight)
    ));
    let due = hub.begin_poll(session).unwrap().unwrap();
    hub.finish_status(session, &due, Ok(None)).unwrap();
    hub.set_observer_read_waiting(session, false).unwrap();
    let freed = begin_read(&mut hub).unwrap();
    hub.complete_command(session, freed, CommandOutcome::Succeeded(None))
        .unwrap();
}

// Observer reads waiting at every tick: status at least every second
// tick, and a self-halt is reported within two ticks
#[test]
fn observer_reads_waiting_at_every_tick_never_keep_status_out_two_ticks_running() {
    const TICKS: usize = 10;
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.set_observer_read_waiting(session, true).unwrap();
    let mut claimed = Vec::new();
    for _ in 0..TICKS {
        let from = sent_count(&hub);
        tick(&mut hub, session);
        claimed.push(sent_since(&hub, from).contains(&WorkerCommand::Status));
    }
    assert!(
        claimed.windows(2).all(|pair| pair[0] || pair[1]),
        "{claimed:?}"
    );
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    tick(&mut hub, session);
    tick(&mut hub, session);
    assert_eq!(
        execution_now(&hub, session),
        CoreExecution::Halted {
            stop_reason: StopReason::Breakpoint
        }
    );
}

// Command after a drain runs alone, a command storm gets nothing at its
// first refused tick, then one drain each (catch-up counts as none)
#[test]
fn a_command_storm_after_a_drain_catches_up_from_its_second_refused_tick() {
    const STORM_TICKS: usize = 4;
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = std::time::Duration::from_secs(5);
    let owner = ConnectionCredential::issue();
    let session = draining_session(&mut hub, &owner, 1);
    let register = WorkerCommand::ReadRegister { name: "pc".into() };
    tick(&mut hub, session);
    for storm_tick in 0..=STORM_TICKS {
        if storm_tick > 0 {
            let holding = hub
                .begin_command(session, &owner, Method::DebugReadRegister, &register)
                .unwrap();
            assert!(hub.begin_poll(session).unwrap().is_none());
            hub.complete_command(session, holding, CommandOutcome::Succeeded(None))
                .unwrap();
        }
        let from = sent_count(&hub);
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugReadRegister,
            register.clone(),
        )
        .unwrap();
        let sent = sent_since(&hub, from);
        if storm_tick < 2 {
            assert_eq!(sent, std::slice::from_ref(&register), "tick {storm_tick}");
        } else {
            assert_eq!(sent.len(), 2, "tick {storm_tick}: {sent:?}");
            assert_eq!(polled(&sent[0]), (0, RTT_DRAIN_BYTES_PER_TICK));
            assert_eq!(sent[1], register);
        }
    }
}

// Tick refused by a read after a drain stays due, its retry refused by
// a waiting command leaves nothing due, next refused tick makes it due
#[test]
fn a_tick_kept_due_by_an_observer_read_keeps_the_drain_it_follows() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = std::time::Duration::from_secs(5);
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let session = draining_session(&mut hub, &owner, 1);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let register = WorkerCommand::ReadRegister { name: "pc".into() };
    tick(&mut hub, session);
    let reading = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.set_command_waiting(session, true).unwrap();
    hub.complete_command(session, reading, CommandOutcome::Succeeded(None))
        .unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.set_command_waiting(session, false).unwrap();
    let command = |hub: &mut TestHub<_, _>| {
        let from = sent_count(hub);
        test_driver::execute_command(
            &mut *hub,
            session,
            &owner,
            Method::DebugReadRegister,
            register.clone(),
        )
        .unwrap();
        sent_since(hub, from)
    };
    assert_eq!(command(&mut hub), std::slice::from_ref(&register));
    let holding = hub
        .begin_command(session, &owner, Method::DebugReadRegister, &register)
        .unwrap();
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.complete_command(session, holding, CommandOutcome::Succeeded(None))
        .unwrap();
    let sent = command(&mut hub);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(polled(&sent[0]), (0, RTT_DRAIN_BYTES_PER_TICK));
}

// Issued summary of a flash, an erase, a read and a write names every
// frozen field (write data only up to the value cap)
#[test]
fn every_flash_erase_read_and_write_says_in_issued_each_frozen_field() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = mutation_session(&mut hub, &owner, Some(selected_target()));
    let issued =
        |hub: &mut SessionHub<_>, method, command: &WorkerCommand, token: Option<&EraseToken>| {
            let grant = MutationGrant {
                erase_token: token.cloned(),
                acceptance: None,
            };
            let pending = hub
                .begin_authorized_command(session, &owner, method, command, Some(&grant), Some(64))
                .unwrap_or_else(|error| panic!("{command:?}: {error:?}"));
            let operation_id = pending.operation_id;
            hub.complete_command_with(
                session,
                pending,
                CommandOutcome::Succeeded(None),
                None,
                None,
            )
            .unwrap();
            hub.events
                .iter()
                .find_map(|event| match &event.kind {
                    SessionEventKind::OperationIssued {
                        operation_id: id,
                        summary,
                        ..
                    } if *id == operation_id => Some(summary.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{command:?} has no issued event"))
        };
    assert_eq!(
        issued(&mut hub, Method::FlashProgram, &program_command(), None),
        Some(opi_protocol::OperationSummary {
            image_bytes: Some(64),
            base_address: Some(0x0800_0000),
            format: Some(opi_protocol::ImageFormat::Raw.into()),
            ..opi_protocol::OperationSummary::default()
        })
    );
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    assert_eq!(
        issued(&mut hub, Method::FlashErase, &main_erase(), Some(&token)),
        Some(opi_protocol::OperationSummary {
            region: Some(FlashRegion::Main.into()),
            ..opi_protocol::OperationSummary::default()
        })
    );
    let range = opi_protocol::FlashRange {
        start: 0x0800_1000,
        end: 0x0800_1800,
    };
    let part = range_erase(range);
    let token = EraseToken::for_range(&selected_target(), range);
    assert_eq!(
        issued(&mut hub, Method::FlashErase, &part, Some(&token)),
        Some(opi_protocol::OperationSummary {
            region: Some(FlashRegion::Main.into()),
            address: Some(0x0800_1000),
            length: Some(0x800),
            ..opi_protocol::OperationSummary::default()
        })
    );
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0010,
        length: 12,
        access_width: None,
    };
    assert_eq!(
        issued(&mut hub, Method::DebugReadMemory, &read, None),
        Some(opi_protocol::OperationSummary {
            address: Some(0x2000_0010),
            length: Some(12),
            ..opi_protocol::OperationSummary::default()
        })
    );
    let cap = opi_protocol::OPERATION_VALUE_BYTES;
    for (len, data) in [(cap, true), (cap + 1, false)] {
        let bytes: Vec<u8> = (1..=u8::try_from(len).unwrap()).collect();
        let write = WorkerCommand::WriteMemory {
            address: 0x2000_0020,
            data: bytes.clone(),
            access_width: None,
        };
        assert_eq!(
            issued(&mut hub, Method::DebugWriteMemory, &write, None),
            Some(opi_protocol::OperationSummary {
                address: Some(0x2000_0020),
                length: Some(len as u64),
                data: data.then_some(bytes),
                ..opi_protocol::OperationSummary::default()
            }),
            "{len} bytes"
        );
    }
}

// Second observer read meeting the first in flight is refused at once,
// never held to its deadline
#[test]
fn a_second_observer_read_meeting_the_first_is_refused_at_once() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines = WaitDeadlines {
        status: std::time::Duration::from_secs(5),
        read: std::time::Duration::from_secs(5),
    };
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let first = hub
        .begin_command(
            session,
            &ConnectionCredential::issue(),
            Method::DebugReadMemory,
            &read,
        )
        .unwrap();
    let hub = std::sync::Arc::new(std::sync::Mutex::new(hub));
    let shared = std::sync::Arc::clone(&hub);
    let started = std::time::Instant::now();
    let second = std::thread::spawn(move || {
        test_driver::execute_command(
            &*shared,
            session,
            &ConnectionCredential::issue(),
            Method::DebugReadMemory,
            read,
        )
        .map(|_| ())
    });
    assert_eq!(second.join().unwrap(), Err(SessionError::OperationInFlight));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    hub.lock()
        .unwrap()
        .complete_command(session, first, CommandOutcome::Succeeded(None))
        .unwrap();
}

// Flash mark of session status, None without mark
fn flash_mark(hub: &SessionHub<ScriptedWorker>, session: SessionId) -> Option<u64> {
    hub.snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap()
        .status()
        .flash_uncertain_since_ms
}

// Mark adds no event, rebuild changes carry it, later mark moves it
#[test]
fn a_flash_mark_needs_no_event_and_rides_the_rebuild() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let _recording = recording(&mut hub);
    let seq = hub.last_event_seq();
    hub.mark_flash_uncertain(session, 1_000).unwrap();
    assert_eq!(hub.last_event_seq(), seq);
    assert_eq!(flash_mark(&hub, session), Some(1_000));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let marks: Vec<_> = hub
        .events
        .iter()
        .filter(|event| event.event_seq > seq)
        .filter_map(stored_status)
        .map(|status| status.flash_uncertain_since_ms)
        .collect();
    assert!(!marks.is_empty());
    assert!(marks.iter().all(|mark| *mark == Some(1_000)), "{marks:?}");
    assert_eq!(flash_mark(&hub, session), Some(1_000));
    hub.mark_flash_uncertain(session, 2_000).unwrap();
    assert_eq!(flash_mark(&hub, session), Some(2_000));
}

// Clear emits one mark change only when mark was set
#[test]
fn clearing_the_flash_mark_emits_one_state_change_only_when_set() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let _recording = recording(&mut hub);
    let seq = hub.last_event_seq();
    hub.clear_flash_uncertain(session).unwrap();
    assert_eq!(hub.last_event_seq(), seq);
    hub.mark_flash_uncertain(session, 1_000).unwrap();
    hub.clear_flash_uncertain(session).unwrap();
    let kinds = kinds_after(&hub, seq);
    assert_eq!(kinds.len(), 1, "{kinds:?}");
    assert!(
        matches!(&kinds[0], SessionEventKind::FlashMarkChanged { status }
            if status.flash_uncertain_since_ms.is_none()),
        "{kinds:?}"
    );
    assert_eq!(flash_mark(&hub, session), None);
}

// Clear on halted session lost in overflow is no missed halt
#[test]
fn a_flash_mark_clear_lost_in_an_overflow_is_not_a_missed_halt() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (_, mut stopped) = hub.subscribe(&ConnectionCredential::issue());
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugHalt, user_halt())
        .unwrap();
    hub.mark_flash_uncertain(session, 1_000).unwrap();
    churn_control(&mut hub, session, &owner, OVERFLOW_LAG);
    hub.clear_flash_uncertain(session).unwrap();
    let notice = overflow_of(&mut hub, &mut stopped);
    assert_eq!(
        notice.sessions,
        [MissedInSession {
            session_id: session,
            missed: Missed {
                halts: vec![(StopReason::UserHalt, 1)],
                recoveries: 0,
            },
        }]
    );
}

// Close drops mark, gone session refuses both
#[test]
fn closing_a_session_drops_its_flash_mark() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.mark_flash_uncertain(session, 1_000).unwrap();
    drop(hub.close_session(session).unwrap());
    assert!(hub.flash_uncertain.is_empty());
    assert!(matches!(
        hub.mark_flash_uncertain(session, 2_000),
        Err(SessionError::UnknownSession)
    ));
    assert!(matches!(
        hub.clear_flash_uncertain(session),
        Err(SessionError::UnknownSession)
    ));
    assert!(hub.flash_uncertain.is_empty());
}

// Status reply reporting a reset the hub did not command
fn reset_reply(run_state: WorkerRunState) -> WorkerReply {
    WorkerReply::Status {
        stop_reason: (run_state == WorkerRunState::Halted).then_some(StopReason::Reset),
        run_state,
        reset_seen: true,
        semihosting: None,
        watchpoints: Vec::new(),
    }
}

// Worker generation and target epoch the session reports
fn epochs(
    hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
) -> (u64, u64) {
    let snapshot = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap();
    (snapshot.worker_generation, snapshot.target_epoch)
}

// One poll of the session over the test hub
fn poll_once(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
) {
    let mut access = hub;
    exchange_poll(&mut access, session).unwrap();
}

// Reset seen raises epoch once, generation stays, one state change
// Event carries new epoch, tick drains no RTT, next tick attaches again
#[test]
fn a_reset_raises_the_epoch_once_drops_the_rtt_handle_and_emits_one_state_change() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    let (generation, epoch) = epochs(&hub, session);
    assert_eq!(epoch, generation);
    hub.workers
        .script()
        .set_status(Ok(reset_reply(WorkerRunState::Running)));
    let seq = hub.last_event_seq();
    let from = sent_count(&hub);
    poll_once(&mut hub, session);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Status]);
    assert_eq!(epochs(&hub, session), (generation, epoch + 1));
    assert_eq!(hub.last_event_seq(), seq + 1);
    let event = hub.events.last().unwrap();
    assert!(matches!(event.kind, SessionEventKind::StateChanged { .. }));
    assert_eq!(
        (event.worker_generation, event.target_epoch),
        (generation, epoch + 1)
    );
    let from = sent_count(&hub);
    poll_once(&mut hub, session);
    assert!(
        sent_since(&hub, from)
            .iter()
            .any(|command| matches!(command, WorkerCommand::RttAttach { .. })),
        "{:?}",
        sent_since(&hub, from)
    );
    assert_eq!(epochs(&hub, session), (generation, epoch + 1));
}

// Comparators of session sent again on same slot after the status
// Breakpoints then watchpoints, each in address order, no lease asked
#[test]
fn a_reset_sends_every_comparator_again_in_address_order_on_the_held_slot() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_attach(ScriptedAttach::Watchpoints);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let commands = [
        (Method::DebugSetBreakpoint, breakpoint_set(0x0800_0200)),
        (Method::DebugSetBreakpoint, breakpoint_set(0x0800_0100)),
        (
            Method::DebugSetWatchpoint,
            watchpoint_set(0x2000_0010, WatchAccess::Read),
        ),
    ];
    for (method, command) in commands {
        test_driver::execute_command(&mut hub, session, &owner, method, command).unwrap();
    }
    hub.release_control(session, &owner).unwrap();
    hub.workers
        .script()
        .set_status(Ok(reset_reply(WorkerRunState::Running)));
    let from = sent_count(&hub);
    poll_once(&mut hub, session);
    assert_eq!(
        sent_since(&hub, from),
        [
            WorkerCommand::Status,
            breakpoint_set(0x0800_0100),
            breakpoint_set(0x0800_0200),
            watchpoint_set(0x2000_0010, WatchAccess::Read),
        ]
    );
    assert_eq!(
        hub.runtime(session).unwrap().breakpoints,
        [0x0800_0100, 0x0800_0200].into()
    );
    assert_eq!(hub.watchpoints(session).unwrap(), [0x2000_0010]);
}

fn breakpoint_set(address: u64) -> WorkerCommand {
    WorkerCommand::BreakpointSet {
        address,
        kind: BreakpointKind::Hardware,
    }
}

// Length a set without one gets (one word)
const WATCH_WORD: u32 = 4;

fn watchpoint_set(address: u64, access: WatchAccess) -> WorkerCommand {
    WorkerCommand::WatchpointSet {
        address,
        length: WATCH_WORD,
        access,
    }
}

// Target refuses every set again, each leaves session set
// Reset still counted (epoch up, session connected)
#[test]
fn a_comparator_refused_after_a_reset_leaves_the_set() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_attach(ScriptedAttach::Watchpoints);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    for (method, command) in [
        (Method::DebugSetBreakpoint, breakpoint_set(0x0800_0100)),
        (
            Method::DebugSetWatchpoint,
            watchpoint_set(0x2000_0010, WatchAccess::Write),
        ),
    ] {
        test_driver::execute_command(&mut hub, session, &owner, method, command).unwrap();
    }
    let (generation, epoch) = epochs(&hub, session);
    hub.workers.script().set_refuse_breakpoints(true);
    hub.workers
        .script()
        .set_status(Ok(reset_reply(WorkerRunState::Running)));
    poll_once(&mut hub, session);
    assert!(hub.runtime(session).unwrap().breakpoints.is_empty());
    assert!(hub.watchpoints(session).unwrap().is_empty());
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(epochs(&hub, session), (generation, epoch + 1));
}

// Refusal names its kind, so same address in other set stays
#[test]
fn a_breakpoint_and_a_watchpoint_at_one_address_are_refused_apart() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_attach(ScriptedAttach::Watchpoints);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let address = 0x2000_0010;
    for (method, command) in [
        (Method::DebugSetBreakpoint, breakpoint_set(address)),
        (
            Method::DebugSetWatchpoint,
            watchpoint_set(address, WatchAccess::Write),
        ),
    ] {
        test_driver::execute_command(&mut hub, session, &owner, method, command).unwrap();
    }
    let poll = hub.begin_poll(session).unwrap().unwrap();
    let report = StatusReport {
        execution: CoreExecution::Running,
        reset_seen: true,
        watchpoints: Vec::new(),
    };
    let rearmed = Rearmed {
        refused: vec![Refused {
            unit: super::operation::Comparator::Breakpoint,
            address,
            error: WorkerError::Typed {
                code: WorkerErrorCode::TargetOperationFailed,
                message: String::new(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: false,
                verify_effect: None,
            },
        }],
        lost: None,
    };
    let finished = hub.finish_status_report(session, &poll, Ok(Some(report)), &rearmed);
    assert_eq!(finished, Ok(None));
    assert!(hub.runtime(session).unwrap().breakpoints.is_empty());
    assert_eq!(hub.watchpoints(session).unwrap(), [address]);
}

// Status of a core a watchpoint stopped, naming the ones that matched
fn watchpoint_halt(matched: Vec<u64>) -> WorkerReply {
    WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Watchpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: matched,
    }
}

// Status read the worker refuses with the target known (no loss)
fn refused_status() -> WorkerError {
    WorkerError::Typed {
        code: WorkerErrorCode::CoreStateUnknown,
        message: "scripted refused status".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

// Status commands the worker got
fn status_reads(hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>) -> usize {
    hub.workers
        .script()
        .commands()
        .iter()
        .filter(|command| matches!(command, WorkerCommand::Status))
        .count()
}

// Watchpoint sets that reached the worker
fn watchpoint_sets(
    hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
) -> Vec<WorkerCommand> {
    hub.workers
        .script()
        .commands()
        .into_iter()
        .filter(|command| matches!(command, WorkerCommand::WatchpointSet { .. }))
        .collect()
}

// Session on a target with two watchpoint units, each address set for writes
fn watching_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
    addresses: &[u64],
) -> SessionId {
    hub.workers.script().set_attach(ScriptedAttach::Watchpoints);
    let session = attached_session(hub, owner);
    for &address in addresses {
        test_driver::execute_command(
            &mut *hub,
            session,
            owner,
            Method::DebugSetWatchpoint,
            watchpoint_set(address, WatchAccess::Write),
        )
        .unwrap();
    }
    session
}

// A refused status read changes nothing: the match of the last halt stays
// for the GDB stop reply and the session status
#[test]
fn a_refused_status_read_keeps_the_watchpoint_that_matched() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let address = 0x2000_0010;
    let session = watching_session(&mut hub, &owner, &[address]);
    hub.workers
        .script()
        .set_status(Ok(watchpoint_halt(vec![address])));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    let matched = vec![(address, WatchAccess::Write)];
    assert_eq!(hub.matched_watchpoints(session).unwrap(), matched);
    hub.workers.script().set_status(Err(refused_status()));
    let reads = status_reads(&hub);
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    // The refused read did happen
    assert_eq!(status_reads(&hub), reads + 1);
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(hub.matched_watchpoints(session).unwrap(), matched);
    let status = status_of_session(&hub, session);
    assert_eq!(
        status.execution,
        CoreExecution::Halted {
            stop_reason: StopReason::Watchpoint
        }
    );
    assert_eq!(status.watchpoint_address, Some(address));
}

// Status names the first matched watchpoint the session still has
// A cleared one is passed over, a run forgets the match
#[test]
fn the_status_names_the_first_matched_watchpoint_the_session_still_has() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (first, second) = (0x2000_0010, 0x2000_0020);
    let session = watching_session(&mut hub, &owner, &[first, second]);
    hub.workers
        .script()
        .set_status(Ok(watchpoint_halt(vec![first, second])));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    let named = |hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>| {
        status_of_session(hub, session).watchpoint_address
    };
    assert_eq!(named(&hub), Some(first));
    let clear = |address| WorkerCommand::WatchpointClear { address };
    for (address, expected) in [(first, Some(second)), (second, None)] {
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugClearWatchpoint,
            clear(address),
        )
        .unwrap();
        assert_eq!(named(&hub), expected, "{address:#x} cleared");
    }
    // Set again and stopped there again, then the core runs
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugSetWatchpoint,
        watchpoint_set(first, WatchAccess::Write),
    )
    .unwrap();
    hub.workers
        .script()
        .set_status(Ok(watchpoint_halt(vec![first])));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    assert_eq!(named(&hub), Some(first));
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugRun,
        WorkerCommand::Run,
    )
    .unwrap();
    assert!(hub.matched_watchpoints(session).unwrap().is_empty());
    assert_eq!(named(&hub), None);
    // Stopped by a breakpoint: no watchpoint named
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    assert_eq!(
        status_of_session(&hub, session).execution,
        CoreExecution::Halted {
            stop_reason: StopReason::Breakpoint
        }
    );
    assert_eq!(named(&hub), None);
}

// A watchpoint halt whose match the worker could not read is still the
// halt, with no watchpoint named
#[test]
fn a_watchpoint_halt_with_no_match_is_reported_naming_no_watchpoint() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = watching_session(&mut hub, &owner, &[0x2000_0010]);
    hub.workers
        .script()
        .set_status(Ok(watchpoint_halt(Vec::new())));
    test_driver::refresh_status(&mut hub, session, &owner).unwrap();
    let status = status_of_session(&hub, session);
    assert_eq!(
        status.execution,
        CoreExecution::Halted {
            stop_reason: StopReason::Watchpoint
        }
    );
    assert_eq!(status.watchpoint_address, None);
    assert!(hub.matched_watchpoints(session).unwrap().is_empty());
}

// Halt or step answer that stopped at a watchpoint, as the worker sends it
fn watchpoint_stop(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
    session: SessionId,
    (method, command): (Method, WorkerCommand),
    matched: Vec<u64>,
) -> opi_protocol::OperationSummary {
    let pending = hub.begin_command(session, owner, method, &command).unwrap();
    let operation_id = pending.operation_id;
    let stopped = CoreExecution::Halted {
        stop_reason: StopReason::Watchpoint,
    };
    let answer = opi_protocol::OperationSummary {
        stop_reason: Some(StopReason::Watchpoint.into()),
        ..opi_protocol::OperationSummary::default()
    };
    hub.complete_command_with(
        session,
        pending,
        CommandOutcome::Succeeded(Some(stopped)),
        Some(answer),
        Some(matched),
    )
    .unwrap();
    let SessionEventKind::OperationResult {
        summary: Some(summary),
        ..
    } = ending_of(hub, operation_id)
    else {
        panic!("{method:?}: no result");
    };
    summary
}

// A step or reset that stops on a watchpoint names it in the state event
// of that stop, in the summary and in the status (one place names it)
#[test]
fn a_step_or_reset_onto_a_watchpoint_names_it_in_the_state_event_the_summary_and_the_status() {
    for command in [
        (Method::DebugStep, WorkerCommand::Step),
        (Method::DebugReset, WorkerCommand::Reset),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let address = 0x2000_0010;
        let session = watching_session(&mut hub, &owner, &[address]);
        hub.runtime_mut(session).unwrap().execution = CoreExecution::Halted {
            stop_reason: StopReason::Breakpoint,
        };
        let mut events = recording(&mut hub);
        let summary = watchpoint_stop(&mut hub, &owner, session, command, vec![address]);
        let told: Vec<(CoreExecution, Option<u64>)> = hub
            .poll(&mut events)
            .unwrap()
            .iter()
            .filter_map(stored_status)
            .map(|status| (status.execution, status.watchpoint_address))
            .collect();
        let stopped = CoreExecution::Halted {
            stop_reason: StopReason::Watchpoint,
        };
        assert_eq!(told, vec![(stopped, Some(address))]);
        assert_eq!(summary.watchpoint_address, Some(address));
        assert_eq!(
            status_of_session(&hub, session).watchpoint_address,
            Some(address)
        );
    }
}

// Two steps in a row that each stop on a different watchpoint: the core
// state is the same, the named watchpoint is not, so each gets its event
#[test]
fn two_watchpoint_stops_in_a_row_each_send_a_state_event_naming_their_own() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let (first, second) = (0x2000_0010, 0x2000_0020);
    let session = watching_session(&mut hub, &owner, &[first, second]);
    hub.runtime_mut(session).unwrap().execution = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    let mut events = recording(&mut hub);
    for address in [first, second] {
        let step = (Method::DebugStep, WorkerCommand::Step);
        watchpoint_stop(&mut hub, &owner, session, step, vec![address]);
    }
    let told: Vec<Option<u64>> = hub
        .poll(&mut events)
        .unwrap()
        .iter()
        .filter_map(stored_status)
        .map(|status| status.watchpoint_address)
        .collect();
    assert_eq!(told, vec![Some(first), Some(second)]);
}

// The halt summary and the status name the same watchpoint: the first that
// matched and is still set; one cleared before is passed over
#[test]
fn a_halt_summary_and_the_status_pass_over_a_cleared_watchpoint() {
    let (first, second) = (0x2000_0010, 0x2000_0020);
    let rows = [
        (vec![], vec![first, second], Some(first)),
        (vec![first], vec![first, second], Some(second)),
        (vec![first], vec![first], None),
    ];
    for (cleared, matched, named) in rows {
        let row = format!("cleared {cleared:#x?}, matched {matched:#x?}");
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = watching_session(&mut hub, &owner, &[first, second]);
        for address in cleared {
            test_driver::execute_command(
                &mut hub,
                session,
                &owner,
                Method::DebugClearWatchpoint,
                WorkerCommand::WatchpointClear { address },
            )
            .unwrap();
        }
        hub.runtime_mut(session).unwrap().execution = CoreExecution::Running;
        let _recording = recording(&mut hub);
        let halt = (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 });
        let summary = watchpoint_stop(&mut hub, &owner, session, halt, matched);
        assert_eq!(summary.watchpoint_address, named, "{row}: summary");
        assert_eq!(
            status_of_session(&hub, session).watchpoint_address,
            named,
            "{row}: status"
        );
    }
}

// A set the target refused is not listed, so its clear is refused before
// the worker (turning the comparator off is the engine's)
#[test]
fn the_clear_of_a_watchpoint_the_target_refused_is_watchpoint_not_set() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = watching_session(&mut hub, &owner, &[]);
    let address = 0x2000_0010;
    hub.workers.script().set_refuse_breakpoints(true);
    assert!(matches!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugSetWatchpoint,
            watchpoint_set(address, WatchAccess::Write),
        ),
        Err(SessionError::Worker(WorkerError::Typed { .. }))
    ));
    let sent = hub.workers.script().commands().len();
    assert_eq!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::DebugClearWatchpoint,
            WorkerCommand::WatchpointClear { address },
        ),
        Err(SessionError::WatchpointRefused(
            WatchpointRefusal::WatchpointNotSet
        ))
    );
    assert_eq!(hub.workers.script().commands().len(), sent);
    assert!(hub.watchpoints(session).unwrap().is_empty());
}

// The same set after a refusal goes to the worker again and its answer is
// the answer: the hub never answers it OK on its own
#[test]
fn the_same_watchpoint_set_after_a_refusal_reaches_the_worker_each_time() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = watching_session(&mut hub, &owner, &[]);
    let address = 0x2000_0010;
    let set = |hub: &mut TestHub<_, _>| {
        test_driver::execute_command(
            hub,
            session,
            &owner,
            Method::DebugSetWatchpoint,
            watchpoint_set(address, WatchAccess::Write),
        )
    };
    hub.workers.script().set_refuse_breakpoints(true);
    for _ in 0..2 {
        assert!(matches!(
            set(&mut hub),
            Err(SessionError::Worker(WorkerError::Typed { .. }))
        ));
    }
    hub.workers.script().set_refuse_breakpoints(false);
    assert!(set(&mut hub).is_ok());
    assert_eq!(
        watchpoint_sets(&hub),
        vec![watchpoint_set(address, WatchAccess::Write); 3]
    );
    assert_eq!(hub.watchpoints(session).unwrap(), [address]);
}

// Loss during re-arm goes to recovery, reset not counted on its own
// Rebuild then raises generation and epoch, so epoch never goes down
#[test]
fn a_lost_rearm_rebuilds_without_the_reset_bookkeeping() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (generation, epoch) = epochs(&hub, session);
    let seq = hub.last_event_seq();
    let poll = hub.begin_poll(session).unwrap().unwrap();
    let report = StatusReport {
        execution: CoreExecution::Running,
        reset_seen: true,
        watchpoints: Vec::new(),
    };
    let rearmed = Rearmed {
        refused: Vec::new(),
        lost: Some(WorkerError::Crashed),
    };
    let finished = hub.finish_status_report(session, &poll, Ok(Some(report)), &rearmed);
    assert_eq!(finished, Ok(command_loss(&WorkerError::Crashed)));
    assert!(finished.unwrap().is_some());
    assert_eq!(epochs(&hub, session), (generation, epoch));
    assert_eq!(hub.last_event_seq(), seq);
}

// Reset then rebuild, recovered event epoch equals status epoch
// (rebuild one more after it, never below the reset epoch)
#[test]
fn a_rebuild_after_a_reset_never_lowers_the_epoch() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let _recording = recording(&mut hub);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let (generation, epoch) = epochs(&hub, session);
    hub.workers
        .script()
        .set_status(Ok(reset_reply(WorkerRunState::Running)));
    poll_once(&mut hub, session);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    assert_eq!(epochs(&hub, session), (generation, epoch + 1));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(epochs(&hub, session), (generation + 1, epoch + 2));
    // Recovery and the recovering status it precedes carry one epoch
    let at = hub
        .events
        .iter()
        .position(|event| matches!(event.kind, SessionEventKind::Recovery { .. }))
        .unwrap();
    let (recovered, recovering) = (&hub.events[at], &hub.events[at + 1]);
    let status = stored_status(recovering).unwrap();
    assert_eq!(status.state, SessionState::Recovering);
    assert_eq!(recovered.target_epoch, epoch + 1);
    assert_eq!(status.target_epoch, recovered.target_epoch);
}

// Halted core polled once its interval passed (first tick starts it)
// Inside interval skipped, unit hub with no interval never polls it
#[test]
fn a_halted_core_is_polled_once_its_interval_has_passed() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.runtime_mut(session).unwrap().execution = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    assert!(hub.begin_poll(session).unwrap().is_none());
    hub.set_halted_poll(Duration::ZERO);
    // First tick that sees halt starts interval, next one is due
    assert!(hub.begin_poll(session).unwrap().is_none());
    let poll = hub.begin_poll(session).unwrap().unwrap();
    assert_eq!(hub.finish_status(session, &poll, Ok(None)), Ok(None));
    hub.set_halted_poll(Duration::from_hours(1));
    assert!(hub.begin_poll(session).unwrap().is_none());
    // Running clears stamp (next halt starts a fresh interval)
    hub.runtime_mut(session).unwrap().execution = CoreExecution::Running;
    let poll = hub.begin_poll(session).unwrap().unwrap();
    assert_eq!(hub.finish_status(session, &poll, Ok(None)), Ok(None));
    assert_eq!(hub.runtime(session).unwrap().halted_polled_at, None);
}

// A halted tick a hair before the halted interval is due (poll grid ticks
// run a little early), one a tick before it is not
#[test]
fn a_halted_tick_a_hair_short_of_its_interval_is_due_and_one_a_tick_short_is_not() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.set_halted_poll(crate::HALTED_STATUS_POLL_INTERVAL);
    let halted_since = |hub: &mut SessionHub<_>, span: Duration| {
        let runtime = hub.runtime_mut(session).unwrap();
        runtime.execution = CoreExecution::Halted {
            stop_reason: StopReason::UserHalt,
        };
        runtime.halted_polled_at = Some(Instant::now().checked_sub(span).unwrap());
    };
    halted_since(&mut hub, Duration::from_millis(960));
    let poll = hub.begin_poll(session).unwrap();
    assert!(
        poll.is_some(),
        "a tick 960 ms after the first halted tick is due"
    );
    hub.finish_status(session, &poll.unwrap(), Ok(None))
        .unwrap();
    halted_since(&mut hub, Duration::from_millis(900));
    assert!(
        hub.begin_poll(session).unwrap().is_none(),
        "a tick 900 ms after the first halted tick is not due"
    );
}

// Halted tick inside interval resets tick marks (as a skipped tick did)
#[test]
fn a_halted_tick_inside_its_interval_resets_the_tick_marks() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.set_halted_poll(Duration::from_hours(1));
    let runtime = hub.runtime_mut(session).unwrap();
    runtime.execution = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    runtime.halted_polled_at = Some(std::time::Instant::now());
    runtime.poll_due = true;
    runtime.rtt.drain_finished = true;
    runtime.tick_yielded = true;
    assert!(hub.begin_poll(session).unwrap().is_none());
    let runtime = hub.runtime(session).unwrap();
    assert!(!runtime.poll_due);
    assert!(!runtime.rtt.drain_finished);
    assert!(!runtime.tick_yielded);
}

// Halted tick meeting a held slot with RTT subscribed marks no drain
// (next command would drain RTT on a halted core)
#[test]
fn a_halted_tick_that_does_not_claim_leaves_no_drain_due() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    subscribe_ram(&mut hub, session, &owner, 0);
    hub.set_halted_poll(Duration::ZERO);
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let held = hub
        .begin_command(session, &owner, Method::DebugReadMemory, &read)
        .unwrap();
    let runtime = hub.runtime_mut(session).unwrap();
    runtime.execution = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    runtime.halted_polled_at = Some(std::time::Instant::now());
    runtime.rtt.drain_finished = false;
    assert!(hub.begin_poll(session).unwrap().is_none());
    assert!(!hub.runtime(session).unwrap().rtt.drain_due);
    hub.complete_command(session, held, CommandOutcome::Succeeded(None))
        .unwrap();
}

// Door a unit rebuild binds (address only, no listener)
struct FakeDoor(SocketAddr);

impl RebuildDoor for FakeDoor {
    fn opened(&self) -> Option<(SocketAddr, bool)> {
        Some((self.0, false))
    }
}

// Access that binds a fake door per rebuild, binds and serves kept
struct DoorAccess<'a> {
    hub: &'a mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    address: SocketAddr,
    binds: usize,
    served: Vec<Option<u64>>,
}

impl HubAccess<ScriptedWorker> for DoorAccess<'_> {
    type Door = FakeDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        (&mut *self.hub).with(f)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (&mut *self.hub).discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        (&mut *self.hub).start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        self.hub.wait_deadlines
    }

    fn bind_door(
        &mut self,
        _session: SessionId,
        _probe: &ProbeRecord,
        _serial: &ProbeSerial,
    ) -> Option<FakeDoor> {
        self.binds += 1;
        Some(FakeDoor(self.address))
    }

    fn serve_door(&mut self, _session: SessionId, _door: FakeDoor, recorded: Option<u64>) {
        self.served.push(recorded);
    }
}

// Worker crash at the current session generation
fn crash_of(hub: &SessionHub<ScriptedWorker>, session: SessionId) -> SessionLoss {
    SessionLoss {
        generation: hub.generation(session).unwrap(),
        cause: HubLoss::WorkerCrashed,
        after_flash: false,
    }
}

// Spent crash budget detaches with the door closed, no bind asked
#[test]
fn a_spent_crash_budget_closes_the_door_and_binds_none() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.crash_rebuilds = Some(0);
    let owner = ConnectionCredential::issue();
    let (session, _) = session_with_gdb_door(&mut hub, &owner);
    let loss = crash_of(&hub, session);
    let mut access = DoorAccess {
        hub: &mut hub,
        address: gdb_address(50002),
        binds: 0,
        served: Vec::new(),
    };
    recover(&mut access, session, loss).unwrap();
    assert_eq!((access.binds, access.served.len()), (0, 0));
    assert_eq!(hub.gdb_endpoint(session), None);
    assert!(matches!(
        hub.runtime(session).unwrap().phase,
        SessionPhase::Detached(ReattachFailure::RestartBudgetSpent { .. })
    ));
}

// Rebuild records a new door id, served with that id
// Old door id never enters, new one does
#[test]
fn an_old_door_id_cannot_enter_after_a_rebuild_records_a_new_one() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.open_gdb_door(session, gdb_address(50001), false);
    let old = hub.gdb_endpoint(session).unwrap();
    let loss = crash_of(&hub, session);
    let mut access = DoorAccess {
        hub: &mut hub,
        address: gdb_address(50002),
        binds: 0,
        served: Vec::new(),
    };
    recover(&mut access, session, loss).unwrap();
    assert_eq!(access.binds, 1);
    let served = access.served.clone();
    let new = hub.gdb_endpoint(session).unwrap();
    assert_ne!(new.id, old.id);
    assert_eq!(new.address, gdb_address(50002));
    assert_eq!(served, [Some(new.id)]);
    assert_eq!(
        status_of_session(&hub, session).gdb_address,
        Some(new.address)
    );
    let gdb = ConnectionCredential::issue();
    assert_eq!(
        hub.enter_for_gdb(session, old.id, &gdb),
        Err(SessionError::Lease {
            error: LeaseError::Unowned,
            holder: None
        })
    );
    assert!(hub.enter_for_gdb(session, new.id, &gdb).is_ok());
}

// Attach facts keep the step the scripted worker reports (none when
// it is set to report none)
#[test]
fn the_attach_facts_keep_the_reported_flash_step() {
    for (none, step) in [(false, Some(4000)), (true, None)] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        hub.workers.script().set_no_flash_step(none);
        let session = attached_session(&mut hub, &owner);
        let snapshot = hub
            .snapshots()
            .into_iter()
            .find(|snapshot| snapshot.session_id == session)
            .unwrap();
        assert_eq!(snapshot.facts.unwrap().flash_step_ms, step, "{none}");
    }
}

// Flash and erase on a session with no step are refused before they
// queue: no operation issued, the worker gets no flash command
#[test]
fn a_flash_on_a_session_with_no_step_is_refused_before_it_queues() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let reservation = test_driver::reserve_probe(&mut hub, "a").unwrap();
    let record = discovered(&hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut hub, &reservation, &record).unwrap();
    let session = hub
        .install_reserved(
            reservation,
            record,
            Attachment {
                target: Some(with_confidence(Some(IdentityConfidence::Resolved))),
                command: Some(attach_command()),
                facts: Some(SessionFacts {
                    flash_step_ms: None,
                    ..echo_facts()
                }),
                reported: None,
            },
            worker,
            &owner,
            true,
        )
        .unwrap();
    let commands = hub.workers.script().commands().len();
    assert_eq!(
        test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::FlashProgram,
            program_command()
        ),
        Err(SessionError::NoFlashStep(session))
    );
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    let erase = WorkerCommand::FlashErase {
        erase_all: false,
        region: FlashRegion::Main,
        authorize_destructive: true,
        range: None,
    };
    assert_eq!(
        test_driver::execute_authorized(
            &mut hub,
            session,
            &owner,
            Method::FlashErase,
            erase,
            Some(&token)
        ),
        Err(SessionError::NoFlashStep(session))
    );
    assert_eq!(issued_operations(&hub), 0);
    assert_eq!(hub.workers.script().commands().len(), commands);
    // A read on the same session still runs
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReadMemory,
        read_command(),
    )
    .unwrap();
}

// ELF RTT block a program reply names, and one a later program names
const ELF_BLOCK: u64 = 0x2000_0400;
const NEW_BLOCK: u64 = 0x2400_0800;

// Exact tries the wait holds (first at once, then one per interval,
// each starting before the wait end)
fn exact_tries() -> u32 {
    let tries = HubBounds::rtt_exact_wait()
        .as_millis()
        .div_ceil(RTT_REATTACH_INTERVAL.as_millis());
    u32::try_from(tries).unwrap()
}

type Shared = Arc<std::sync::Mutex<TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>>>;

// Flashable session whose scripted target lists up channels 0 and 1
fn rtt_flash_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    let target = with_confidence(Some(IdentityConfidence::Resolved));
    let session = mutation_session(hub, owner, Some(target));
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
    session
}

// Program whose reply names the given block (as the worker for an ELF)
fn program_with_block(
    hub: impl HubAccess<ScriptedWorker>,
    script: &WorkerScript,
    session: SessionId,
    owner: &ConnectionCredential,
    block: Option<u64>,
    reset: opi_protocol::ResetAfterProgram,
) -> Result<(u64, WorkerReply), SessionError> {
    script.set_program_reply(WorkerReply::FlashResult {
        bytes_written: 1,
        outcome: opi_protocol::FlashOutcome::Verified,
        restarted: reset == opi_protocol::ResetAfterProgram::Run,
        rtt_control_block: block,
        lowest_address: None,
        warnings: Vec::new(),
        reset_halted: reset == opi_protocol::ResetAfterProgram::Halt,
        verify_effect: None,
    });
    let command = match program_command() {
        WorkerCommand::FlashProgram {
            image_path,
            format,
            base_address,
            verify,
            runs,
            skip_erase,
            restore_unwritten,
            ..
        } => WorkerCommand::FlashProgram {
            chip_erase: false,
            image_path,
            format,
            base_address,
            verify,
            runs,
            reset,
            skip_erase,
            restore_unwritten,
            preverify: false,
            disable_double_buffering: false,
            skip_sections: Vec::new(),
        },
        other => other,
    };
    test_driver::execute_command(hub, session, owner, Method::FlashProgram, command)
}

fn flashed(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
    owner: &ConnectionCredential,
    block: Option<u64>,
) {
    let script = Arc::clone(hub.workers.script());
    program_with_block(
        &mut *hub,
        &script,
        session,
        owner,
        block,
        opi_protocol::ResetAfterProgram::Run,
    )
    .unwrap();
}

// Scans of the RTT attaches in the given commands, in order
fn attach_scans(commands: &[WorkerCommand]) -> Vec<RttScan> {
    commands
        .iter()
        .filter_map(|command| match command {
            WorkerCommand::RttAttach { scan } => Some(*scan),
            _ => None,
        })
        .collect()
}

fn exact(address: u64) -> RttScan {
    RttScan::Exact { address }
}

// Shared hub with a flashed session (ELF block held)
fn shared_flashed_session(
    owner: &ConnectionCredential,
    misses: u32,
) -> (Shared, Arc<WorkerScript>, SessionId) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = rtt_flash_session(&mut hub, owner);
    flashed(&mut hub, session, owner, Some(ELF_BLOCK));
    let script = Arc::clone(hub.workers.script());
    script.rtt().exact_misses = misses;
    (Arc::new(std::sync::Mutex::new(hub)), script, session)
}

// Subscribe on its own thread (as an RPC connection)
fn subscribe_on_thread(
    hub: &Shared,
    session: SessionId,
    who: &ConnectionCredential,
) -> std::sync::mpsc::Receiver<Result<opi_protocol::RttSubscribed, SessionError>> {
    let (done, finished) = std::sync::mpsc::channel();
    let shared = Arc::clone(hub);
    let who = who.clone();
    std::thread::spawn(move || {
        let subscribed = test_driver::rtt_subscribe_shared(&shared, session, &who, 0, RttScan::Ram);
        let _ = done.send(subscribed);
    });
    finished
}

// Wait until the command log holds the given attach count (bounded)
fn until_attaches(script: &WorkerScript, count: usize) {
    let deadline = Instant::now() + HubBounds::rtt_exact_wait() * 3;
    while attach_scans(&script.commands()).len() < count {
        assert!(Instant::now() < deadline, "{:?}", script.commands());
        std::thread::sleep(Duration::from_millis(5));
    }
}

// Run bound of a subscribe in these rows (wait plus one try, slack)
fn run_bound() -> Duration {
    HubBounds::rtt_exact_wait() * 3
}

// After a program naming a block, a subscribe with none tries it
// exactly, misses inside the wait retry, the attach ends it, no RAM
#[test]
fn a_subscribe_after_an_elf_program_tries_its_block_and_never_scans_ram_when_it_attaches() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_flash_session(&mut hub, &owner);
    flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
    hub.workers.script().rtt().exact_misses = exact_tries() - 1;
    let from = sent_count(&hub);
    let subscribed = subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(subscribed.channel, 0);
    let tries = usize::try_from(exact_tries()).unwrap();
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        vec![exact(ELF_BLOCK); tries]
    );
}

// Every exact try missed: one RAM scan after them, none before
#[test]
fn exact_misses_through_the_wait_end_in_one_ram_scan() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_flash_session(&mut hub, &owner);
    flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
    hub.workers.script().rtt().exact_misses = exact_tries();
    let from = sent_count(&hub);
    let started = Instant::now();
    subscribe_ram(&mut hub, session, &owner, 0);
    assert!(started.elapsed() >= HubBounds::rtt_exact_wait());
    let tries = usize::try_from(exact_tries()).unwrap();
    let mut expected = vec![exact(ELF_BLOCK); tries];
    expected.push(first_step());
    assert_eq!(attach_scans(&sent_since(&hub, from)), expected);
}

// Client block not set up at the first try: found at the next one
#[test]
fn a_client_exact_block_missed_once_is_attached_at_the_next_try() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_flash_session(&mut hub, &owner);
    hub.workers.script().rtt().exact_misses = 1;
    let from = sent_count(&hub);
    let started = Instant::now();
    let subscribed =
        test_driver::rtt_subscribe(&mut hub, session, &owner, 0, exact(SRAM4_BLOCK)).unwrap();
    assert_eq!(subscribed.channel, 0);
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        vec![exact(SRAM4_BLOCK); 2]
    );
    assert!(started.elapsed() >= RTT_REATTACH_INTERVAL);
}

// Other commands run between tries (each try is its own command and
// the wait holds no hub lock)
#[test]
fn another_command_runs_between_two_exact_tries() {
    let owner = ConnectionCredential::issue();
    let (hub, script, session) = shared_flashed_session(&owner, exact_tries() - 1);
    let from = script.commands().len();
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 1);
    test_driver::execute_command(
        &*hub,
        session,
        &owner,
        Method::DebugReadMemory,
        read_command(),
    )
    .unwrap();
    finished.recv_timeout(run_bound()).unwrap().unwrap();
    let sent = script.commands()[from..].to_vec();
    let read = sent
        .iter()
        .position(|command| matches!(command, WorkerCommand::ReadMemory { .. }))
        .unwrap();
    let last_try = sent
        .iter()
        .rposition(|command| matches!(command, WorkerCommand::RttAttach { .. }))
        .unwrap();
    assert!(read < last_try, "{sent:?}");
    assert!(!attach_scans(&sent).contains(&RttScan::Ram), "{sent:?}");
}

// A rebuild between tries ends the subscribe as a rebuild under a
// first attach does (no try after it, not subscribed)
#[test]
fn a_rebuild_between_exact_tries_ends_the_subscribe() {
    let owner = ConnectionCredential::issue();
    let (hub, script, session) = shared_flashed_session(&owner, u32::MAX);
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 1);
    test_driver::handle_loss(&*hub, session, HubLoss::WorkerCrashed).unwrap();
    let after = script.commands().len();
    let ended = finished.recv_timeout(run_bound()).unwrap();
    assert!(
        matches!(ended, Err(SessionError::StaleGeneration)),
        "{ended:?}"
    );
    assert!(attach_scans(&script.commands()[after..]).is_empty());
    assert!(!hub.lock().unwrap().rtt_subscribed(session));
}

// A program naming a new block between tries: next try goes there and
// starts the wait anew, the RAM scan comes at its end
#[test]
fn a_program_between_exact_tries_moves_the_next_try_and_starts_the_wait_anew() {
    let owner = ConnectionCredential::issue();
    let (hub, script, session) = shared_flashed_session(&owner, u32::MAX);
    let from = script.commands().len();
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 2);
    let programmed = Instant::now();
    program_with_block(
        &*hub,
        &script,
        session,
        &owner,
        Some(NEW_BLOCK),
        opi_protocol::ResetAfterProgram::Run,
    )
    .unwrap();
    finished.recv_timeout(run_bound()).unwrap().unwrap();
    let ended = programmed.elapsed();
    let scans = attach_scans(&script.commands()[from..]);
    assert_eq!(scans[..2], [exact(ELF_BLOCK), exact(ELF_BLOCK)]);
    assert_eq!(scans.last(), Some(&first_step()));
    let moved = &scans[2..scans.len() - 1];
    assert!(!moved.is_empty(), "{scans:?}");
    assert!(
        moved.iter().all(|scan| *scan == exact(NEW_BLOCK)),
        "{scans:?}"
    );
    // A whole wait from the next try, which comes one interval later at most
    let wait = HubBounds::rtt_exact_wait();
    assert!(
        (wait..wait + RTT_REATTACH_INTERVAL * 3 / 2).contains(&ended),
        "{ended:?}"
    );
}

// Second subscriber during the tries joins: no attach of its own,
// the same answer
#[test]
fn a_second_subscriber_during_the_tries_joins_the_first_and_gets_its_answer() {
    let owner = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let (hub, script, session) = shared_flashed_session(&owner, exact_tries() - 1);
    let from = script.commands().len();
    let leading = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 1);
    let joined = subscribe_on_thread(&hub, session, &second);
    let led = leading.recv_timeout(run_bound()).unwrap().unwrap();
    let join = joined.recv_timeout(run_bound()).unwrap().unwrap();
    assert_eq!(led, join);
    let tries = usize::try_from(exact_tries()).unwrap();
    assert_eq!(
        attach_scans(&script.commands()[from..]),
        vec![exact(ELF_BLOCK); tries]
    );
}

// First subscriber leaves during the tries: the joiner leads on, its
// RAM scan at the wait end of the first try, and gets a real answer
#[test]
fn a_joiner_leads_on_when_the_first_subscriber_leaves_and_keeps_the_wait_end() {
    let owner = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let (hub, script, session) = shared_flashed_session(&owner, u32::MAX);
    let from = script.commands().len();
    let started = Instant::now();
    let leading = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 1);
    let joined = subscribe_on_thread(&hub, session, &second);
    until_attaches(&script, 2);
    hub.lock()
        .unwrap()
        .rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    let left = leading.recv_timeout(run_bound()).unwrap();
    assert!(left.is_err(), "{left:?}");
    let join = joined.recv_timeout(run_bound()).unwrap().unwrap();
    assert_eq!(join.channel, 0);
    let ended = started.elapsed();
    assert!(
        ended < HubBounds::rtt_exact_wait() + RTT_REATTACH_INTERVAL / 2,
        "{ended:?}"
    );
    let scans = attach_scans(&script.commands()[from..]);
    assert_eq!(
        scans.iter().filter(|scan| **scan == first_step()).count(),
        1
    );
    assert_eq!(scans.last(), Some(&first_step()));
}

// A run left with no joiner keeps its retry wait: first try of the next
// run goes at once, a joiner leading on still waits for it
#[test]
fn a_new_runs_first_try_is_sent_at_once_inside_a_left_retry_wait() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let next = ConnectionCredential::issue();
    let session = rtt_flash_session(&mut hub, &owner);
    flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
    let generation = hub.generation(session).unwrap();
    let now = Instant::now();
    let left = owner.connection_id();
    hub.rtt_subscribe(session, left, 0, RttScan::Ram).unwrap();
    let tried = hub.rtt_next_attach(session, None, left, 0, now).unwrap();
    assert_eq!(tried.next, RttNextAttach::Send(exact(ELF_BLOCK)));
    let missed = WorkerError::Typed {
        code: WorkerErrorCode::RttNotFound,
        message: "missed".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    };
    assert!(matches!(
        hub.rtt_attach_answered(session, exact(ELF_BLOCK), tried.pass, Err(missed), now),
        RttAnswered::Again
    ));
    hub.rtt_abandon(session, left, 0);

    let first = next.connection_id();
    let soon = now + RTT_REATTACH_INTERVAL / 4;
    hub.rtt_subscribe(session, first, 0, RttScan::Ram).unwrap();
    assert_eq!(
        hub.rtt_next_attach(session, Some(generation), first, 0, soon)
            .unwrap()
            .next,
        RttNextAttach::Wait(now + RTT_REATTACH_INTERVAL)
    );
    assert_eq!(
        hub.rtt_next_attach(session, None, first, 0, soon)
            .unwrap()
            .next,
        RttNextAttach::Send(exact(ELF_BLOCK))
    );
}

// The held block goes with a program without it, an erase, a failed
// or lost program and a halt-reset load, a rebuild keeps it
#[test]
fn a_flash_without_the_block_clears_it_and_a_rebuild_keeps_it() {
    let lose = |script: &WorkerScript, on: bool| script.set_lose_commands(on);
    let refuse = |script: &WorkerScript, on: bool| script.set_refuse_flash(on);
    for (name, clear) in [
        ("program without block", None),
        ("failed program", Some(refuse as fn(&WorkerScript, bool))),
        ("lost program", Some(lose as fn(&WorkerScript, bool))),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_flash_session(&mut hub, &owner);
        flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
        let script = Arc::clone(hub.workers.script());
        if let Some(set) = clear {
            set(&script, true);
        }
        let _ = program_with_block(
            &mut hub,
            &script,
            session,
            &owner,
            None,
            opi_protocol::ResetAfterProgram::Run,
        );
        if let Some(set) = clear {
            set(&script, false);
        }
        let from = sent_count(&hub);
        subscribe_ram(&mut hub, session, &owner, 0);
        assert_eq!(
            attach_scans(&sent_since(&hub, from)),
            [first_step()],
            "{name}"
        );
    }
    // Halt-reset load (GDB load path) and erase name no block
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_flash_session(&mut hub, &owner);
    flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
    let script = Arc::clone(hub.workers.script());
    program_with_block(
        &mut hub,
        &script,
        session,
        &owner,
        None,
        opi_protocol::ResetAfterProgram::Halt,
    )
    .unwrap();
    let from = sent_count(&hub);
    subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        [first_step()],
        "halt load"
    );
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = rtt_flash_session(&mut hub, &owner);
    flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
    test_driver::execute_authorized(
        &mut hub,
        session,
        &owner,
        Method::FlashErase,
        main_erase(),
        Some(&erase_token("STM32F072RB", FlashRegion::Main)),
    )
    .unwrap();
    let from = sent_count(&hub);
    subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        [first_step()],
        "erase"
    );
    // Rebuild keeps it
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = rtt_flash_session(&mut hub, &owner);
    flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let from = sent_count(&hub);
    subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        [exact(ELF_BLOCK)],
        "rebuild"
    );
}

// A client block is sent as named, never the held ELF block
#[test]
fn a_subscribe_naming_a_block_never_uses_the_held_elf_block() {
    let range = RttScan::Range(opi_protocol::RttRange::new(0x2000_0000, 0x2000_1000).unwrap());
    for block in [exact(0x2000_0000), range] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_flash_session(&mut hub, &owner);
        flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
        let from = sent_count(&hub);
        test_driver::rtt_subscribe(&mut hub, session, &owner, 0, block).unwrap();
        assert_eq!(attach_scans(&sent_since(&hub, from)), [block], "{block:?}");
    }
}

// Attach delay so the last exact try starts before the wait end and
// answers after it: midpoint of left/t and left/(t - 1) for t tries
fn straddling_attach_delay() -> Duration {
    let tries = exact_tries();
    let left = HubBounds::rtt_exact_wait()
        .checked_sub(RTT_REATTACH_INTERVAL * (tries - 1))
        .unwrap();
    (left / tries + left / (tries - 1)) / 2
}

// A slow try that starts inside the wait and answers past it counts:
// its attach stands (no RAM), its miss gives one RAM scan
#[test]
fn a_try_started_inside_the_wait_counts_when_it_answers_after_it() {
    for (misses, ram) in [(exact_tries() - 1, 0), (exact_tries(), 1)] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_flash_session(&mut hub, &owner);
        flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
        {
            let mut rtt = hub.workers.script().rtt();
            rtt.exact_misses = misses;
            rtt.attach_delay = Some(straddling_attach_delay());
        }
        let from = sent_count(&hub);
        let started = Instant::now();
        subscribe_ram(&mut hub, session, &owner, 0);
        assert!(started.elapsed() > HubBounds::rtt_exact_wait(), "{misses}");
        let scans = attach_scans(&sent_since(&hub, from));
        let tries = usize::try_from(exact_tries()).unwrap();
        assert_eq!(
            scans
                .iter()
                .filter(|scan| **scan == exact(ELF_BLOCK))
                .count(),
            tries,
            "{scans:?}"
        );
        assert_eq!(
            scans.iter().filter(|scan| **scan == first_step()).count(),
            ram,
            "{scans:?}"
        );
    }
}

// Time a joiner thread is given to subscribe before the leader stops
const JOIN_SETTLE: Duration = Duration::from_millis(200);

// Shared hub access that stops (panics) at one hub access, after the
// test has started a joiner (as a leader thread unwinding)
struct StopsAt<'a> {
    hub: &'a std::sync::Mutex<TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>>,
    calls: usize,
    stop_at: usize,
    reached: std::sync::mpsc::Sender<()>,
    go: std::sync::mpsc::Receiver<()>,
}

impl HubAccess<ScriptedWorker> for StopsAt<'_> {
    type Door = NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        self.calls += 1;
        if self.calls == self.stop_at {
            let _ = self.reached.send(());
            let _ = self.go.recv();
            panic!("leader stops before its first try is sent");
        }
        let mut inner = self.hub;
        inner.with(f)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let mut inner = self.hub;
        inner.discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        let mut inner = self.hub;
        inner.start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        HubAccess::<ScriptedWorker>::wait_deadlines(&self.hub)
    }
}

// Leader stops with no answer (unwinds) while a joiner waits: the
// joiner leads on, its RAM scan at the wait end of the first try
#[test]
fn a_joiner_leads_on_when_the_first_subscriber_stops_without_an_answer() {
    // Accesses: subscribe, next attach (exact marked), then the try
    const STOP_AT: usize = 3;
    let owner = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let (hub, script, session) = shared_flashed_session(&owner, u32::MAX);
    let from = script.commands().len();
    let (reached_at, reached) = std::sync::mpsc::channel();
    let (go, gate) = std::sync::mpsc::channel();
    let leader_hub = Arc::clone(&hub);
    let leader = owner.clone();
    let started = Instant::now();
    let leading = std::thread::spawn(move || {
        let access = StopsAt {
            hub: &leader_hub,
            calls: 0,
            stop_at: STOP_AT,
            reached: reached_at,
            go: gate,
        };
        super::rtt::subscribe_rtt(access, session, &leader, 0, RttScan::Ram)
    });
    reached.recv_timeout(run_bound()).unwrap();
    let joined = subscribe_on_thread(&hub, session, &second);
    std::thread::sleep(JOIN_SETTLE);
    go.send(()).unwrap();
    assert!(leading.join().is_err(), "leader did not stop");
    let join = joined.recv_timeout(run_bound()).unwrap().unwrap();
    assert_eq!(join.channel, 0);
    let ended = started.elapsed();
    assert!(
        ended < HubBounds::rtt_exact_wait() + RTT_REATTACH_INTERVAL / 2,
        "{ended:?}"
    );
    let scans = attach_scans(&script.commands()[from..]);
    assert_eq!(
        scans.iter().filter(|scan| **scan == first_step()).count(),
        1
    );
    assert_eq!(scans.last(), Some(&first_step()));
}

// Shared hub access that puts a halt in the slot at one access and
// completes it at the next (a command between two RTT tries)
struct HaltsBetweenTries<'a> {
    hub: &'a std::sync::Mutex<TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>>,
    session: SessionId,
    owner: ConnectionCredential,
    calls: usize,
    halt_at: usize,
    halted: Arc<std::sync::atomic::AtomicBool>,
}

impl HubAccess<ScriptedWorker> for HaltsBetweenTries<'_> {
    type Door = NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        self.calls += 1;
        let session = self.session;
        // Past the driver RTT guard: this subscribe is not counted there,
        // so the guard would read each try as sent with no subscriber
        let mut hub = self.hub.lock().unwrap();
        if self.calls == self.halt_at {
            let policy = command_policy(&WorkerCommand::Halt { timeout_ms: 100 });
            hub.queue_operation(session, &self.owner, Method::DebugHalt, policy)
                .unwrap();
            hub.start_next(session).unwrap().unwrap();
        }
        if self.calls == self.halt_at + 1 {
            let generation = hub.generation(session).unwrap();
            hub.complete_in_flight(session, generation, &CommandOutcome::Succeeded(None))
                .unwrap();
            self.halted.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        f(&mut hub)
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        let mut inner = self.hub;
        inner.discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        let mut inner = self.hub;
        inner.start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        HubAccess::<ScriptedWorker>::wait_deadlines(&self.hub)
    }
}

// A command that takes the slot as a later try begins goes first,
// and the subscribe still answers
#[test]
fn a_command_that_takes_the_slot_before_a_later_try_goes_first_and_the_subscribe_answers() {
    // Accesses: subscribe, next attach, first try begin, free, answer,
    // wait, next attach, then second try begin
    const HALT_AT: usize = 8;
    let owner = ConnectionCredential::issue();
    let (hub, _script, session) = shared_flashed_session(&owner, exact_tries() - 1);
    let halted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (done, finished) = std::sync::mpsc::channel();
    let shared = Arc::clone(&hub);
    let subscriber = owner.clone();
    let halt_seen = Arc::clone(&halted);
    std::thread::spawn(move || {
        let access = HaltsBetweenTries {
            hub: &shared,
            session,
            owner: subscriber.clone(),
            calls: 0,
            halt_at: HALT_AT,
            halted: halt_seen,
        };
        let _ = done.send(super::rtt::subscribe_rtt(
            access,
            session,
            &subscriber,
            0,
            RttScan::Ram,
        ));
    });
    let answer = finished.recv_timeout(run_bound()).unwrap();
    assert!(answer.is_ok(), "{answer:?}");
    assert!(halted.load(std::sync::atomic::Ordering::SeqCst));
}

// First scan step over scripted default RAM (16 KiB, one step)
fn first_step() -> RttScan {
    RttScan::Range(opi_protocol::RttRange::new(0x2000_0000, 0x2000_4000).unwrap())
}

// Stepped RTT scan over the RAM regions (scripted read time)

// STM32H743 RAM regions as the probe-rs target map lists them
const H743_RAM: [(u64, u64); 7] = [
    (0x0000_0000, 0x0001_0000),
    (0x2000_0000, 0x2002_0000),
    (0x2400_0000, 0x2408_0000),
    (0x3000_0000, 0x3002_0000),
    (0x3002_0000, 0x3004_0000),
    (0x3004_0000, 0x3004_8000),
    (0x3800_0000, 0x3801_0000),
];
// Block in SRAM4 (the last region)
const SRAM4_BLOCK: u64 = 0x3800_1000;
const DTCM_BLOCK: u64 = 0x2000_2000;
const AXI_BLOCK: u64 = 0x2400_1000;
// Read time per byte: whole region past memory deadline, a step under
const READ_PER_BYTE: Duration = Duration::from_micros(100);
// Step bytes and the ID tail read past a step while its region goes on
const STEP: u64 = 64 * 1024;
const TAIL: u64 = 15;
// Wait a command gets for a slot a step holds (zero refuses at once)
const COMMAND_WAIT: Duration = Duration::from_secs(5);
// Time each step takes in the threaded rows (real sleep)
const STEP_DELAY: Duration = Duration::from_millis(30);

fn regions(list: &[(u64, u64)]) -> Vec<opi_protocol::RamRegion> {
    list.iter()
        .map(|(start, end)| opi_protocol::RamRegion {
            start: *start,
            end: *end,
        })
        .collect()
}

fn h743_ram(blocks: Vec<u64>) -> super::scripted::ScriptedRam {
    super::scripted::ScriptedRam {
        regions: regions(&H743_RAM),
        blocks,
        read_per_byte: READ_PER_BYTE,
    }
}

fn range(start: u64, end: u64) -> RttScan {
    RttScan::Range(opi_protocol::RttRange::new(start, end).unwrap())
}

// Every step of a full pass over the given regions, in order
// (from step size and ID tail, not from the hub)
fn steps_over(list: &[(u64, u64)]) -> Vec<RttScan> {
    let mut steps = Vec::new();
    for (start, end) in list {
        let mut at = *start;
        while at < *end {
            let stop = (at + STEP).min(*end);
            let stop = if stop < *end {
                (stop + TAIL).min(*end)
            } else {
                stop
            };
            steps.push(range(at, stop));
            at += STEP;
        }
    }
    steps
}

// Session attached with scripted RAM (regions frozen at attach)
fn ram_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
    ram: super::scripted::ScriptedRam,
) -> SessionId {
    hub.workers.script().rtt().ram = Some(ram);
    rtt_session(hub, owner)
}

// Shared hub, scripted RAM, each attach taking the given delay
fn shared_ram_session(
    owner: &ConnectionCredential,
    ram: super::scripted::ScriptedRam,
    delay: Option<Duration>,
) -> (Shared, Arc<WorkerScript>, SessionId) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    // A command meeting a step waits for the slot as on the real hub
    hub.wait_deadlines.read = COMMAND_WAIT;
    let session = ram_session(&mut hub, owner, ram);
    let script = Arc::clone(hub.workers.script());
    script.rtt().attach_delay = delay;
    (Arc::new(std::sync::Mutex::new(hub)), script, session)
}

// Steps sent since the given command index (each attach a range step)
fn steps_since(script: &WorkerScript, from: usize) -> Vec<RttScan> {
    attach_scans(&script.commands()[from..])
}

fn typed_code(
    result: &Result<opi_protocol::RttSubscribed, SessionError>,
) -> Option<WorkerErrorCode> {
    match result {
        Err(SessionError::Worker(WorkerError::Typed { code, .. })) => Some(*code),
        _ => None,
    }
}

// No block, H743 regions: 64 KiB steps plus ID tail within each region,
// SRAM4 block found at last step and held, no timeout, same generation
#[test]
fn a_subscribe_with_no_block_steps_through_the_h743_regions_and_attaches() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = ram_session(&mut hub, &owner, h743_ram(vec![SRAM4_BLOCK]));
    let snapshot = hub
        .snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap();
    assert_eq!(snapshot.facts.unwrap().ram_regions, regions(&H743_RAM));
    let generation = hub.generation(session).unwrap();
    let from = sent_count(&hub);
    let subscribed = subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(subscribed.channel, 0);
    assert_eq!(hub.generation(session).unwrap(), generation);
    let scans = attach_scans(&sent_since(&hub, from));
    assert_eq!(scans, steps_over(&H743_RAM));
    assert_eq!(scans.len(), 17);
    for scan in &scans {
        let RttScan::Range(step) = scan else {
            panic!("not a step: {scan:?}");
        };
        assert!(step.end() - step.start() <= STEP + TAIL, "{step:?}");
        assert!(
            H743_RAM
                .iter()
                .any(|(start, end)| *start <= step.start() && step.end() <= *end),
            "{step:?} crosses a region"
        );
    }
    // A RAM scan over the same regions would pass the memory deadline
    let whole: u64 = H743_RAM.iter().map(|(start, end)| end - start).sum();
    assert!(
        READ_PER_BYTE * u32::try_from(whole).unwrap()
            > opi_protocol::CommandDeadlines::FROZEN.memory
    );
}

// A command sent during a step runs after it, before the
// last step (the slot is free between steps)
#[test]
fn a_command_during_the_scan_runs_between_two_steps() {
    let owner = ConnectionCredential::issue();
    let (hub, script, session) =
        shared_ram_session(&owner, h743_ram(vec![SRAM4_BLOCK]), Some(STEP_DELAY));
    let from = script.commands().len();
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 2);
    between_steps(|| {
        test_driver::execute_command(
            &*hub,
            session,
            &owner,
            Method::DebugReadMemory,
            read_command(),
        )
        .map(|_| ())
    });
    finished.recv_timeout(run_bound()).unwrap().unwrap();
    let sent = script.commands()[from..].to_vec();
    let read = sent
        .iter()
        .position(|command| matches!(command, WorkerCommand::ReadMemory { .. }))
        .unwrap();
    let first = sent
        .iter()
        .position(|command| matches!(command, WorkerCommand::RttAttach { .. }))
        .unwrap();
    let last = sent
        .iter()
        .rposition(|command| matches!(command, WorkerCommand::RttAttach { .. }))
        .unwrap();
    assert!(first < read && read < last, "{sent:?}");
    assert_eq!(attach_scans(&sent), steps_over(&H743_RAM));
}

// An unsubscribe during a step: no further step, the
// subscribe answers as an unsubscribe under a first attach does
#[test]
fn an_unsubscribe_during_a_step_sends_no_further_step() {
    let owner = ConnectionCredential::issue();
    let (hub, script, session) =
        shared_ram_session(&owner, h743_ram(vec![SRAM4_BLOCK]), Some(STEP_DELAY));
    let from = script.commands().len();
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 2);
    hub.lock()
        .unwrap()
        .rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    let sent_by_then = steps_since(&script, from).len();
    let left = finished.recv_timeout(run_bound()).unwrap();
    assert!(left.is_err(), "{left:?}");
    std::thread::sleep(STEP_DELAY * 3);
    assert_eq!(steps_since(&script, from).len(), sent_by_then);
    assert!(sent_by_then < 17);
    assert!(!hub.lock().unwrap().rtt_subscribed(session));
}

// A second subscriber during the scan joins it: no step of its
// own, the same answer, one pass
#[test]
fn a_second_subscriber_during_the_scan_joins_its_pass() {
    let owner = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let (hub, script, session) =
        shared_ram_session(&owner, h743_ram(vec![SRAM4_BLOCK]), Some(STEP_DELAY));
    let from = script.commands().len();
    let leading = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 2);
    let joined = subscribe_on_thread(&hub, session, &second);
    let lead = leading.recv_timeout(run_bound()).unwrap().unwrap();
    let join = joined.recv_timeout(run_bound()).unwrap().unwrap();
    assert_eq!((lead.channel, join.channel), (0, 0));
    assert_eq!(steps_since(&script, from), steps_over(&H743_RAM));
}

// An ID starting 8 bytes before a step edge is found once, by the tail
// of the earlier step (the second step does not see it)
#[test]
fn an_id_across_a_step_edge_is_found_once_by_the_earlier_step() {
    const RAM: [(u64, u64); 1] = [(0x2000_0000, 0x2002_0000)];
    let block = 0x2000_0000 + STEP - 8;
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let ram = super::scripted::ScriptedRam {
        regions: regions(&RAM),
        blocks: vec![block],
        read_per_byte: READ_PER_BYTE,
    };
    let session = ram_session(&mut hub, &owner, ram);
    let from = sent_count(&hub);
    subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        vec![
            range(0x2000_0000, 0x2000_0000 + STEP + TAIL),
            range(0x2000_0000 + STEP, 0x2002_0000),
            exact(block),
        ]
    );
}

// Blocks in two regions answer rtt_ambiguous after the pass
#[test]
fn blocks_in_two_regions_answer_ambiguous() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = ram_session(&mut hub, &owner, h743_ram(vec![DTCM_BLOCK, SRAM4_BLOCK]));
    let refused = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
    assert_eq!(
        typed_code(&refused),
        Some(WorkerErrorCode::RttAmbiguous),
        "{refused:?}"
    );
    assert!(!hub.rtt_subscribed(session));
}

// Two blocks in one region answer rtt_ambiguous naming both at
// the step that finds the upper one (no step after it, no exact)
#[test]
fn two_blocks_in_one_region_answer_ambiguous() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let upper = 0x2402_0000;
    let session = ram_session(&mut hub, &owner, h743_ram(vec![upper, AXI_BLOCK]));
    let from = sent_count(&hub);
    let refused = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
    assert_eq!(
        typed_code(&refused),
        Some(WorkerErrorCode::RttAmbiguous),
        "{refused:?}"
    );
    let Err(SessionError::Worker(WorkerError::Typed { message, .. })) = &refused else {
        unreachable!();
    };
    assert!(message.contains(&format!("{AXI_BLOCK:#010x}")), "{message}");
    assert!(message.contains(&format!("{upper:#010x}")), "{message}");
    let scans = attach_scans(&sent_since(&hub, from));
    let axi = |scan: &RttScan| matches!(scan, RttScan::Range(step) if (0x2400_0000..0x2408_0000).contains(&step.start()));
    assert_eq!(
        scans.iter().filter(|scan| axi(scan)).count(),
        3,
        "{scans:?}"
    );
    assert!(
        matches!(scans.last(), Some(RttScan::Range(step)) if step.start() == upper),
        "{scans:?}"
    );
    assert!(
        !scans
            .iter()
            .any(|scan| matches!(scan, RttScan::Exact { .. }))
    );
}

// No block anywhere answers rtt_not_found naming control_block
#[test]
fn no_block_in_any_region_answers_not_found() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = ram_session(&mut hub, &owner, h743_ram(Vec::new()));
    let from = sent_count(&hub);
    let refused = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
    assert_eq!(
        typed_code(&refused),
        Some(WorkerErrorCode::RttNotFound),
        "{refused:?}"
    );
    let Err(SessionError::Worker(WorkerError::Typed { message, .. })) = &refused else {
        unreachable!();
    };
    assert!(message.contains("control_block"), "{message}");
    assert_eq!(attach_scans(&sent_since(&hub, from)), steps_over(&H743_RAM));
}

// Other worker error on a step ends the subscribe with it
#[test]
fn a_steps_other_worker_error_ends_the_subscribe_with_it() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = ram_session(&mut hub, &owner, h743_ram(vec![DTCM_BLOCK]));
    hub.workers.script().rtt().attach = Some(Err(WorkerError::Typed {
        code: WorkerErrorCode::ReadFailed,
        message: "step read failed".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }));
    let from = sent_count(&hub);
    let refused = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
    assert_eq!(
        typed_code(&refused),
        Some(WorkerErrorCode::ReadFailed),
        "{refused:?}"
    );
    // ITCM, then the DTCM step that answered the error, nothing after
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        steps_over(&H743_RAM)[..2].to_vec()
    );
}

// No RAM regions answers rtt_not_found with no command
#[test]
fn no_ram_regions_answer_not_found_with_no_step() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let ram = super::scripted::ScriptedRam {
        regions: Vec::new(),
        blocks: vec![SRAM4_BLOCK],
        read_per_byte: READ_PER_BYTE,
    };
    let session = ram_session(&mut hub, &owner, ram);
    let from = sent_count(&hub);
    let refused = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, RttScan::Ram);
    assert_eq!(
        typed_code(&refused),
        Some(WorkerErrorCode::RttNotFound),
        "{refused:?}"
    );
    assert!(attach_scans(&sent_since(&hub, from)).is_empty());
}

// A 1 MiB client range is stepped and a second block in it is
// rtt_ambiguous at its step, with none it is at most 16 steps
#[test]
fn a_client_range_is_stepped_and_a_second_block_is_ambiguous() {
    let start = 0x2400_0000;
    let client = range(start, start + 0x10_0000);
    for (blocks, expected) in [
        (vec![start + 2 * STEP + 0x100, start + 5 * STEP], 6),
        (Vec::new(), 16),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = ram_session(&mut hub, &owner, h743_ram(blocks.clone()));
        let from = sent_count(&hub);
        let subscribed = test_driver::rtt_subscribe(&mut hub, session, &owner, 0, client);
        let scans = attach_scans(&sent_since(&hub, from));
        assert_eq!(
            scans,
            steps_over(&[(start, start + 0x10_0000)])[..expected].to_vec()
        );
        if blocks.is_empty() {
            assert_eq!(typed_code(&subscribed), Some(WorkerErrorCode::RttNotFound));
        } else {
            assert_eq!(typed_code(&subscribed), Some(WorkerErrorCode::RttAmbiguous));
        }
    }
}

// A client exact block sends one exact attach, small RAM (the
// scripted default 16 KiB) is one step
#[test]
fn a_client_exact_block_is_one_attach_and_small_ram_one_step() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = ram_session(&mut hub, &owner, h743_ram(vec![SRAM4_BLOCK]));
    let from = sent_count(&hub);
    test_driver::rtt_subscribe(&mut hub, session, &owner, 0, exact(SRAM4_BLOCK)).unwrap();
    assert_eq!(
        attach_scans(&sent_since(&hub, from)),
        vec![exact(SRAM4_BLOCK)]
    );

    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = rtt_session(&mut hub, &owner);
    let from = sent_count(&hub);
    subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(attach_scans(&sent_since(&hub, from)), vec![first_step()]);
}

// After a reset the poll re-attaches in steps from the first
// byte, one step a tick after the status of that tick
#[test]
fn after_a_reset_the_poll_steps_one_step_a_tick_from_the_first_byte() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = ram_session(&mut hub, &owner, h743_ram(vec![SRAM4_BLOCK]));
    subscribe_ram(&mut hub, session, &owner, 0);
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReset,
        WorkerCommand::Reset,
    )
    .unwrap();
    let mut stepped = Vec::new();
    for _ in 0..17 {
        let from = sent_count(&hub);
        tick(&mut hub, session);
        let sent = sent_since(&hub, from);
        assert_eq!(sent[0], WorkerCommand::Status, "{sent:?}");
        let scans = attach_scans(&sent);
        assert_eq!(scans.len(), 1, "{sent:?}");
        stepped.extend(scans);
    }
    assert_eq!(stepped, steps_over(&H743_RAM));
}

// Reset or flash between steps restarts the pass from the first byte,
// forgetting finds: a block found before a flash that moved it is lost
#[test]
fn a_reset_or_flash_between_steps_restarts_the_pass_and_forgets_its_finds() {
    for flash in [false, true] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.wait_deadlines.read = COMMAND_WAIT;
        hub.workers.script().rtt().ram = Some(h743_ram(vec![DTCM_BLOCK]));
        let session = h743_flash_session(&mut hub, &owner);
        let script = Arc::clone(hub.workers.script());
        script.rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
        script.rtt().attach_delay = Some(STEP_DELAY);
        let hub: Shared = Arc::new(std::sync::Mutex::new(hub));
        let from = script.commands().len();
        let finished = subscribe_on_thread(&hub, session, &owner);
        // DTCM found (second step answered), third step under way
        until_attaches(&script, 3);
        if flash {
            script.rtt().ram.as_mut().unwrap().blocks = vec![SRAM4_BLOCK];
            between_steps(|| {
                program_with_block(
                    &*hub,
                    &script,
                    session,
                    &owner,
                    None,
                    opi_protocol::ResetAfterProgram::Run,
                )
                .map(|_| ())
            });
        } else {
            between_steps(|| {
                test_driver::execute_command(
                    &*hub,
                    session,
                    &owner,
                    Method::DebugReset,
                    WorkerCommand::Reset,
                )
                .map(|_| ())
            });
        }
        // First attach logged after the reset or flash
        let restart = script
            .commands()
            .iter()
            .rposition(|command| {
                matches!(
                    command,
                    WorkerCommand::Reset | WorkerCommand::FlashProgram { .. }
                )
            })
            .unwrap();
        let answer = finished.recv_timeout(run_bound()).unwrap();
        assert!(answer.is_ok(), "{flash}: {answer:?}");
        let after = attach_scans(&script.commands()[restart..]);
        let at_restart = attach_scans(&script.commands()[from..restart]).len();
        assert_eq!(
            after.first(),
            Some(&steps_over(&H743_RAM)[0]),
            "{flash}: {after:?}"
        );
        assert!(at_restart >= 3);
        let all = attach_scans(&script.commands()[from..]);
        if flash {
            assert!(!all.contains(&exact(DTCM_BLOCK)), "{all:?}");
        }
    }
}

// Flashable session whose facts list the H743 RAM regions
fn h743_flash_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    let target = with_confidence(Some(IdentityConfidence::Resolved));
    let reservation = test_driver::reserve_probe(&mut *hub, "a").unwrap();
    let record = discovered(hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut *hub, &reservation, &record).unwrap();
    hub.install_reserved(
        reservation,
        record,
        Attachment {
            target: Some(target),
            command: Some(attach_command()),
            facts: Some(SessionFacts {
                ram_regions: regions(&H743_RAM),
                ..echo_facts()
            }),
            reported: None,
        },
        worker,
        owner,
        true,
    )
    .unwrap()
}

// Send a command while a step holds the slot (it waits, never refused)
fn between_steps(send: impl FnOnce() -> Result<(), SessionError>) {
    send().unwrap();
}

// Block in ITCM (found by the first step, dropped by the second)
const ITCM_BLOCK: u64 = 0x0000_1000;
// A command takes the slot this long before the scan edge
const BEFORE_EDGE: Duration = Duration::from_secs(1);
// and a read holds it this long past the edge (under COMMAND_WAIT)
const PAST_EDGE: Duration = Duration::from_secs(2);

// rtt.subscribe call bound (what the client waits)
fn subscribe_bound() -> Duration {
    HubBounds::FROZEN
        .call_bound(Method::RttSubscribe)
        .unwrap()
        .limit
}

// Back-to-back controller commands stall the steps to just before the
// edge, then the take callback holds the slot and the stream stops
fn stalled_to_the_edge<R>(
    hub: &Shared,
    session: SessionId,
    started: Instant,
    take: impl FnOnce(&mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>) -> R,
) -> R {
    hub.lock()
        .unwrap()
        .set_command_waiting(session, true)
        .unwrap();
    let take_at = started + HubBounds::rtt_scan_budget().saturating_sub(BEFORE_EDGE);
    std::thread::sleep(take_at.saturating_duration_since(Instant::now()));
    let mut locked = hub.lock().unwrap();
    let held = take(&mut locked);
    locked.set_command_waiting(session, false).unwrap();
    held
}

// Find later dropped, commands to just before the 60 s edge, a read
// across it: nothing overtakes the final attach, inside its bound
#[test]
fn a_command_stream_across_the_scan_edge_leaves_the_subscribe_inside_its_bound() {
    let owner = ConnectionCredential::issue();
    let (hub, script, session) =
        shared_ram_session(&owner, h743_ram(vec![ITCM_BLOCK]), Some(STEP_DELAY));
    let started = Instant::now();
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 2);
    let held = stalled_to_the_edge(&hub, session, started, |hub| {
        hub.begin_command(session, &owner, Method::DebugReadMemory, &read_command())
            .unwrap()
    });
    // A controller read waiting for the slot from past the edge
    let waiting_at = started + HubBounds::rtt_scan_budget() + PAST_EDGE / 2;
    std::thread::sleep(waiting_at.saturating_duration_since(Instant::now()));
    let shared = Arc::clone(&hub);
    let waiter = owner.clone();
    let queued = std::thread::spawn(move || {
        test_driver::execute_command(
            &*shared,
            session,
            &waiter,
            Method::DebugReadMemory,
            read_command(),
        )
        .map(|_| ())
    });
    let release_at = started + HubBounds::rtt_scan_budget() + PAST_EDGE;
    std::thread::sleep(release_at.saturating_duration_since(Instant::now()));
    {
        // Read ends and another command asks at once (same lock)
        let mut locked = hub.lock().unwrap();
        locked
            .complete_command(session, held, CommandOutcome::Succeeded(None))
            .unwrap();
        let overtake =
            locked.begin_command(session, &owner, Method::DebugReadMemory, &read_command());
        assert!(
            matches!(overtake, Err(SessionError::OperationInFlight)),
            "{:?}",
            overtake.map(|_| ())
        );
    }
    let answer = finished
        .recv_timeout(subscribe_bound().saturating_sub(started.elapsed()))
        .expect("no subscribe answer inside the call bound");
    assert!(answer.is_ok(), "{answer:?}");
    queued.join().unwrap().unwrap();
    let sent = script.commands();
    let attach = sent
        .iter()
        .rposition(|command| matches!(command, WorkerCommand::RttAttach { .. }))
        .unwrap();
    let read = sent
        .iter()
        .position(|command| matches!(command, WorkerCommand::ReadMemory { .. }))
        .unwrap();
    assert_eq!(
        attach_scans(&sent).last(),
        Some(&exact(ITCM_BLOCK)),
        "{sent:?}"
    );
    assert!(attach < read, "{sent:?}");
}

// Flash before the scan edge forgets the found block and holds off
// steps: the edge finds nothing, rtt_not_found inside the call bound
#[test]
fn a_flash_started_before_the_scan_edge_forgets_the_block_and_answers_not_found() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.read = COMMAND_WAIT;
    hub.workers.script().rtt().ram = Some(h743_ram(vec![ITCM_BLOCK]));
    let session = h743_flash_session(&mut hub, &owner);
    let script = Arc::clone(hub.workers.script());
    script.rtt().attach_delay = Some(STEP_DELAY);
    let hub: Shared = Arc::new(std::sync::Mutex::new(hub));
    let started = Instant::now();
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 2);
    let flash = stalled_to_the_edge(&hub, session, started, |hub| {
        hub.begin_authorized_command(
            session,
            &owner,
            Method::FlashProgram,
            &program_command(),
            None,
            Some(64),
        )
        .unwrap()
    });
    let answer = finished.recv_timeout(subscribe_bound().saturating_sub(started.elapsed()));
    hub.lock()
        .unwrap()
        .complete_command(session, flash, CommandOutcome::Succeeded(None))
        .unwrap();
    let answer = answer.expect("no subscribe answer inside the call bound");
    assert_eq!(
        typed_code(&answer),
        Some(WorkerErrorCode::RttNotFound),
        "{answer:?}"
    );
    assert!(
        !attach_scans(&script.commands()).contains(&exact(ITCM_BLOCK)),
        "{:?}",
        script.commands()
    );
}

// Read across the scan edge past one longest exchange: final attach
// turn ends, operation_in_flight no earlier, inside its call bound
#[test]
fn a_holder_past_the_final_turn_answers_operation_in_flight_inside_the_bound() {
    let owner = ConnectionCredential::issue();
    let (hub, script, session) =
        shared_ram_session(&owner, h743_ram(vec![ITCM_BLOCK]), Some(STEP_DELAY));
    let started = Instant::now();
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 2);
    let held = stalled_to_the_edge(&hub, session, started, |hub| {
        hub.begin_command(session, &owner, Method::DebugReadMemory, &read_command())
            .unwrap()
    });
    let answer = finished.recv_timeout(subscribe_bound().saturating_sub(started.elapsed()));
    let answered = started.elapsed();
    hub.lock()
        .unwrap()
        .complete_command(session, held, CommandOutcome::Succeeded(None))
        .unwrap();
    let answer = answer.expect("no subscribe answer inside the call bound");
    assert!(
        matches!(answer, Err(SessionError::OperationInFlight)),
        "{answer:?}"
    );
    let turn_end =
        HubBounds::rtt_scan_budget() + opi_protocol::CommandDeadlines::FROZEN.longest_exchange();
    assert!(answered >= turn_end, "{answered:?}");
}

// Observer-led subscribe, controller read across the edge, command and
// poll waiting: observer final attach goes right after the read
#[test]
fn an_observer_subscribe_past_the_scan_edge_gets_its_final_attach() {
    let owner = ConnectionCredential::issue();
    let observer = ConnectionCredential::issue();
    let (hub, script, session) =
        shared_ram_session(&owner, h743_ram(vec![ITCM_BLOCK]), Some(STEP_DELAY));
    let started = Instant::now();
    let finished = subscribe_on_thread(&hub, session, &observer);
    until_attaches(&script, 2);
    let held = stalled_to_the_edge(&hub, session, started, |hub| {
        hub.begin_command(session, &owner, Method::DebugReadMemory, &read_command())
            .unwrap()
    });
    let release_at = started + HubBounds::rtt_scan_budget() + PAST_EDGE;
    std::thread::sleep(release_at.saturating_duration_since(Instant::now()));
    {
        let mut locked = hub.lock().unwrap();
        locked.set_command_waiting(session, true).unwrap();
        locked.runtime_mut(session).unwrap().poll_due = true;
        assert!(locked.runtime(session).unwrap().poll_pending());
        locked
            .complete_command(session, held, CommandOutcome::Succeeded(None))
            .unwrap();
    }
    let answer = finished
        .recv_timeout(subscribe_bound().saturating_sub(started.elapsed()))
        .expect("no subscribe answer inside the call bound");
    hub.lock()
        .unwrap()
        .set_command_waiting(session, false)
        .unwrap();
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(
        attach_scans(&script.commands()).last(),
        Some(&exact(ITCM_BLOCK)),
        "{:?}",
        script.commands()
    );
}

fn write_word() -> WorkerCommand {
    WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![0, 0, 0, 0],
        access_width: None,
    }
}

// Closed caller refused before queue: no id, one-shot, event or command
fn assert_refused_closed(
    hub: &mut Scripted,
    session: SessionId,
    gone: &ConnectionCredential,
    kind: Method,
    command: WorkerCommand,
) {
    let next = hub.next_operation_id;
    let issued = issued_operations(hub);
    let from = sent_count(hub);
    let result = test_driver::execute_command(&mut *hub, session, gone, kind, command);
    assert_eq!(
        result.err(),
        Some(SessionError::ConnectionClosed),
        "{kind:?}"
    );
    assert_eq!(hub.next_operation_id, next);
    assert_eq!(issued_operations(hub), issued);
    assert!(sent_since(hub, from).is_empty());
    assert_eq!(hub.queued_len(session), Ok(0));
    assert_eq!(
        hub.leases.hold(session).and_then(|hold| hold.one_shot),
        None
    );
}

// Write and observer read of a disconnected connection gain nothing
#[test]
fn a_command_from_a_closed_connection_is_refused_and_takes_nothing() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let gone = ConnectionCredential::issue();
    let live = ConnectionCredential::issue();
    let session = free_session(&mut hub, &owner);
    hub.disconnect(gone.connection_id()).unwrap();
    assert_refused_closed(
        &mut hub,
        session,
        &gone,
        Method::DebugWriteMemory,
        write_word(),
    );
    assert_eq!(hub.leases.owner(session), None);
    hub.acquire_control(session, &owner).unwrap();
    assert_refused_closed(
        &mut hub,
        session,
        &gone,
        Method::DebugReadMemory,
        read_word(),
    );
    hub.release_control(session, &owner).unwrap();
    let from = sent_count(&hub);
    test_driver::execute_command(
        &mut hub,
        session,
        &live,
        Method::DebugWriteMemory,
        write_word(),
    )
    .unwrap();
    assert_eq!(sent_since(&hub, from), [write_word()]);
}

// Disconnected connection gets no read position and observes nothing
#[test]
fn a_closed_connection_cannot_subscribe() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let gone = ConnectionCredential::issue();
    let live = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    hub.disconnect(gone.connection_id()).unwrap();
    let next = hub.next_subscription;
    assert!(matches!(
        hub.subscribe_open(&gone),
        Err(SessionError::ConnectionClosed)
    ));
    assert_eq!(hub.next_subscription, next);
    assert!(!hub.read_positions.contains_key(&gone.connection_id()));
    let observers = &hub.runtime(session).unwrap().observers;
    assert!(!observers.contains(&gone.connection_id()));
    assert!(hub.subscribe_open(&live).is_ok());
    assert!(hub.read_positions.contains_key(&live.connection_id()));
    let observers = &hub.runtime(session).unwrap().observers;
    assert!(observers.contains(&live.connection_id()));
}

// Disconnected connection adds no RTT subscriber, key or poll
#[test]
fn a_closed_connection_cannot_subscribe_to_rtt() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let gone = ConnectionCredential::issue();
    let live = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    hub.disconnect(gone.connection_id()).unwrap();
    let from = sent_count(&hub);
    assert!(matches!(
        hub.rtt_subscribe(session, gone.connection_id(), 0, RttScan::Ram),
        Err(SessionError::ConnectionClosed)
    ));
    let rtt = &hub.runtime(session).unwrap().rtt;
    assert!(!rtt.is_subscriber(0, gone.connection_id()));
    assert!(!rtt.is_attaching(0, gone.connection_id()));
    assert!(!hub.rtt_subscribed(session));
    tick(&mut hub, session);
    assert_eq!(sent_since(&hub, from), [WorkerCommand::Status]);
    subscribe_ram(&mut hub, session, &live, 0);
    assert!(hub.rtt_subscribed(session));
}

// Closed mark set by disconnect, ended by connection_done only
#[test]
fn a_closed_mark_lasts_until_connection_done() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let gone = ConnectionCredential::issue();
    hub.disconnect(gone.connection_id()).unwrap();
    assert_eq!(hub.closed_connections(), 1);
    hub.connection_done(gone.connection_id());
    assert_eq!(hub.closed_connections(), 0);
    hub.connection_done(gone.connection_id());
    assert_eq!(hub.closed_connections(), 0);
}

// Controller command waiting on a status, its connection then closes
// Retry after the status is refused, wait count cleared, nothing gained
#[test]
fn a_waiting_command_whose_connection_closes_is_refused_at_its_retry() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.wait_deadlines.status = WAITED_STATUS;
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let issued = issued_operations(&hub);
    let from = sent_count(&hub);
    let status = hub
        .begin_status(session, &owner)
        .unwrap()
        .expect("slot free for the holder status");
    let held = std::sync::Mutex::new(hub);
    let started = std::time::Instant::now();
    let result = std::thread::scope(|scope| {
        let sent = scope.spawn(|| {
            let write = write_word();
            test_driver::execute_command(&held, session, &owner, Method::DebugWriteMemory, write)
        });
        while held.lock().unwrap().commands_waiting(session).unwrap() == 0 {
            assert!(started.elapsed() < WAITED_HOLD, "command never waited");
            std::thread::sleep(Duration::from_millis(1));
        }
        held.lock()
            .unwrap()
            .disconnect(owner.connection_id())
            .unwrap();
        held.lock()
            .unwrap()
            .finish_status(session, &status, Ok(None))
            .unwrap();
        sent.join().unwrap()
    });
    let mut hub = held.into_inner().unwrap();
    assert_eq!(result.err(), Some(SessionError::ConnectionClosed));
    assert_eq!(hub.commands_waiting(session), Ok(0));
    assert_eq!(issued_operations(&hub), issued);
    assert!(sent_since(&hub, from).is_empty());
    assert_eq!(hub.queued_len(session), Ok(0));
    assert_eq!(hub.leases.hold(session), None);
}

// opi-hub whose catalog found user file failures (lower-cased keys)
fn user_file_hub(
    refusals: &[(&str, UserFileRefusal)],
) -> TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory> {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let map = refusals
        .iter()
        .map(|(name, refusal)| ((*name).to_owned(), refusal.clone()))
        .collect();
    let inner = std::mem::replace(&mut *hub, SessionHub::new());
    *hub = inner.with_user_file_refusals(map);
    hub
}

fn user_file_refusal(checks: &[opi_protocol::UserFileCheck]) -> UserFileRefusal {
    UserFileRefusal {
        checks: checks.to_vec(),
        detail: "target STM32F072RB in stm32f072rb.yaml: what failed.".into(),
        path: "stm32f072rb.yaml".into(),
    }
}

fn acceptance(
    target: &str,
    checks: &[opi_protocol::UserFileCheck],
) -> opi_protocol::UserFileAcceptance {
    opi_protocol::UserFileAcceptance {
        target: target.into(),
        checks: checks.to_vec(),
    }
}

// Program or erase of current target, token and acceptance as given
fn accepted(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    id: SessionId,
    owner: &ConnectionCredential,
    command: WorkerCommand,
    token: Option<&EraseToken>,
    acceptance: Option<&opi_protocol::UserFileAcceptance>,
) -> Result<(u64, WorkerReply), SessionError> {
    let kind = if matches!(command, WorkerCommand::FlashErase { .. }) {
        Method::FlashErase
    } else {
        Method::FlashProgram
    };
    test_driver::execute_accepted(&mut *hub, id, owner, kind, command, token, acceptance)
}

// User file failure refuses program and erase until a request names
// target and check, erase token still needed, one acceptance per request
#[test]
fn a_failing_user_file_refuses_program_and_erase_until_accepted() {
    use opi_protocol::UserFileCheck::{AlgorithmOutsideRam, RegionsOverlap};
    let owner = ConnectionCredential::issue();
    let refusal = user_file_refusal(&[AlgorithmOutsideRam]);
    let mut hub = user_file_hub(&[("stm32f072rb", refusal.clone())]);
    let _recording = recording(&mut hub);
    let id = mutation_session(&mut hub, &owner, Some(selected_target()));
    let matching = erase_token("STM32F072RB", FlashRegion::Main);
    let wrong = erase_token("STM32F030C8", FlashRegion::Main);
    let refused = Err(SessionError::UserFileCheckFailed(Box::new(refusal)));
    let accept = acceptance("STM32F072RB", &[AlgorithmOutsideRam]);
    let not_matching = [
        None,
        Some(acceptance("STM32F030C8", &[AlgorithmOutsideRam])),
        Some(acceptance("stm32f072rb", &[AlgorithmOutsideRam])),
        Some(acceptance("STM32F072RB", &[RegionsOverlap])),
        Some(acceptance("STM32F072RB", &[])),
    ];
    for acceptance in &not_matching {
        let acceptance = acceptance.as_ref();
        assert_eq!(
            accepted(&mut hub, id, &owner, program_command(), None, acceptance),
            refused,
            "program {acceptance:?}"
        );
        for token in [Some(&matching), Some(&wrong), None] {
            assert_eq!(
                accepted(&mut hub, id, &owner, main_erase(), token, acceptance),
                refused,
                "erase {token:?} {acceptance:?}"
            );
        }
    }
    assert_eq!(issued_operations(&hub), 0);
    assert_eq!(hub.queued_len(id).unwrap(), 0);
    // Accepted: program runs, erase still needs its token
    assert!(accepted(&mut hub, id, &owner, program_command(), None, Some(&accept)).is_ok());
    assert_eq!(issued_operations(&hub), 1);
    for token in [None, Some(&wrong)] {
        assert_eq!(
            accepted(&mut hub, id, &owner, main_erase(), token, Some(&accept)),
            Err(SessionError::MutationRefused(
                MutationRefusal::EraseTokenMismatch
            )),
            "{token:?}"
        );
    }
    assert!(
        accepted(
            &mut hub,
            id,
            &owner,
            main_erase(),
            Some(&matching),
            Some(&accept)
        )
        .is_ok()
    );
    assert_eq!(issued_operations(&hub), 2);
    // Next request without acceptance is refused again
    assert_eq!(
        accepted(&mut hub, id, &owner, program_command(), None, None),
        refused
    );
    assert_eq!(
        accepted(&mut hub, id, &owner, main_erase(), Some(&matching), None),
        refused
    );
    assert_eq!(issued_operations(&hub), 2);
}

// No target and inexact identity are named before the user file check
#[test]
fn no_target_or_an_inexact_identity_is_named_before_a_user_file_failure() {
    use opi_protocol::UserFileCheck::AlgorithmOutsideRam;
    let owner = ConnectionCredential::issue();
    let accept = acceptance("STM32F072RB", &[AlgorithmOutsideRam]);
    for (target, cause) in [
        (None, MutationRefusal::NoTarget),
        (
            Some(with_confidence(Some(IdentityConfidence::Unknown(
                "ambiguous".into(),
            )))),
            MutationRefusal::IdentityNotExact,
        ),
    ] {
        for acceptance in [None, Some(&accept)] {
            let mut hub =
                user_file_hub(&[("stm32f072rb", user_file_refusal(&[AlgorithmOutsideRam]))]);
            let id = mutation_session(&mut hub, &owner, target.clone());
            assert_eq!(
                accepted(&mut hub, id, &owner, program_command(), None, acceptance),
                Err(SessionError::MutationRefused(cause)),
                "{cause:?} {acceptance:?}"
            );
            let token = erase_token("STM32F072RB", FlashRegion::Main);
            assert_eq!(
                accepted(&mut hub, id, &owner, main_erase(), Some(&token), acceptance),
                Err(SessionError::MutationRefused(cause)),
                "{cause:?} {acceptance:?}"
            );
        }
    }
}

// Two failing checks: refusal lists both in check order, an acceptance
// passes only naming both (in any order, more names allowed)
#[test]
fn a_target_failing_two_checks_passes_only_an_acceptance_naming_both() {
    use opi_protocol::UserFileCheck::{AlgorithmOutsideRam, RegionsOverlap, SectorsDoNotTile};
    let owner = ConnectionCredential::issue();
    let refusal = user_file_refusal(&[AlgorithmOutsideRam, SectorsDoNotTile]);
    let mut hub = user_file_hub(&[("stm32f072rb", refusal.clone())]);
    let _recording = recording(&mut hub);
    let id = mutation_session(&mut hub, &owner, Some(selected_target()));
    for one in [AlgorithmOutsideRam, SectorsDoNotTile] {
        assert_eq!(
            accepted(
                &mut hub,
                id,
                &owner,
                program_command(),
                None,
                Some(&acceptance("STM32F072RB", &[one, RegionsOverlap]))
            ),
            Err(SessionError::UserFileCheckFailed(Box::new(refusal.clone()))),
            "{one:?}"
        );
    }
    assert_eq!(issued_operations(&hub), 0);
    for checks in [
        vec![SectorsDoNotTile, AlgorithmOutsideRam],
        vec![AlgorithmOutsideRam, RegionsOverlap, SectorsDoNotTile],
    ] {
        assert!(
            accepted(
                &mut hub,
                id,
                &owner,
                program_command(),
                None,
                Some(&acceptance("STM32F072RB", &checks))
            )
            .is_ok(),
            "{checks:?}"
        );
    }
    assert_eq!(issued_operations(&hub), 2);
}

// Verify of a raw image at the flash start
fn verify_command() -> WorkerCommand {
    WorkerCommand::FlashVerify {
        image_path: "image.bin".into(),
        format: opi_protocol::ImageFormat::Raw,
        base_address: Some(0x0800_0000),
        skip_sections: Vec::new(),
    }
}

// Program or verify sent with an acceptance, no erase token
fn program_or_verify(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    id: SessionId,
    owner: &ConnectionCredential,
    method: Method,
    acceptance: Option<&opi_protocol::UserFileAcceptance>,
) -> Result<(u64, WorkerReply), SessionError> {
    let command = if method == Method::FlashVerify {
        verify_command()
    } else {
        program_command()
    };
    test_driver::execute_accepted(&mut *hub, id, owner, method, command, None, acceptance)
}

// Verify gets program's target check: the same refusal for no target,
// an unsettled identity and a failing user file, and an acceptance
// naming the failing check lets it through
#[test]
fn a_verify_is_refused_and_accepted_as_a_program_is() {
    use opi_protocol::UserFileCheck::AlgorithmOutsideRam;
    let owner = ConnectionCredential::issue();
    for target in [
        None,
        Some(with_confidence(None)),
        Some(with_confidence(Some(IdentityConfidence::Unknown(
            "ambiguous".into(),
        )))),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let _recording = recording(&mut hub);
        let id = mutation_session(&mut hub, &owner, target.clone());
        let program = program_or_verify(&mut hub, id, &owner, Method::FlashProgram, None);
        assert!(
            matches!(program, Err(SessionError::MutationRefused(_))),
            "{target:?} {program:?}"
        );
        let verify = program_or_verify(&mut hub, id, &owner, Method::FlashVerify, None);
        assert_eq!(verify, program, "{target:?}");
        assert_eq!(issued_operations(&hub), 0, "{target:?}");
    }
    let refusal = user_file_refusal(&[AlgorithmOutsideRam]);
    let mut hub = user_file_hub(&[("stm32f072rb", refusal.clone())]);
    let _recording = recording(&mut hub);
    let id = mutation_session(&mut hub, &owner, Some(selected_target()));
    let refused = Err(SessionError::UserFileCheckFailed(Box::new(refusal)));
    for method in [Method::FlashProgram, Method::FlashVerify] {
        assert_eq!(
            program_or_verify(&mut hub, id, &owner, method, None),
            refused,
            "{method:?}"
        );
    }
    assert_eq!(issued_operations(&hub), 0);
    let accept = acceptance("STM32F072RB", &[AlgorithmOutsideRam]);
    let verified = program_or_verify(&mut hub, id, &owner, Method::FlashVerify, Some(&accept));
    assert!(verified.is_ok(), "{verified:?}");
    assert_eq!(issued_operations(&hub), 1);
}

// Target with no user file failure ignores a stray acceptance
#[test]
fn a_target_without_a_user_file_failure_ignores_a_stray_acceptance() {
    use opi_protocol::UserFileCheck::RegionsOverlap;
    let owner = ConnectionCredential::issue();
    let stray = acceptance("STM32F072RB", &[RegionsOverlap]);
    let matching = erase_token("STM32F072RB", FlashRegion::Main);
    let other = [("opi-user-bad", user_file_refusal(&[RegionsOverlap]))];
    for refusals in [&other[..], &[]] {
        let mut hub = user_file_hub(refusals);
        let _recording = recording(&mut hub);
        let id = mutation_session(&mut hub, &owner, Some(selected_target()));
        for acceptance in [None, Some(&stray)] {
            assert!(
                accepted(&mut hub, id, &owner, program_command(), None, acceptance).is_ok(),
                "{acceptance:?}"
            );
            assert_eq!(
                accepted(&mut hub, id, &owner, main_erase(), None, acceptance),
                Err(SessionError::MutationRefused(
                    MutationRefusal::EraseTokenMismatch
                )),
                "{acceptance:?}"
            );
            assert!(
                accepted(
                    &mut hub,
                    id,
                    &owner,
                    main_erase(),
                    Some(&matching),
                    acceptance
                )
                .is_ok(),
                "{acceptance:?}"
            );
        }
        assert_eq!(issued_operations(&hub), 4);
    }
}

// Withheld door of the probe fixed port (another account holds it)
fn withheld_door() -> opi_protocol::GdbDoorWithheld {
    opi_protocol::GdbDoorWithheld {
        port: 3333,
        holder: Some("other-user".into()),
    }
}

// Loss clears a withheld door with the endpoint (rebuild binds anew)
#[test]
fn a_loss_clears_a_withheld_door_with_the_endpoint() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    hub.withhold_gdb_door(session, withheld_door());
    assert_eq!(
        status_of_session(&hub, session).gdb_door_withheld,
        Some(withheld_door())
    );
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(hub.gdb_door_withheld(session), None);
    assert_eq!(status_of_session(&hub, session).gdb_door_withheld, None);
}

// Door that opens clears the withheld one
#[test]
fn an_opened_door_clears_the_withheld_one() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = test_driver::attach(&mut hub, "a", &owner).unwrap();
    hub.withhold_gdb_door(session, withheld_door());
    hub.open_gdb_door(session, gdb_address(50004), false);
    let status = status_of_session(&hub, session);
    assert_eq!(status.gdb_address, Some(gdb_address(50004)));
    assert_eq!(status.gdb_door_withheld, None);
}

// System-port door opens only for a withheld session
#[test]
fn a_withheld_door_opens_only_while_withheld() {
    let mut hub = test_hub(vec![probe("a", Some("A")), probe("b", None)]);
    let owner = ConnectionCredential::issue();
    let (open, door) = session_with_gdb_door(&mut hub, &owner);
    assert_eq!(hub.open_withheld_gdb_door(open, gdb_address(50005)), None);
    assert_eq!(hub.gdb_endpoint(open), Some(door));
    let unknown = SessionId::from_be_bytes(0_u128.to_be_bytes());
    assert_eq!(
        hub.open_withheld_gdb_door(unknown, gdb_address(50005)),
        None
    );
    let withheld = test_driver::attach(&mut hub, "b", &owner).unwrap();
    hub.withhold_gdb_door(withheld, withheld_door());
    let id = hub
        .open_withheld_gdb_door(withheld, gdb_address(50006))
        .expect("no door opened");
    let endpoint = hub.gdb_endpoint(withheld).unwrap();
    assert_eq!(endpoint.id, id);
    assert!(endpoint.port_fallback);
    assert_eq!(hub.gdb_door_withheld(withheld), None);
}

// Clock a scripted session attach reports in the clock cases
const SESSION_KHZ: u32 = 10;
// Clock of the rebuild attach in the rebuild case
const REBUILT_KHZ: u32 = 400;
// Scan clock: both regions pass the 60 s floor, one region does not
const SCAN_KHZ: u32 = 100;
// Two RAM regions of 200000 bytes (100 s at 100 kHz together, 50 s each)
const TWO_REGIONS: [(u64, u64); 2] = [(0x2000_0000, 0x2003_0D40), (0x2400_0000, 0x2403_0D40)];

// Session on a scripted worker reporting the given clock, and its owner
fn session_at_clock(
    speed_khz: u32,
) -> (
    TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    ConnectionCredential,
    SessionId,
) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_speed_khz(Some(speed_khz));
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    (hub, owner, session)
}

// Scripted worker reports its description clock on a no-ask attach
#[test]
fn the_in_process_scripted_worker_reports_its_description_clock() {
    let (hub, _, session) = session_at_clock(SESSION_KHZ);
    assert_eq!(
        status_of_session(&hub, session).speed_khz,
        Some(SESSION_KHZ)
    );
}

// Observer read waits the session read class, not the hub-wide 16 s
#[test]
fn an_observer_read_waits_the_sessions_scaled_read_deadline() {
    let (hub, _, session) = session_at_clock(SESSION_KHZ);
    let base = opi_protocol::CommandDeadlines::FROZEN;
    let waited = hub.session_read_deadline(session).unwrap();
    assert_ne!(waited, base.memory);
    assert_eq!(waited, base.at_clock(Some(SESSION_KHZ)).memory);
}

// Write behind an observer read waits the session read class at its
// clock, not the hub-wide read wait, and goes once the read ends
#[test]
fn a_write_behind_an_observer_read_waits_the_sessions_scaled_read_deadline() {
    // Hub-wide read wait, far below the session read class at its clock
    const HUB_READ_WAIT: Duration = Duration::from_millis(50);
    // Observer read held past the hub-wide wait
    const READ_HELD: Duration = Duration::from_millis(300);
    // Far below the session read class: a write still waiting fails here
    const ROW_BOUND: Duration = Duration::from_secs(10);
    let (mut hub, owner, session) = session_at_clock(SESSION_KHZ);
    hub.wait_deadlines.read = HUB_READ_WAIT;
    assert!(hub.session_read_deadline(session).unwrap() > ROW_BOUND);
    let observer = ConnectionCredential::issue();
    let read = WorkerCommand::ReadMemory {
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    };
    let reading = hub
        .begin_command(session, &observer, Method::DebugReadMemory, &read)
        .unwrap();
    let hub: Shared = Arc::new(std::sync::Mutex::new(hub));
    let (done, outcome) = std::sync::mpsc::channel();
    let shared = Arc::clone(&hub);
    std::thread::spawn(move || {
        let halt = WorkerCommand::Halt { timeout_ms: 100 };
        let halted =
            test_driver::execute_command(&*shared, session, &owner, Method::DebugHalt, halt);
        let _ = done.send(halted.map(|(id, _)| id));
    });
    std::thread::sleep(READ_HELD);
    hub.lock()
        .unwrap()
        .complete_command(session, reading, CommandOutcome::Succeeded(None))
        .unwrap();
    let halted = outcome
        .recv_timeout(ROW_BOUND)
        .expect("write still waiting long after the read ended");
    assert!(halted.is_ok(), "{halted:?}");
}

// Rebuild attach sets the clock it reports (facts, status, budgets)
#[test]
fn a_rebuild_attach_sets_the_clock_it_reports() {
    let (mut hub, _, session) = session_at_clock(SESSION_KHZ);
    let first = status_of_session(&hub, session);
    assert_eq!(first.speed_khz, Some(SESSION_KHZ));
    hub.workers.script().set_speed_khz(Some(REBUILT_KHZ));
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    let rebuilt = status_of_session(&hub, session);
    assert_eq!(rebuilt.state, SessionState::Connected);
    assert_eq!(rebuilt.speed_khz, Some(REBUILT_KHZ));
    let clock = opi_protocol::TransferClock {
        speed_khz: Some(REBUILT_KHZ),
        scan_bytes: 0,
    };
    let budgets = HubBounds::FROZEN.at_clock(clock).budgets();
    assert_ne!(rebuilt.call_budgets, first.call_budgets);
    assert_eq!(rebuilt.call_budgets, Some(budgets));
}

// Subscribe at a reported clock yields until its scaled scan edge,
// its status budgets carry that scan
#[test]
fn a_subscribe_at_a_reported_clock_yields_until_its_scaled_scan_edge() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_speed_khz(Some(SCAN_KHZ));
    let owner = ConnectionCredential::issue();
    let ram = super::scripted::ScriptedRam {
        regions: regions(&TWO_REGIONS),
        blocks: Vec::new(),
        read_per_byte: READ_PER_BYTE,
    };
    let session = ram_session(&mut hub, &owner, ram);
    let leader = owner.connection_id();
    hub.rtt_subscribe(session, leader, 0, RttScan::Ram).unwrap();
    let now = Instant::now();
    let tried = hub.rtt_next_attach(session, None, leader, 0, now).unwrap();
    let scan_bytes = regions(&TWO_REGIONS)
        .iter()
        .map(|region| region.bytes())
        .sum();
    let budget = HubBounds::rtt_scan_budget_at(Some(SCAN_KHZ), scan_bytes);
    assert!(
        budget > HubBounds::rtt_scan_budget() + PAST_EDGE,
        "{budget:?}"
    );
    let past_floor = now + HubBounds::rtt_scan_budget() + PAST_EDGE;
    let next = hub.rtt_next_attach(session, Some(tried.generation), leader, 0, past_floor);
    assert!(next.unwrap().before_edge);
    let past_scaled = now + budget + PAST_EDGE;
    let last = hub.rtt_next_attach(session, Some(tried.generation), leader, 0, past_scaled);
    assert!(!last.unwrap().before_edge);
    let clock = opi_protocol::TransferClock {
        speed_khz: Some(SCAN_KHZ),
        scan_bytes,
    };
    let budgets = HubBounds::FROZEN.at_clock(clock).budgets();
    let without_ram = opi_protocol::TransferClock {
        scan_bytes: 0,
        ..clock
    };
    assert_ne!(budgets, HubBounds::FROZEN.at_clock(without_ram).budgets());
    assert_eq!(status_of_session(&hub, session).call_budgets, Some(budgets));
}

// In-process worker: refused before a load, frames after it, a rebuilt
// worker has nothing loaded (any readable file loads there)
#[test]
fn a_rebuilt_worker_answers_a_stack_trace_with_no_debug_info() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let trace = |hub: &mut TestHub<_, _>, max_frames| {
        test_driver::execute_command(
            hub,
            session,
            &owner,
            Method::DebugStackTrace,
            WorkerCommand::StackTrace { max_frames },
        )
    };
    let refused = |answer: Result<(u64, WorkerReply), SessionError>| {
        format!("{:?}", answer.expect_err("nothing is loaded"))
    };
    assert!(refused(trace(&mut hub, 64)).contains("NoDebugInfo"));
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugLoadDebugInfo,
        WorkerCommand::LoadDebugInfo {
            elf_path: concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml").into(),
        },
    )
    .unwrap();
    for (max_frames, cut) in [(64, false), (1, true)] {
        let (_, reply) = trace(&mut hub, max_frames).unwrap();
        let WorkerReply::StackTrace { frames, truncated } = reply else {
            panic!("{reply:?}")
        };
        assert_eq!((frames.len(), truncated), (1, cut));
    }
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert!(refused(trace(&mut hub, 64)).contains("NoDebugInfo"));
}

// Re-attach tries after a link loss (recovery.reattach_tries)

use super::recovery::REATTACH_RETRY_INTERVAL;

fn attaches_in(commands: &[WorkerCommand]) -> usize {
    commands
        .iter()
        .filter(|command| matches!(command, WorkerCommand::Attach { .. }))
        .count()
}

fn attach_count(hub: &TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>) -> usize {
    attaches_in(&hub.workers.script().commands())
}

fn failing(code: WorkerErrorCode) -> WorkerError {
    WorkerError::Typed {
        code,
        message: "scripted link loss".into(),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

// Session on probe a whose hub tries the re-attach `tries` times
fn session_with_tries(
    tries: u32,
    owner: &ConnectionCredential,
) -> (
    TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    SessionId,
) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.set_reattach_tries(tries);
    let session = attached_session(&mut hub, owner);
    (hub, session)
}

// Poll a recovering session as its poll thread does until it settles
// Returns the time of each poll that sent an attach
fn poll_until_settled(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
) -> Vec<Instant> {
    let deadline =
        Instant::now() + (REATTACH_RETRY_INTERVAL + Duration::from_secs(1)) * MAX_REATTACH_TRIES;
    let mut tries = Vec::new();
    while state_of(hub, session) == SessionState::Recovering {
        assert!(Instant::now() < deadline, "session still recovering");
        std::thread::sleep(Duration::from_millis(20));
        let before = attach_count(hub);
        let mut access = &mut *hub;
        let _ = exchange_poll(&mut access, session);
        if attach_count(hub) > before {
            tries.push(Instant::now());
        }
    }
    tries
}

// One poll once the next try is due (an owed try runs, none else)
fn poll_when_due(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    session: SessionId,
) {
    std::thread::sleep(REATTACH_RETRY_INTERVAL + Duration::from_millis(100));
    let mut access = &mut *hub;
    let _ = exchange_poll(&mut access, session);
}

// No key: one try, as before the key existed; a later poll tries nothing
#[test]
fn without_the_key_a_failed_repeat_detaches_after_one_try() {
    for tries in [None, Some(1)] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        if let Some(tries) = tries {
            hub.set_reattach_tries(tries);
        }
        let owner = ConnectionCredential::issue();
        let session = attached_session(&mut hub, &owner);
        hub.workers
            .script()
            .fail_next_attaches(2, WorkerErrorCode::ProbeFailed);
        let from = sent_count(&hub);
        let starts = hub.workers.starts();
        let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
        assert_eq!(state_of(&hub, session), SessionState::Detached, "{tries:?}");
        assert!(
            matches!(
                hub.detach_reason(session).unwrap(),
                Some(ReattachFailure::WorkerFailed { .. })
            ),
            "{tries:?}"
        );
        poll_when_due(&mut hub, session);
        assert_eq!(attaches_in(&sent_since(&hub, from)), 1, "{tries:?}");
        assert_eq!(hub.workers.starts(), starts + 1, "{tries:?}");
    }
}

// Three tries, two fail: the losing call answers after the first, other
// calls are refused meanwhile, later tries run an interval apart on the
// poll, the session recovers with one recovery and one state change
#[test]
fn a_repeat_that_fails_twice_recovers_on_the_third_try_an_interval_apart() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = session_with_tries(3, &owner);
    let mut subscription = recording(&mut hub);
    hub.workers
        .script()
        .fail_next_attaches(2, WorkerErrorCode::ProbeFailed);
    let from = sent_count(&hub);
    let starts = hub.workers.starts();
    let losing = Instant::now();
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    let answered = Instant::now();
    // The losing call waited for one try only, never for an interval
    assert!(answered - losing < REATTACH_RETRY_INTERVAL);
    assert_eq!(state_of(&hub, session), SessionState::Recovering);
    assert_eq!(attaches_in(&sent_since(&hub, from)), 1);
    let between = sent_count(&hub);
    let refused = test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::DebugReadMemory,
        read_command(),
    );
    assert!(
        matches!(refused, Err(SessionError::TargetRecovering)),
        "{refused:?}"
    );
    assert_eq!(sent_count(&hub), between);
    let tries = poll_until_settled(&mut hub, session);
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(tries.len(), 2);
    // The hub starts the interval before its call returns
    assert!(tries[0] - losing >= REATTACH_RETRY_INTERVAL);
    assert!(tries[1] - tries[0] >= REATTACH_RETRY_INTERVAL);
    let sent = sent_since(&hub, from);
    assert_eq!(attaches_in(&sent), 3);
    assert!(
        sent.iter().all(|command| matches!(
            command,
            WorkerCommand::Attach { .. } | WorkerCommand::Status
        )),
        "{sent:?}"
    );
    assert_eq!(hub.workers.starts(), starts + 3);
    // One recovery event and one state change back for the whole loss
    let events = hub.poll(&mut subscription).unwrap();
    let count =
        |wanted: fn(&SessionEvent) -> bool| events.iter().filter(|event| wanted(event)).count();
    assert_eq!(
        count(|event| matches!(event.kind, SessionEventKind::Recovery { .. })),
        1
    );
    assert_eq!(
        count(|event| matches!(
            stored_status(event),
            Some(status) if status.state == SessionState::Connected
        )),
        1
    );
}

// Every try fails: detached as reattach_failed after exactly the tries,
// inside (tries - 1) x (interval + one scripted rebuild); none after
#[test]
fn a_repeat_that_always_fails_detaches_after_exactly_the_tries() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = session_with_tries(3, &owner);
    hub.workers
        .script()
        .fail_next_attaches(10, WorkerErrorCode::ProbeFailed);
    let from = sent_count(&hub);
    let losing = Instant::now();
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    let tries = poll_until_settled(&mut hub, session);
    let window = losing.elapsed();
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert!(matches!(
        hub.detach_reason(session).unwrap(),
        Some(ReattachFailure::WorkerFailed { .. })
    ));
    assert_eq!(tries.len(), 2);
    assert!(window >= REATTACH_RETRY_INTERVAL * 2, "{window:?}");
    assert!(
        window <= (REATTACH_RETRY_INTERVAL + Duration::from_secs(1)) * 2,
        "{window:?}"
    );
    poll_when_due(&mut hub, session);
    assert_eq!(attaches_in(&sent_since(&hub, from)), 3);
}

// Loss-class attach codes, target_not_detected, target_attach_failed and
// a loss-class status are tried again; any other code ends at once
#[test]
fn only_a_lost_link_or_an_undetected_target_is_tried_again() {
    let owner = ConnectionCredential::issue();
    for code in [
        WorkerErrorCode::ProbeFailed,
        WorkerErrorCode::TargetLost,
        WorkerErrorCode::ProbeDisconnected,
        WorkerErrorCode::TargetNotDetected,
        WorkerErrorCode::TargetAttachFailed,
    ] {
        let (mut hub, session) = session_with_tries(2, &owner);
        hub.workers.script().fail_next_attaches(1, code);
        let from = sent_count(&hub);
        let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
        assert_eq!(
            state_of(&hub, session),
            SessionState::Recovering,
            "{code:?}"
        );
        poll_until_settled(&mut hub, session);
        assert_eq!(state_of(&hub, session), SessionState::Connected, "{code:?}");
        assert_eq!(attaches_in(&sent_since(&hub, from)), 2, "{code:?}");
    }
    for code in [
        WorkerErrorCode::ProbeSelectionRequired,
        WorkerErrorCode::ProbeOpenFailed,
        WorkerErrorCode::ProbeBusy,
        WorkerErrorCode::AccessFault,
        WorkerErrorCode::CoreStateUnknown,
    ] {
        let (mut hub, session) = session_with_tries(3, &owner);
        hub.workers.script().fail_next_attaches(1, code);
        let from = sent_count(&hub);
        let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
        assert_eq!(state_of(&hub, session), SessionState::Detached, "{code:?}");
        poll_when_due(&mut hub, session);
        assert_eq!(attaches_in(&sent_since(&hub, from)), 1, "{code:?}");
    }
    // The replacement's status: a lost link is tried again, others end
    let (mut hub, session) = session_with_tries(2, &owner);
    hub.workers
        .script()
        .set_status(Err(failing(WorkerErrorCode::ProbeFailed)));
    let from = sent_count(&hub);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    assert_eq!(state_of(&hub, session), SessionState::Recovering);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    poll_until_settled(&mut hub, session);
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert_eq!(attaches_in(&sent_since(&hub, from)), 2);
    let (mut hub, session) = session_with_tries(3, &owner);
    hub.workers.script().set_status(Err(WorkerError::Timeout));
    let from = sent_count(&hub);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    poll_when_due(&mut hub, session);
    assert_eq!(attaches_in(&sent_since(&hub, from)), 1);
}

// A replacement that does not start is tried again while tries are left;
// on the last try the session detaches as worker_start_failed
#[test]
fn a_replacement_that_does_not_start_is_tried_again_and_ends_start_failed() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = session_with_tries(3, &owner);
    hub.workers
        .script()
        .fail_next_attaches(1, WorkerErrorCode::ProbeFailed);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    hub.workers.script().set_start_fails(true);
    poll_when_due(&mut hub, session);
    assert_eq!(state_of(&hub, session), SessionState::Recovering);
    hub.workers.script().set_start_fails(false);
    poll_until_settled(&mut hub, session);
    assert_eq!(state_of(&hub, session), SessionState::Connected);

    let (mut hub, session) = session_with_tries(2, &owner);
    hub.workers
        .script()
        .fail_next_attaches(1, WorkerErrorCode::ProbeFailed);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    hub.workers.script().set_start_fails(true);
    poll_until_settled(&mut hub, session);
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert!(matches!(
        hub.detach_reason(session).unwrap(),
        Some(ReattachFailure::WorkerStartFailed { .. })
    ));
}

// Facts mismatch, a probe needing a replug and a spent crash budget end
// after one try (or none) whatever the key says
#[test]
fn final_causes_detach_after_one_try_whatever_the_key_says() {
    let owner = ConnectionCredential::issue();
    for attach in [ScriptedAttach::OtherTarget, ScriptedAttach::OtherFacts] {
        let (mut hub, session) = session_with_tries(3, &owner);
        first_attach_read_four_comparators(&mut hub, session);
        hub.workers.script().set_attach(attach);
        let from = sent_count(&hub);
        let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
        assert_eq!(state_of(&hub, session), SessionState::Detached);
        assert!(!matches!(
            hub.detach_reason(session).unwrap(),
            Some(ReattachFailure::WorkerFailed { .. })
        ));
        poll_when_due(&mut hub, session);
        assert_eq!(attaches_in(&sent_since(&hub, from)), 1);
    }
    // A probe marked for a replug ends the session at its first try
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let marks = crate::worker::ProbeMarks::default();
    let plain = std::mem::replace(&mut *hub, SessionHub::new());
    *hub = plain.with_probe_marks(marks.clone());
    hub.set_reattach_tries(3);
    let session = attached_session(&mut hub, &owner);
    // The kill left the probe wedged and its recovery open failed (the
    // worker driver marks that; the scripted factory does not)
    marks.killed("a", crate::worker::KillPath::Crash);
    marks.opened("a", &Err(WorkerError::Crashed));
    hub.workers
        .script()
        .fail_next_attaches(3, WorkerErrorCode::ProbeFailed);
    let from = sent_count(&hub);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed);
    assert_eq!(state_of(&hub, session), SessionState::Detached);
    assert!(matches!(
        hub.detach_reason(session).unwrap(),
        Some(ReattachFailure::ProbeNeedsReplug { .. })
    ));
    poll_when_due(&mut hub, session);
    assert_eq!(attaches_in(&sent_since(&hub, from)), 1);
    // Crash past the restart budget starts no replacement at all
    let (mut hub, session) = session_with_tries(3, &owner);
    hub.crash_rebuilds = Some(0);
    let starts = hub.workers.starts();
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed);
    assert!(matches!(
        hub.detach_reason(session).unwrap(),
        Some(ReattachFailure::RestartBudgetSpent { .. })
    ));
    poll_when_due(&mut hub, session);
    assert_eq!(hub.workers.starts(), starts);
}

// A loss after a write, a breakpoint set or during a flash: the tries
// send attach and status only, the lost command is never sent again
#[test]
fn the_tries_never_replay_a_write_a_breakpoint_or_a_flash() {
    let owner = ConnectionCredential::issue();
    let write = WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![0x5a],
        access_width: None,
    };
    let breakpoint = WorkerCommand::BreakpointSet {
        address: 0x10,
        kind: BreakpointKind::Hardware,
    };
    for (method, command) in [
        (Method::DebugWriteMemory, write),
        (Method::DebugSetBreakpoint, breakpoint),
        (Method::FlashProgram, program_command()),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.set_reattach_tries(3);
        // Facts with breakpoint units, so the set is taken; every attach
        // reports the same facts
        hub.workers.script().set_attach(ScriptedAttach::OtherFacts);
        let session = attached_session(&mut hub, &owner);
        hub.workers
            .script()
            .fail_next_attaches(2, WorkerErrorCode::ProbeFailed);
        let from = sent_count(&hub);
        if method == Method::FlashProgram {
            // The flash itself is lost and starts the rebuild
            hub.workers.script().set_lose_commands(true);
            let _ =
                test_driver::execute_command(&mut hub, session, &owner, method, command.clone());
            hub.workers.script().set_lose_commands(false);
        } else {
            test_driver::execute_command(&mut hub, session, &owner, method, command.clone())
                .unwrap();
            let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
        }
        poll_until_settled(&mut hub, session);
        assert_eq!(
            state_of(&hub, session),
            SessionState::Connected,
            "{method:?}"
        );
        let sent = sent_since(&hub, from);
        assert_eq!(
            sent.iter().filter(|sent| **sent == command).count(),
            1,
            "{method:?}: {sent:?}"
        );
        assert_eq!(attaches_in(&sent), 3, "{method:?}");
        let first = sent.iter().position(|sent| *sent == command).unwrap();
        assert!(
            sent[first + 1..]
                .iter()
                .all(|later| matches!(later, WorkerCommand::Attach { .. } | WorkerCommand::Status)),
            "{method:?}: {sent:?}"
        );
    }
}

// Under reset, a recovery on the third try: every try attaches hot, the
// halt is the status reply's, the epoch moves, one recovery event
#[test]
fn a_recovery_under_reset_after_three_tries_attaches_hot_on_every_try() {
    let under_reset = under_reset_attach();
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.set_reattach_tries(3);
    let halted = Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::UserHalt),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    });
    hub.workers.script().set_status(halted);
    let session = test_driver::attach_target(&mut hub, "a", &owner, under_reset).unwrap();
    let (_, epoch) = epochs(&hub, session);
    let mut subscription = recording(&mut hub);
    hub.workers
        .script()
        .fail_next_attaches(2, WorkerErrorCode::ProbeFailed);
    let from = sent_count(&hub);
    let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
    let tries = poll_until_settled(&mut hub, session);
    assert_eq!(tries.len(), 2);
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let sent = sent_since(&hub, from);
    assert_eq!(attaches_in(&sent), 3, "{sent:?}");
    assert_eq!(under_reset_asked(&sent), [false; 3], "{sent:?}");
    assert_eq!(
        execution_of_session(&hub, session),
        CoreExecution::Halted {
            stop_reason: StopReason::UserHalt
        }
    );
    assert_eq!(facts_under_reset(&hub, session), Some(true));
    assert!(epochs(&hub, session).1 > epoch);
    let events = hub.poll(&mut subscription).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event.kind, SessionEventKind::Recovery { .. }))
            .count(),
        1
    );
}

// Attach to the scripted STM32F072RB over SWD under reset
fn under_reset_attach() -> WorkerCommand {
    WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(opi_protocol::TargetTransport::Swd),
        under_reset: true,
        speed_khz: None,
        semihosting: false,
        client_running: false,
    }
}

// The under_reset each sent attach asked, in order
fn under_reset_asked(commands: &[WorkerCommand]) -> Vec<bool> {
    commands
        .iter()
        .filter_map(|command| match command {
            WorkerCommand::Attach { under_reset, .. } => Some(*under_reset),
            _ => None,
        })
        .collect()
}

// The under_reset the session reports in its facts
fn facts_under_reset(hub: &SessionHub<ScriptedWorker>, session: SessionId) -> Option<bool> {
    hub.snapshots()
        .into_iter()
        .find(|snapshot| snapshot.session_id == session)
        .unwrap()
        .facts
        .map(|facts| facts.under_reset)
}

// First attach under reset sends the reset; a worker crash, a link loss and
// a lost flash each rebuild with a hot attach, and the session stays
// Connected and keeps reporting under_reset
#[test]
fn a_rebuild_attaches_without_reset_after_a_crash_a_link_loss_or_a_lost_flash() {
    let owner = ConnectionCredential::issue();
    for loss in [HubLoss::WorkerCrashed, HubLoss::TargetLost] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session =
            test_driver::attach_target(&mut hub, "a", &owner, under_reset_attach()).unwrap();
        assert_eq!(
            under_reset_asked(&hub.workers.script().commands()),
            [true],
            "{loss:?}"
        );
        let (starts, from) = (hub.workers.starts(), sent_count(&hub));
        let _ = test_driver::handle_loss(&mut hub, session, loss);
        poll_until_settled(&mut hub, session);
        assert_eq!(hub.workers.starts(), starts + 1, "{loss:?}");
        assert_eq!(state_of(&hub, session), SessionState::Connected, "{loss:?}");
        let sent = sent_since(&hub, from);
        assert_eq!(under_reset_asked(&sent), [false], "{loss:?}: {sent:?}");
        assert_eq!(facts_under_reset(&hub, session), Some(true), "{loss:?}");
    }
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = flash_session_attached_by(&mut hub, &owner, under_reset_attach());
    hub.workers.script().set_lose_commands(true);
    let (starts, from) = (hub.workers.starts(), sent_count(&hub));
    let lost = test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::FlashProgram,
        program_command(),
    );
    assert!(lost.is_err(), "{lost:?}");
    assert_eq!(hub.workers.starts(), starts + 1);
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let sent = sent_since(&hub, from);
    assert_eq!(under_reset_asked(&sent), [false], "{sent:?}");
    assert_eq!(facts_under_reset(&hub, session), Some(true));
}

// After a rebuild of an under-reset session with no lost flash, the core
// state is the status reply's, not the first attach's reset halt
#[test]
fn a_rebuilt_under_reset_session_takes_its_core_state_from_the_status_reply() {
    let owner = ConnectionCredential::issue();
    let breakpoint = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    for (run_state, stop_reason, expected) in [
        (WorkerRunState::Running, None, CoreExecution::Running),
        (
            WorkerRunState::Halted,
            Some(StopReason::Breakpoint),
            breakpoint,
        ),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session =
            test_driver::attach_target(&mut hub, "a", &owner, under_reset_attach()).unwrap();
        hub.workers.script().set_status(Ok(WorkerReply::Status {
            run_state,
            stop_reason,
            reset_seen: false,
            semihosting: None,
            watchpoints: Vec::new(),
        }));
        let _ = test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed);
        poll_until_settled(&mut hub, session);
        assert_eq!(state_of(&hub, session), SessionState::Connected);
        assert_eq!(
            execution_of_session(&hub, session),
            expected,
            "{run_state:?}"
        );
    }
}

// Each later try's start is on the hub log with its own number of the
// tries (D3), one line per try, in order
#[test]
fn each_later_try_logs_its_own_number_of_the_tries() {
    if std::env::var_os(REBUILD_LINE_CHILD).is_some() {
        let owner = ConnectionCredential::issue();
        let (mut hub, session) = session_with_tries(3, &owner);
        hub.workers
            .script()
            .fail_next_attaches(10, WorkerErrorCode::ProbeFailed);
        eprintln!("case tries session {session}");
        let _ = test_driver::handle_loss(&mut hub, session, HubLoss::TargetLost);
        poll_until_settled(&mut hub, session);
        assert_eq!(state_of(&hub, session), SessionState::Detached);
        eprintln!("case tries done");
        return;
    }
    let stderr = crate::test_child::child_stderr(
        "sessions::tests::each_later_try_logs_its_own_number_of_the_tries",
        REBUILD_LINE_CHILD,
        crate::test_child::CHILD_BOUND,
        true,
    );
    let start = stderr.find("case tries session ").expect(&stderr);
    let end = stderr.find("case tries done").expect(&stderr);
    let session = stderr[start..].lines().next().unwrap()["case tries session ".len()..].trim();
    let started: Vec<&str> = stderr[start..end]
        .lines()
        .filter_map(|line| {
            line.find("rebuild: session ")
                .map(|at| line[at..].trim_end())
        })
        .filter(|line| line.ends_with(" of 3"))
        .collect();
    assert_eq!(
        started,
        [
            format!("rebuild: session {session} try 2 of 3"),
            format!("rebuild: session {session} try 3 of 3"),
        ],
        "{stderr}"
    );
}

fn semihosting_attach_command() -> WorkerCommand {
    WorkerCommand::Attach {
        target: Some("STM32F072RB".into()),
        transport: Some(TargetTransport::Swd),
        under_reset: false,
        speed_khz: None,
        semihosting: true,
        client_running: false,
    }
}

// Session on probe a whose attach asked for semihosting
fn semihosting_session(
    hub: &mut TestHub<ScriptedDiscoverySource, ScriptedWorkerFactory>,
    owner: &ConnectionCredential,
) -> SessionId {
    let reservation = test_driver::reserve_probe(&mut *hub, "a").unwrap();
    let record = discovered(hub, reservation.selector());
    let worker = test_driver::start_reserved_worker(&mut *hub, &reservation, &record).unwrap();
    let reply = worker.execute(semihosting_attach_command()).unwrap();
    let facts = SessionFacts::from_attached(&semihosting_attach_command(), &reply);
    let attachment = Attachment {
        command: Some(semihosting_attach_command()),
        ..attachment(facts)
    };
    hub.install_reserved(reservation, record, attachment, worker, owner, true)
        .unwrap()
}

fn semihosting_report(
    pieces: &[(SemihostingStream, &[u8])],
    unsupported: u32,
    exit: Option<SemihostingExit>,
) -> SemihostingReport {
    SemihostingReport {
        pieces: pieces
            .iter()
            .map(|(stream, bytes)| SemihostingPiece {
                stream: *stream,
                bytes: bytes.to_vec(),
            })
            .collect(),
        calls: 1,
        unsupported,
        exit,
    }
}

fn error_exit() -> SemihostingExit {
    SemihostingExit {
        success: false,
        reason: Some(0x20026),
        exit_status: Some(3),
        subcode: None,
    }
}

fn success_exit() -> SemihostingExit {
    SemihostingExit {
        success: true,
        reason: None,
        exit_status: None,
        subcode: None,
    }
}

// Exit belongs to the current run: whatever runs or resets the core
// clears it, other commands keep it, text and count stay
#[test]
fn a_semihosting_exit_lasts_until_a_command_runs_or_resets_the_core() {
    let halt = WorkerCommand::Halt { timeout_ms: 100 };
    let write = WorkerCommand::WriteMemory {
        address: 0x2000_0000,
        data: vec![1],
        access_width: None,
    };
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    for (method, command, keeps) in [
        (Method::DebugRun, WorkerCommand::Run, false),
        (Method::DebugStep, WorkerCommand::Step, false),
        (Method::DebugReset, WorkerCommand::Reset, false),
        (
            Method::DebugReset,
            WorkerCommand::ResetHalt { timeout_ms: 100 },
            false,
        ),
        (Method::FlashProgram, program_command(), false),
        (Method::FlashErase, main_erase(), false),
        (Method::DebugHalt, halt, true),
        (Method::DebugReadMemory, read_command(), true),
        (Method::DebugWriteMemory, write, true),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = semihosting_session(&mut hub, &owner);
        let text: &[u8] = b"done\n";
        hub.push_semihosting(
            session,
            &semihosting_report(
                &[(SemihostingStream::Stdout, text)],
                2,
                Some(success_exit()),
            ),
        );
        let (_, _, exit) = hub.semihosting_feed(session).unwrap().unwrap();
        assert_eq!(exit, Some(success_exit()), "{command:?}");
        let name = format!("{command:?}");
        let token = (method == Method::FlashErase).then_some(&token);
        test_driver::execute_authorized(&mut hub, session, &owner, method, command, token).unwrap();
        let (feed, unsupported, exit) = hub.semihosting_feed(session).unwrap().unwrap();
        assert_eq!(exit, keeps.then(success_exit), "{name}");
        assert_eq!(unsupported, 2, "{name}");
        assert_eq!(
            feed.with_ring(|ring| ring.window(0, 100).bytes),
            text,
            "{name}"
        );
        // Exit of the next run is the one reported
        hub.push_semihosting(session, &semihosting_report(&[], 1, Some(error_exit())));
        let (_, unsupported, exit) = hub.semihosting_feed(session).unwrap().unwrap();
        assert_eq!((unsupported, exit), (3, Some(error_exit())), "{name}");
    }
}

// Status of the run that finds the exit keeps it (text, count, exit)
#[test]
fn a_status_report_reaches_the_feed_with_its_exit() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = semihosting_session(&mut hub, &owner);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::SemihostingExit),
        reset_seen: false,
        semihosting: Some(semihosting_report(
            &[(SemihostingStream::Stderr, b"bad\n")],
            1,
            Some(error_exit()),
        )),
        watchpoints: Vec::new(),
    }));
    test_driver::poll_tick(&mut hub, session).unwrap();
    let (feed, unsupported, exit) = hub.semihosting_feed(session).unwrap().unwrap();
    assert_eq!((unsupported, exit), (1, Some(error_exit())));
    assert_eq!(feed.with_ring(|ring| ring.window(0, 100).bytes), b"bad\n");
    assert_eq!(
        execution_now(&hub, session),
        CoreExecution::Halted {
            stop_reason: StopReason::SemihostingExit
        }
    );
    assert!(hub.take_repoll(session));
    assert!(!hub.take_repoll(session));
}

// Reset the hub did not start clears the exit, one made after it stays
#[test]
fn an_outside_reset_clears_the_exit_before_its_own_report_counts() {
    for fresh in [None, Some(error_exit())] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = semihosting_session(&mut hub, &owner);
        let piece: &[(SemihostingStream, &[u8])] = &[(SemihostingStream::Stdout, b"old")];
        let old = semihosting_report(piece, 1, Some(success_exit()));
        hub.push_semihosting(session, &old);
        hub.workers.script().set_status(Ok(WorkerReply::Status {
            run_state: WorkerRunState::Halted,
            stop_reason: None,
            reset_seen: true,
            semihosting: Some(semihosting_report(&[], 0, fresh)),
            watchpoints: Vec::new(),
        }));
        test_driver::poll_tick(&mut hub, session).unwrap();
        let (feed, unsupported, exit) = hub.semihosting_feed(session).unwrap().unwrap();
        assert_eq!((unsupported, exit), (1, fresh));
        assert_eq!(feed.with_ring(|ring| ring.window(0, 100).bytes), b"old");
    }
}

// Session whose attach did not ask has no feed
#[test]
fn a_session_without_semihosting_has_no_feed() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    assert!(hub.semihosting_feed(session).unwrap().is_none());
    assert!(!hub.take_repoll(session));
}

// Rebuilt session repeats its attach with the option and keeps its text
#[test]
fn a_rebuilt_session_keeps_semihosting_and_its_text() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = semihosting_session(&mut hub, &owner);
    hub.push_semihosting(
        session,
        &semihosting_report(&[(SemihostingStream::Stdout, b"kept")], 1, None),
    );
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let attaches: Vec<bool> = hub
        .workers
        .script()
        .commands()
        .iter()
        .filter_map(|command| match command {
            WorkerCommand::Attach { semihosting, .. } => Some(*semihosting),
            _ => None,
        })
        .collect();
    assert_eq!(attaches, [true, true]);
    let (feed, unsupported, _) = hub.semihosting_feed(session).unwrap().unwrap();
    assert_eq!(unsupported, 1);
    assert_eq!(feed.with_ring(|ring| ring.window(0, 100).bytes), b"kept");
}

const ON_EXIT: CoreExecution = CoreExecution::Halted {
    stop_reason: StopReason::SemihostingExit,
};

// Semihosting session halted on an exit the hub told
fn session_on_an_exit(hub: &mut Scripted, owner: &ConnectionCredential) -> SessionId {
    let session = semihosting_session(hub, owner);
    hub.push_semihosting(session, &semihosting_report(&[], 0, Some(error_exit())));
    hub.runtime_mut(session).unwrap().execution = ON_EXIT;
    session
}

fn told_exit(hub: &Scripted, session: SessionId) -> Option<SemihostingExit> {
    let (_, _, exit) = hub.semihosting_feed(session).unwrap().unwrap();
    exit
}

fn halted_with(stop_reason: StopReason, semihosting: Option<SemihostingReport>) -> WorkerReply {
    WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(stop_reason),
        reset_seen: false,
        semihosting,
        watchpoints: Vec::new(),
    }
}

// Flash that never started left the core on its exit, a finished one did
// not, a reset clears the exit even when it is refused
#[test]
fn a_refused_or_cancelled_flash_keeps_the_exit() {
    let range = WorkerCommand::FlashEraseRange {
        address: 0x0800_0000,
        length: 0x800,
    };
    let refused = || CommandOutcome::Refused(WorkerError::Expired);
    let cancelled = || CommandOutcome::Cancelled(None);
    let finished = || CommandOutcome::Succeeded(None);
    // Finished, then its run reset failed
    let failed = || {
        let error = super::runtime::CodedError {
            code: -32000,
            data: opi_protocol::RpcErrorData::default(),
        };
        CommandOutcome::FinishedWithError(None, Box::new(error))
    };
    let grant = MutationGrant {
        erase_token: Some(erase_token("STM32F072RB", FlashRegion::Main)),
        acceptance: None,
    };
    for (method, command, keeps) in [
        (Method::FlashProgram, program_command(), true),
        (Method::FlashErase, main_erase(), true),
        (Method::FlashErase, range, true),
        (Method::DebugReset, WorkerCommand::Reset, false),
    ] {
        for (outcome, kept) in [
            (refused(), keeps),
            (cancelled(), keeps),
            (finished(), false),
            (failed(), false),
        ] {
            let row = format!("{command:?} {outcome:?}");
            let mut hub = test_hub(vec![probe("a", Some("A"))]);
            let owner = ConnectionCredential::issue();
            let session = session_on_an_exit(&mut hub, &owner);
            let pending = hub
                .begin_authorized_command(session, &owner, method, &command, Some(&grant), None)
                .unwrap();
            hub.complete_command(session, pending, outcome).unwrap();
            assert_eq!(told_exit(&hub, session), kept.then(error_exit), "{row}");
        }
    }
}

// A verify that kept the target left the core on its exit, one that ran
// code did not
#[test]
fn a_verify_keeps_the_exit_unless_it_ran_code() {
    use opi_protocol::VerifyEffect;
    for (effect, kept) in [
        (VerifyEffect::None, true),
        (VerifyEffect::Algorithm, false),
        (VerifyEffect::HostSequence, false),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = session_on_an_exit(&mut hub, &owner);
        let script = hub.workers.script();
        script.set_status(Ok(halted_with(StopReason::SemihostingExit, None)));
        script.set_program_reply(WorkerReply::FlashResult {
            bytes_written: 0,
            outcome: opi_protocol::FlashOutcome::Verified,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            reset_halted: false,
            verify_effect: Some(effect),
        });
        let verify = WorkerCommand::FlashVerify {
            image_path: "image.bin".into(),
            format: opi_protocol::ImageFormat::Raw,
            base_address: Some(0x0800_0000),
            skip_sections: Vec::new(),
        };
        test_driver::execute_command(&mut hub, session, &owner, Method::FlashVerify, verify)
            .unwrap();
        let exit = kept.then(error_exit);
        assert_eq!(told_exit(&hub, session), exit, "{effect:?}");
    }
}

// Exit in a halt reply is told with that halt, no status is read for it
#[test]
fn a_halt_reply_brings_its_exit_without_a_status() {
    for exit in [Some(success_exit()), None] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = semihosting_session(&mut hub, &owner);
        hub.runtime_mut(session).unwrap().execution = CoreExecution::Running;
        let halt = WorkerCommand::Halt { timeout_ms: 100 };
        let from = sent_count(&hub);
        let mut pending = hub
            .begin_command(session, &owner, Method::DebugHalt, &halt)
            .unwrap();
        pending.keep_acked(&Ok(WorkerReply::Ack {
            stop_reason: Some(StopReason::SemihostingExit),
            watchpoints: Vec::new(),
            semihosting: exit.map(|exit| semihosting_report(&[], 0, Some(exit))),
        }));
        end_command(
            &mut &mut hub,
            session,
            pending,
            Ok(Some(ON_EXIT)),
            None,
            FlashRestart::NotRestarted,
            FlashedBlock(None, false),
        )
        .unwrap();
        assert_eq!(told_exit(&hub, session), exit);
        assert_eq!(execution_now(&hub, session), ON_EXIT);
        assert!(
            !sent_since(&hub, from).contains(&WorkerCommand::Status),
            "{exit:?}"
        );
    }
}

// Only a core the client had running is told to go on, and only to a
// worker that serves the console
#[test]
fn a_rebuild_tells_its_worker_whether_the_client_ran_the_core() {
    let halted = CoreExecution::Halted {
        stop_reason: StopReason::UserHalt,
    };
    for (execution, option, flash, expected) in [
        (CoreExecution::Running, true, false, true),
        (halted, true, false, false),
        (CoreExecution::LockedUp, true, false, false),
        (CoreExecution::Unknown, true, false, false),
        (CoreExecution::Running, false, false, false),
        (CoreExecution::Running, true, true, false),
    ] {
        let row = format!("{execution:?} {option} {flash}");
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = if option {
            semihosting_session(&mut hub, &owner)
        } else {
            attached_session(&mut hub, &owner)
        };
        let runtime = hub.runtime_mut(session).unwrap();
        runtime.execution = execution;
        if !option {
            runtime.attach = Some(attach_command());
        }
        let from = sent_count(&hub);
        lose(&mut hub, session, &owner, flash);
        let told: Vec<bool> = sent_since(&hub, from)
            .iter()
            .filter_map(|command| match command {
                WorkerCommand::Attach { client_running, .. } => Some(*client_running),
                _ => None,
            })
            .collect();
        assert_eq!(told, [expected], "{row}");
    }
}

// Worker lost during a flash or between commands, session rebuilt
fn lose(hub: &mut Scripted, session: SessionId, owner: &ConnectionCredential, flash: bool) {
    if flash {
        hub.workers.script().set_lose_commands(true);
        let program = program_command();
        test_driver::execute_command(&mut *hub, session, owner, Method::FlashProgram, program)
            .unwrap_err();
    } else {
        test_driver::handle_loss(&mut *hub, session, HubLoss::WorkerCrashed).unwrap();
    }
    assert_eq!(state_of(hub, session), SessionState::Connected);
}

// A new worker cannot see an exit the core stands on, so the hub keeps
// exit and reason while the core is still halted, however it was attached
#[test]
fn a_rebuild_keeps_the_exit_of_a_core_still_halted_on_it() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    let unknown = || halted_with(StopReason::Unknown, None);
    let user = halted(StopReason::UserHalt);
    for (before, flash, found, after, keeps) in [
        (ON_EXIT, false, unknown(), ON_EXIT, true),
        (
            ON_EXIT,
            false,
            running_status(),
            CoreExecution::Running,
            false,
        ),
        (ON_EXIT, true, unknown(), halted(StopReason::Unknown), false),
        (user, false, unknown(), halted(StopReason::Unknown), false),
    ] {
        for under_reset in [false, true] {
            let row = format!("{before:?} {flash} {after:?} {under_reset}");
            let mut hub = test_hub(vec![probe("a", Some("A"))]);
            let owner = ConnectionCredential::issue();
            let session = session_on_an_exit(&mut hub, &owner);
            let runtime = hub.runtime_mut(session).unwrap();
            runtime.execution = before;
            if let Some(WorkerCommand::Attach {
                under_reset: asked, ..
            }) = &mut runtime.attach
            {
                *asked = under_reset;
            }
            runtime.facts.as_mut().unwrap().under_reset = under_reset;
            hub.workers.script().set_status(Ok(found.clone()));
            let (_, mut events) = hub.subscribe(&owner);
            lose(&mut hub, session, &owner, flash);
            assert_eq!(told_exit(&hub, session), keeps.then(error_exit), "{row}");
            assert_eq!(execution_now(&hub, session), after, "{row}");
            // The event that ends the rebuild already says so
            let told = hub.poll(&mut events).unwrap();
            let last = told.iter().rev().find_map(stored_status).unwrap();
            assert_eq!(
                (last.state, last.execution),
                (SessionState::Connected, after),
                "{row}"
            );
        }
    }
    // A client that asks during the rebuild gets no exit from before a flash
    for flash in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = session_on_an_exit(&mut hub, &owner);
        let loss = SessionLoss {
            generation: hub.runtime(session).unwrap().generation,
            cause: HubLoss::WorkerCrashed,
            after_flash: flash,
        };
        hub.begin_loss(session, loss).unwrap();
        assert_eq!(state_of(&hub, session), SessionState::Recovering);
        assert_eq!(told_exit(&hub, session), (!flash).then(error_exit));
    }
}

// The lost command moved the core off its exit, so a halt after the
// rebuild has another reason
#[test]
fn a_command_that_moves_the_core_and_is_lost_leaves_no_exit_after_the_rebuild() {
    let halted = CoreExecution::Halted {
        stop_reason: StopReason::Unknown,
    };
    let halt_reset = WorkerCommand::ResetHalt { timeout_ms: 100 };
    for (method, command) in [
        (Method::DebugRun, WorkerCommand::Run),
        (Method::DebugStep, WorkerCommand::Step),
        (Method::DebugReset, WorkerCommand::Reset),
        (Method::DebugResetHalt, halt_reset),
    ] {
        for (found, expected) in [
            (halted_with(StopReason::Unknown, None), halted),
            (running_status(), CoreExecution::Running),
        ] {
            let row = format!("{command:?} {expected:?}");
            let mut hub = test_hub(vec![probe("a", Some("A"))]);
            let owner = ConnectionCredential::issue();
            let session = session_on_an_exit(&mut hub, &owner);
            let script = hub.workers.script();
            script.set_status(Ok(found));
            script.set_lose_commands(true);
            test_driver::execute_command(&mut hub, session, &owner, method, command.clone())
                .unwrap_err();
            assert_eq!(state_of(&hub, session), SessionState::Connected, "{row}");
            assert_eq!(told_exit(&hub, session), None, "{row}");
            assert_eq!(execution_now(&hub, session), expected, "{row}");
        }
    }
}

// A lost read or halt left the core on its exit, also when the next
// worker is lost too
#[test]
fn a_read_or_halt_that_is_lost_twice_keeps_the_exit() {
    for (method, command) in [
        (Method::DebugReadMemory, read_command()),
        (Method::DebugHalt, WorkerCommand::Halt { timeout_ms: 100 }),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = session_on_an_exit(&mut hub, &owner);
        let script = hub.workers.script();
        script.set_status(Ok(halted_with(StopReason::Unknown, None)));
        script.set_lose_commands(true);
        for _ in 0..2 {
            test_driver::execute_command(&mut hub, session, &owner, method, command.clone())
                .unwrap_err();
            assert_eq!(state_of(&hub, session), SessionState::Connected);
            assert_eq!(told_exit(&hub, session), Some(error_exit()), "{command:?}");
            assert_eq!(execution_now(&hub, session), ON_EXIT, "{command:?}");
        }
    }
}

// Scripts how a flash ends
type FlashEnding = fn(&WorkerScript);

// Flash that left the core alone, by how it ended
fn untouched_flashes() -> [(Method, WorkerCommand, FlashEnding); 5] {
    let refused: FlashEnding = |script| script.set_refuse_flash(true);
    [
        (Method::FlashProgram, program_command(), refused),
        (Method::FlashErase, main_erase(), refused),
        (Method::FlashProgram, program_command(), |script| {
            script.set_program_error(Some(WorkerError::Cancelled));
        }),
        (Method::FlashVerify, verify_command(), |_| {}),
        (Method::FlashVerify, verify_command(), |script| {
            script.set_verify_error(Some(WorkerError::Typed {
                code: WorkerErrorCode::AccessFault,
                message: "scripted read refusal".into(),
                target_state_uncertain: TargetStateKnowledge::Known,
                flash_unchanged: true,
                verify_effect: Some(opi_protocol::VerifyEffect::None),
            }));
        }),
    ]
}

// Reset seen after such a flash: the exit is gone unless the new run
// made one, and the breakpoints are set again
#[test]
fn a_reset_seen_after_a_flash_that_left_the_core_alone_clears_the_exit() {
    let status = |stop_reason, reset_seen, exit| WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(stop_reason),
        reset_seen,
        semihosting: Some(semihosting_report(&[], 0, exit)),
        watchpoints: Vec::new(),
    };
    let at_reset = CoreExecution::Halted {
        stop_reason: StopReason::Reset,
    };
    for (method, command, ending) in untouched_flashes() {
        for (reply, exit, execution, sets) in [
            (
                status(StopReason::SemihostingExit, false, None),
                Some(error_exit()),
                ON_EXIT,
                1,
            ),
            (
                status(StopReason::Breakpoint, true, None),
                None,
                at_reset,
                2,
            ),
            (
                status(StopReason::SemihostingExit, true, Some(success_exit())),
                Some(success_exit()),
                at_reset,
                2,
            ),
            (
                reset_reply(WorkerRunState::Running),
                None,
                CoreExecution::Running,
                2,
            ),
        ] {
            let row = format!("{method:?} {reply:?}");
            let mut hub = test_hub(vec![probe("a", Some("A"))]);
            let owner = ConnectionCredential::issue();
            let session = session_on_an_exit(&mut hub, &owner);
            let set = breakpoint_set(0x0800_0100);
            let method_set = Method::DebugSetBreakpoint;
            test_driver::execute_command(&mut hub, session, &owner, method_set, set.clone())
                .unwrap();
            let (generation, epoch) = epochs(&hub, session);
            let script = Arc::clone(hub.workers.script());
            ending(&script);
            script.set_status(Ok(reply));
            let token = (method == Method::FlashErase)
                .then(|| erase_token("STM32F072RB", FlashRegion::Main));
            let _ = test_driver::execute_authorized(
                &mut hub,
                session,
                &owner,
                method,
                command.clone(),
                token.as_ref(),
            );
            assert!(script.commands().contains(&command), "{row}: not sent");
            assert_eq!(told_exit(&hub, session), exit, "{row}");
            assert_eq!(execution_now(&hub, session), execution, "{row}");
            let sets_sent = script.commands().iter().filter(|c| **c == set).count();
            assert_eq!(sets_sent, sets, "{row}");
            let resets = u64::from(sets == 2);
            assert_eq!(epochs(&hub, session), (generation, epoch + resets), "{row}");
        }
    }
}

// A program, a verify that ran the flash algorithm or an erase that could
// not keep the core resets the core itself: a reset its status read sees
// is that one, so no breakpoint is set again and the target epoch stays
#[test]
fn a_reset_seen_after_a_flash_that_ran_is_its_own_and_sets_nothing_again() {
    let ran: FlashEnding = |script| {
        script.set_program_reply(WorkerReply::FlashResult {
            bytes_written: 0,
            outcome: opi_protocol::FlashOutcome::Verified,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: vec![opi_protocol::VERIFY_RAN_WARNING.to_owned()],
            verify_effect: Some(opi_protocol::VerifyEffect::Algorithm),
            reset_halted: false,
        });
    };
    // Known on purpose: the worker says uncertain here, which rebuilds the session before this status is read
    let ran_and_failed: FlashEnding = |script| {
        script.set_verify_error(Some(WorkerError::Typed {
            code: WorkerErrorCode::FlashFailed,
            message: "verify failed".into(),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: Some(opi_protocol::VerifyEffect::Algorithm),
        }));
    };
    let rows: [(Method, WorkerCommand, FlashEnding); 4] = [
        (Method::FlashProgram, program_command(), |script| {
            script.set_program_reply(flash_result(true, &[]));
        }),
        (Method::FlashErase, main_erase(), |script| {
            let warning = opi_protocol::FALLBACK_ERASE_WARNING.to_owned();
            script.set_erase_reply(WorkerReply::erased(vec![warning]));
        }),
        (Method::FlashVerify, verify_command(), ran),
        (Method::FlashVerify, verify_command(), ran_and_failed),
    ];
    for (index, (method, command, ending)) in rows.into_iter().enumerate() {
        let row = format!("row {index}: {method:?} {command:?}");
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = session_on_an_exit(&mut hub, &owner);
        let set = breakpoint_set(0x0800_0100);
        let method_set = Method::DebugSetBreakpoint;
        test_driver::execute_command(&mut hub, session, &owner, method_set, set.clone()).unwrap();
        let (generation, epoch) = epochs(&hub, session);
        let script = Arc::clone(hub.workers.script());
        ending(&script);
        script.set_status(Ok(reset_reply(WorkerRunState::Halted)));
        let token =
            (method == Method::FlashErase).then(|| erase_token("STM32F072RB", FlashRegion::Main));
        let _ = test_driver::execute_authorized(
            &mut hub,
            session,
            &owner,
            method,
            command.clone(),
            token.as_ref(),
        );
        assert!(script.commands().contains(&command), "{row}: not sent");
        let sets_sent = script.commands().iter().filter(|c| **c == set).count();
        assert_eq!(sets_sent, 1, "{row}");
        assert_eq!(epochs(&hub, session), (generation, epoch), "{row}");
    }
}

// The breakpoint set again after such a reset is lost with its worker
// or refused: a rebuild or a set without it, and no old exit in both
#[test]
fn a_breakpoint_lost_or_refused_after_such_a_reset_leaves_no_exit() {
    for lost in [true, false] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = session_on_an_exit(&mut hub, &owner);
        let set = breakpoint_set(0x0800_0100);
        test_driver::execute_command(&mut hub, session, &owner, Method::DebugSetBreakpoint, set)
            .unwrap();
        let (generation, _) = epochs(&hub, session);
        let script = Arc::clone(hub.workers.script());
        script.set_refuse_flash(true);
        if lost {
            script.lose_next_breakpoint();
        } else {
            script.set_refuse_breakpoints(true);
        }
        script.set_status(Ok(reset_reply(WorkerRunState::Halted)));
        let program = program_command();
        test_driver::execute_command(&mut hub, session, &owner, Method::FlashProgram, program)
            .unwrap_err();
        assert_eq!(state_of(&hub, session), SessionState::Connected, "{lost}");
        let rebuilds = epochs(&hub, session).0 - generation;
        assert_eq!(rebuilds, u64::from(lost));
        assert_eq!(told_exit(&hub, session), None, "{lost}");
        if !lost {
            assert_eq!(hub.breakpoints(session).unwrap(), Vec::<u64>::new());
        }
    }
}

// The status read after a refused program is lost: nobody knows whether
// the core still runs, so the new worker is not told that it did
#[test]
fn a_status_lost_after_a_refused_program_tells_the_new_worker_no_running_client() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = semihosting_session(&mut hub, &owner);
    hub.runtime_mut(session).unwrap().execution = CoreExecution::Running;
    let script = Arc::clone(hub.workers.script());
    script.set_refuse_flash(true);
    script.lose_next_status();
    let from = sent_count(&hub);
    let program = program_command();
    test_driver::execute_command(&mut hub, session, &owner, Method::FlashProgram, program)
        .unwrap_err();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    let told: Vec<bool> = sent_since(&hub, from)
        .iter()
        .filter_map(|command| match command {
            WorkerCommand::Attach { client_running, .. } => Some(*client_running),
            _ => None,
        })
        .collect();
    assert_eq!(told, [false]);
}

// What the first status of a rebuild tells is not lost, except after a
// lost flash, whose core state nobody knows
#[test]
fn the_first_status_of_a_rebuild_tells_its_text_and_exit() {
    for flash in [false, true] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = semihosting_session(&mut hub, &owner);
        hub.runtime_mut(session).unwrap().execution = CoreExecution::Running;
        let report = semihosting_report(
            &[(SemihostingStream::Stdout, b"after")],
            1,
            Some(success_exit()),
        );
        let status = halted_with(StopReason::SemihostingExit, Some(report));
        hub.workers.script().set_status(Ok(status));
        lose(&mut hub, session, &owner, flash);
        let (feed, unsupported, exit) = hub.semihosting_feed(session).unwrap().unwrap();
        let text = feed.with_ring(|ring| ring.window(0, 100).bytes);
        let expected: (&[u8], u64, _) = if flash {
            (b"", 0, None)
        } else {
            (b"after", 1, Some(success_exit()))
        };
        assert_eq!((&text[..], unsupported, exit), expected, "{flash}");
    }
}

fn running_status() -> WorkerReply {
    WorkerReply::Status {
        run_state: WorkerRunState::Running,
        stop_reason: None,
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }
}

fn execute(
    hub: &mut Scripted,
    session: SessionId,
    owner: &ConnectionCredential,
    method: Method,
    command: WorkerCommand,
) {
    test_driver::execute_command(hub, session, owner, method, command).unwrap();
}

fn reset(hub: &mut Scripted, session: SessionId, owner: &ConnectionCredential) {
    execute(
        hub,
        session,
        owner,
        Method::DebugReset,
        WorkerCommand::Reset,
    );
}

// Core runs (a run command, running status)
fn run(hub: &mut Scripted, session: SessionId, owner: &ConnectionCredential) {
    hub.workers.script().set_status(Ok(running_status()));
    execute(hub, session, owner, Method::DebugRun, WorkerCommand::Run);
}

// Target RAM now holds these blocks
fn blocks_at(hub: &Scripted, blocks: Vec<u64>) {
    hub.workers.script().rtt().ram.as_mut().unwrap().blocks = blocks;
}

// Halted ticks (interval zero), each with the drain run it starts
fn halted_ticks(hub: &mut Scripted, session: SessionId, ticks: usize) -> Vec<WorkerCommand> {
    hub.set_halted_poll(Duration::ZERO);
    let from = sent_count(hub);
    for _ in 0..ticks {
        tick(hub, session);
        drain_run(hub, session, HaltPath::Status);
    }
    sent_since(hub, from)
}

// Halted ticks, then more past the retry wait
fn halted_past_the_wait(hub: &mut Scripted, session: SessionId) -> Vec<WorkerCommand> {
    let first = halted_ticks(hub, session, 3);
    std::thread::sleep(RTT_REATTACH_INTERVAL);
    [first, halted_ticks(hub, session, 3)].concat()
}

// Halts the core by the path (a waited halt then owes no catch-up), the
// firmware's panic then reads as a fault
fn halt_with_no_handle(
    path: HaltPath,
    hub: Scripted,
    session: SessionId,
    owner: &ConnectionCredential,
) -> Scripted {
    let mut hub = if matches!(path, HaltPath::WaitedCommand) {
        let halt = WorkerCommand::Halt { timeout_ms: 100 };
        let (hub, result, _) = waited_command(hub, session, owner, Method::DebugHalt, halt);
        result.unwrap();
        hub
    } else {
        halt_by(path, hub, session, owner)
    };
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Fault)));
    // A status the hub skipped is seen by the next tick (its drain was
    // planned while the hub still had the core running)
    if !hub.halted(session).unwrap() {
        tick(&mut hub, session);
    }
    assert!(hub.halted(session).unwrap(), "{path:?}");
    hub
}

// H743 session, flashed first with the ELF block if given, subscribed
// on channel 0 by an attach that found the block in AXI SRAM (last
// found), core running
fn found_at_axi(hub: &mut Scripted, owner: &ConnectionCredential, elf: Option<u64>) -> SessionId {
    hub.wait_deadlines.status = WAITED_STATUS;
    hub.workers.script().rtt().ram = Some(h743_ram(vec![AXI_BLOCK]));
    let session = h743_flash_session(hub, owner);
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
    if elf.is_some() {
        flashed(hub, session, owner, elf);
    }
    subscribe_ram(hub, session, owner, 0);
    session
}

// Same, then the worker is rebuilt on the running core (last found gone)
fn never_found(hub: &mut Scripted, owner: &ConnectionCredential) -> SessionId {
    let session = found_at_axi(hub, owner, None);
    hub.workers.script().set_status(Ok(running_status()));
    test_driver::handle_loss(&mut *hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(hub, session), SessionState::Connected);
    // A loss ends the lease (the owner takes control again)
    hub.acquire_control(session, owner).unwrap();
    session
}

fn ends_halted_with_the_backlog(
    hub: &mut Scripted,
    session: SessionId,
    owner: &ConnectionCredential,
    case: &str,
) {
    assert!(hub.halted(session).unwrap(), "{case}");
    let (bytes, lost, _) = read_rtt(hub, session, owner, 0, 0);
    assert_eq!(lost, 0, "{case}");
    assert!(bytes == held_at_halt(), "{case}: {} bytes", bytes.len());
}

fn shows_nothing(hub: &mut Scripted, session: SessionId, owner: &ConnectionCredential, case: &str) {
    let (bytes, _, _) = read_rtt(hub, session, owner, 0, 0);
    assert!(bytes.is_empty(), "{case}: {} bytes", bytes.len());
}

// Scan steps go on from the cursor (a prefix of one pass, never
// restarted), no exact try among them
fn scan_goes_on(sent: &[WorkerCommand]) -> Vec<RttScan> {
    let scans = attach_scans(sent);
    let pass = steps_over(&H743_RAM);
    assert!(
        scans.len() <= pass.len() && scans[..] == pass[..scans.len()],
        "{scans:?}"
    );
    scans
}

// One attach, an exact try at the address
fn one_try_at(sent: &[WorkerCommand], address: u64) {
    assert_eq!(attach_scans(sent), [exact(address)]);
}

// One step from a halt, then halted ticks past the wait
fn step_halted(
    hub: &mut Scripted,
    session: SessionId,
    owner: &ConnectionCredential,
) -> Vec<WorkerCommand> {
    let from = sent_count(hub);
    execute(hub, session, owner, Method::DebugStep, WorkerCommand::Step);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Step)));
    halted_past_the_wait(hub, session);
    sent_since(hub, from)
}

// Hub log lines "RTT waits until the core runs" the sink got (by name,
// so the rows build on base too)
fn halted_lines(handed: &std::sync::Mutex<Vec<Handed>>) -> usize {
    handed
        .lock()
        .unwrap()
        .iter()
        .filter(|item| matches!(item, Handed::Rtt(_, line) if format!("{line:?}").starts_with("HaltedNoBlock")))
        .count()
}

// Session subscribed on channel 0 with the given scan (RAM holds the
// blocks), after a flash with the ELF block if given
fn subscribed_with(
    hub: &mut Scripted,
    owner: &ConnectionCredential,
    blocks: Vec<u64>,
    elf: Option<u64>,
    scan: RttScan,
) -> SessionId {
    hub.wait_deadlines.status = WAITED_STATUS;
    hub.workers.script().rtt().ram = Some(h743_ram(blocks));
    let session = h743_flash_session(hub, owner);
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0, 1])));
    if elf.is_some() {
        flashed(hub, session, owner, elf);
    }
    let _ = test_driver::rtt_subscribe(hub, session, owner, 0, scan);
    session
}

// R1: reset, last found known, the firmware panics and halts before a
// running tick (each path): one exact try at last found, the backlog
// read once, nothing resumes the core
#[test]
fn a_core_halted_after_a_reset_tries_last_found_once_and_reads_the_backlog() {
    for path in HALT_PATHS {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, None);
        reset(&mut hub, session, &owner);
        target_writes(&hub, 0, &held_at_halt());
        let mut hub = halt_with_no_handle(path, hub, session, &owner);
        let from = sent_count(&hub);
        halted_past_the_wait(&mut hub, session);
        let sent = sent_since(&hub, from);
        assert_eq!(
            attach_scans(&sent),
            [exact(AXI_BLOCK)],
            "{path:?}: {sent:?}"
        );
        assert!(
            !sent
                .iter()
                .any(|command| matches!(command, WorkerCommand::Run | WorkerCommand::Step)),
            "{path:?}: {sent:?}"
        );
        ends_halted_with_the_backlog(&mut hub, session, &owner, &format!("{path:?}"));
    }
}

// R2: same, the panic comes before the firmware's RTT init (header
// zeroed): the one try misses, nothing is shown and nothing is tried
// again while halted; a run attaches again
#[test]
fn a_halt_before_rtt_init_after_a_reset_shows_nothing_until_a_run() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    reset(&mut hub, session, &owner);
    blocks_at(&hub, Vec::new());
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    one_try_at(&sent_since(&hub, from), AXI_BLOCK);
    shows_nothing(&mut hub, session, &owner, "halted");
    for round in 0..2 {
        let from = sent_count(&hub);
        step_halted(&mut hub, session, &owner);
        one_try_at(&sent_since(&hub, from), AXI_BLOCK);
        assert!(round < 1 || !halted_past_the_wait(&mut hub, session).iter().any(is_rtt));
    }
    shows_nothing(&mut hub, session, &owner, "stepped");
    run(&mut hub, session, &owner);
    let from = sent_count(&hub);
    tick(&mut hub, session);
    assert_eq!(attach_scans(&sent_since(&hub, from)).len(), 1);
}

// F2: flash a new build with its ELF, block moved: the ELF block is
// tried first while halted and found; it replaces last found (a later
// flash without ELF tries it alone)
#[test]
fn a_flash_with_an_elf_that_moved_the_block_tries_the_elf_block_first() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    blocks_at(&hub, vec![DTCM_BLOCK]);
    for elf in [Some(DTCM_BLOCK), None] {
        flashed(&mut hub, session, &owner, elf);
        target_writes(&hub, 0, &held_at_halt());
        hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        let from = sent_count(&hub);
        halted_past_the_wait(&mut hub, session);
        let sent = sent_since(&hub, from);
        assert_eq!(
            attach_scans(&sent),
            [exact(DTCM_BLOCK)],
            "{elf:?}: {sent:?}"
        );
        ends_halted_with_the_backlog(&mut hub, session, &owner, &format!("{elf:?}"));
    }
}

// F3: flash a new build without ELF, block at the same address: the
// halted try at last found finds it and the backlog is read
#[test]
fn a_flash_without_an_elf_finds_the_block_at_last_found_while_halted() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    flashed(&mut hub, session, &owner, None);
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    assert_eq!(attach_scans(&sent_since(&hub, from)), [exact(AXI_BLOCK)]);
    ends_halted_with_the_backlog(&mut hub, session, &owner, "flash");
}

// F4: flash a new build without ELF, block moved: the try at last found
// misses, nothing is shown while halted; once the core runs the running
// scan finds the new block (limit)
#[test]
fn a_flash_without_an_elf_that_moved_the_block_shows_it_only_after_a_run() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    blocks_at(&hub, vec![DTCM_BLOCK]);
    flashed(&mut hub, session, &owner, None);
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    one_try_at(&sent_since(&hub, from), AXI_BLOCK);
    shows_nothing(&mut hub, session, &owner, "halted");
    run(&mut hub, session, &owner);
    let from = sent_count(&hub);
    for _ in 0..steps_over(&H743_RAM).len() + HELD_AT_HALT / RTT_DRAIN_BYTES_PER_TICK + 3 {
        tick(&mut hub, session);
    }
    let scans = attach_scans(&sent_since(&hub, from));
    assert_eq!(
        scans[..steps_over(&H743_RAM).len()],
        steps_over(&H743_RAM),
        "{scans:?}"
    );
    assert!(!scans.contains(&exact(AXI_BLOCK)), "{scans:?}");
    let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
    assert_eq!(lost, 0);
    assert!(bytes == held_at_halt(), "{} bytes", bytes.len());
}

// Only a halt at the reset counts as not run since it: its RAM text is
// of the run before. Any other stop came after the firmware ran
#[test]
fn a_core_is_not_run_since_its_reset_only_while_it_stands_there() {
    let halted = |stop_reason| CoreExecution::Halted { stop_reason };
    for (execution, at_reset) in [
        (CoreExecution::Running, false),
        (halted(StopReason::Reset), true),
        (halted(StopReason::Breakpoint), false),
        (halted(StopReason::Fault), false),
    ] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, None);
        let operation = hub
            .begin_command(session, &owner, Method::DebugReset, &WorkerCommand::Reset)
            .unwrap();
        let outcome = CommandOutcome::Succeeded(Some(execution));
        hub.complete_command(session, operation, outcome).unwrap();
        assert_eq!(execution_now(&hub, session), execution);
        let marked = hub.runtime(session).unwrap().not_run_since_reset;
        assert_eq!(marked, at_reset, "{execution:?}");
        run(&mut hub, session, &owner);
        assert!(!hub.runtime(session).unwrap().not_run_since_reset);
    }
}

// H1: core the hub left at its reset (reset-halt, flash without
// restart), last found known: no try while halted; the first run scans
// by the running rule (last found not tried)
#[test]
fn a_core_held_at_its_reset_tries_nothing_and_a_run_scans() {
    for flash in [false, true] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, None);
        // The vector catch reads as a fault
        hub.workers
            .script()
            .set_status(Ok(halted_status(StopReason::Fault)));
        if flash {
            let script = Arc::clone(hub.workers.script());
            program_with_block(
                &mut hub,
                &script,
                session,
                &owner,
                None,
                opi_protocol::ResetAfterProgram::Halt,
            )
            .unwrap();
        } else {
            execute(
                &mut hub,
                session,
                &owner,
                Method::DebugResetHalt,
                WorkerCommand::ResetHalt { timeout_ms: 100 },
            );
        }
        target_writes(&hub, 0, &held_at_halt());
        let sent = halted_past_the_wait(&mut hub, session);
        assert!(
            sent.contains(&WorkerCommand::Status),
            "flash {flash}: {sent:?}"
        );
        assert!(!sent.iter().any(is_rtt), "flash {flash}: {sent:?}");
        run(&mut hub, session, &owner);
        let from = sent_count(&hub);
        tick(&mut hub, session);
        assert_eq!(
            attach_scans(&sent_since(&hub, from)),
            steps_over(&H743_RAM)[..1],
            "flash {flash}"
        );
    }
}

// A verify that says it only read keeps the core as it was, so a halted
// try still attaches at the last run's header, matched or failed; a verify
// that ran the algorithm, or does not say what it did, left the core at its
// reset: no halted try there. A failed verify comes both as a reply and
// as the typed error the worker link makes of it
#[test]
fn only_a_read_back_verify_keeps_the_halted_try_at_the_last_runs_header() {
    use opi_protocol::VerifyEffect;
    let verified = |warnings: Vec<String>, effect| WorkerReply::FlashResult {
        bytes_written: 0,
        outcome: opi_protocol::FlashOutcome::Verified,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings,
        verify_effect: Some(effect),
        reset_halted: false,
    };
    let failed = |verify_effect, target_state_uncertain| WorkerReply::Error {
        code: opi_protocol::WorkerErrorCode::FlashFailed,
        message: "verify failed".into(),
        target_state_uncertain,
        flash_unchanged: false,
        verify_effect,
    };
    let typed = |verify_effect, target_state_uncertain| WorkerError::Typed {
        code: opi_protocol::WorkerErrorCode::FlashFailed,
        message: "verify failed".into(),
        target_state_uncertain,
        flash_unchanged: false,
        verify_effect,
    };
    let ran = vec![opi_protocol::VERIFY_RAN_WARNING.to_owned()];
    for (reply, tries) in [
        (Ok(verified(Vec::new(), VerifyEffect::None)), true),
        (Ok(verified(ran, VerifyEffect::Algorithm)), false),
        (
            Ok(failed(
                Some(VerifyEffect::None),
                opi_protocol::TargetStateKnowledge::Known,
            )),
            true,
        ),
        (
            Ok(failed(None, opi_protocol::TargetStateKnowledge::Uncertain)),
            false,
        ),
        (
            Err(typed(
                Some(VerifyEffect::None),
                opi_protocol::TargetStateKnowledge::Known,
            )),
            true,
        ),
        (
            Err(typed(None, opi_protocol::TargetStateKnowledge::Uncertain)),
            false,
        ),
    ] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, None);
        match &reply {
            Ok(reply) => hub.workers.script().set_program_reply(reply.clone()),
            Err(error) => hub.workers.script().set_verify_error(Some(error.clone())),
        }
        let done = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::FlashVerify,
            verify_command(),
        );
        assert_eq!(done.is_err(), reply.is_err(), "{reply:?}: {done:?}");
        target_writes(&hub, 0, &held_at_halt());
        let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        let sent = halted_past_the_wait(&mut hub, session);
        assert_eq!(sent.iter().any(is_rtt), tries, "{reply:?}: {sent:?}");
    }
}

// After a reset halt the core's own reason reads as a fault (the vector
// catch), the session keeps reset, also over a verify that only read
#[test]
fn a_verify_that_only_read_keeps_the_reason_of_a_reset_halt() {
    use opi_protocol::{FlashOutcome, VerifyEffect, WorkerErrorCode};
    let compared = |outcome| {
        Ok(WorkerReply::FlashResult {
            bytes_written: 0,
            outcome,
            restarted: false,
            rtt_control_block: None,
            lowest_address: None,
            warnings: Vec::new(),
            verify_effect: Some(VerifyEffect::None),
            reset_halted: false,
        })
    };
    let failed = Err(WorkerError::Typed {
        code: WorkerErrorCode::FlashFailed,
        message: "verify failed".into(),
        target_state_uncertain: opi_protocol::TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: Some(VerifyEffect::None),
    });
    for reply in [
        compared(FlashOutcome::Verified),
        compared(FlashOutcome::VerifyFailed),
        failed,
    ] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = mutation_session(&mut hub, &owner, Some(selected_target()));
        execute(
            &mut hub,
            session,
            &owner,
            Method::DebugResetHalt,
            WorkerCommand::ResetHalt { timeout_ms: 100 },
        );
        let script = Arc::clone(hub.workers.script());
        script.set_status(Ok(halted_status(StopReason::Fault)));
        match &reply {
            Ok(reply) => script.set_program_reply(reply.clone()),
            Err(error) => script.set_verify_error(Some(error.clone())),
        }
        let mut events = recording(&mut hub);
        let done = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::FlashVerify,
            verify_command(),
        );
        assert_eq!(done.is_err(), reply.is_err(), "{reply:?}: {done:?}");
        let snapshot = hub.snapshots().into_iter().next().unwrap();
        assert_eq!(
            snapshot.execution,
            CoreExecution::Halted {
                stop_reason: StopReason::Reset,
            },
            "{reply:?}"
        );
        let told = hub.poll(&mut events).unwrap();
        assert!(
            told.iter().all(|event| stored_status(event).is_none()),
            "{reply:?}: {told:?}"
        );
    }
}

// A verify that ran the flash algorithm stopped the core itself, so the
// session takes the reason read after it, not the one held before
#[test]
fn a_verify_that_ran_code_takes_the_reason_read_after_it() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = mutation_session(&mut hub, &owner, Some(selected_target()));
    execute(
        &mut hub,
        session,
        &owner,
        Method::DebugHalt,
        WorkerCommand::Halt { timeout_ms: 100 },
    );
    let held = hub.snapshots().into_iter().next().unwrap().execution;
    let read = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    assert!(matches!(held, CoreExecution::Halted { .. }), "{held:?}");
    assert_ne!(held, read);
    let script = Arc::clone(hub.workers.script());
    script.set_status(Ok(halted_status(StopReason::Breakpoint)));
    script.set_program_reply(WorkerReply::FlashResult {
        bytes_written: 0,
        outcome: opi_protocol::FlashOutcome::Verified,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: vec![opi_protocol::VERIFY_RAN_WARNING.to_owned()],
        verify_effect: Some(opi_protocol::VerifyEffect::Algorithm),
        reset_halted: false,
    });
    execute(
        &mut hub,
        session,
        &owner,
        Method::FlashVerify,
        verify_command(),
    );
    let snapshot = hub.snapshots().into_iter().next().unwrap();
    assert_eq!(snapshot.execution, read);
}

// A verify, matching or not, keeps the program's ELF block: the next
// subscribe tries that block
#[test]
fn a_verify_keeps_the_programs_elf_block_for_the_next_subscribe() {
    for outcome in [
        opi_protocol::FlashOutcome::Verified,
        opi_protocol::FlashOutcome::VerifyFailed,
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let session = rtt_flash_session(&mut hub, &owner);
        flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
        hub.workers
            .script()
            .set_program_reply(WorkerReply::FlashResult {
                bytes_written: 0,
                outcome,
                restarted: false,
                rtt_control_block: None,
                lowest_address: None,
                warnings: Vec::new(),
                verify_effect: Some(opi_protocol::VerifyEffect::None),
                reset_halted: false,
            });
        execute(
            &mut hub,
            session,
            &owner,
            Method::FlashVerify,
            verify_command(),
        );
        hub.workers.script().rtt().exact_misses = exact_tries() - 1;
        let from = sent_count(&hub);
        subscribe_ram(&mut hub, session, &owner, 0);
        let tries = usize::try_from(exact_tries()).unwrap();
        assert_eq!(
            attach_scans(&sent_since(&hub, from)),
            vec![exact(ELF_BLOCK); tries],
            "{outcome:?}"
        );
    }
}

// O1: reset outside the hub seen halted after the firmware ran and
// panicked: the try at last found finds the block set up again and the
// backlog is read
#[test]
fn an_outside_reset_seen_halted_tries_last_found_and_reads_the_backlog() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    target_writes(&hub, 0, &held_at_halt());
    hub.workers
        .script()
        .set_status(Ok(reset_reply(WorkerRunState::Halted)));
    let seen = halted_ticks(&mut hub, session, 1);
    assert_eq!(seen.first(), Some(&WorkerCommand::Status), "{seen:?}");
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Fault)));
    let sent = [seen, halted_past_the_wait(&mut hub, session)].concat();
    assert_eq!(attach_scans(&sent), [exact(AXI_BLOCK)], "{sent:?}");
    ends_halted_with_the_backlog(&mut hub, session, &owner, "outside reset");
}

// A2: every try of a halt used up (each missed), then a step, the core
// runs by command, a status shows it running, or an outside reset is
// seen while halted: the next halt tries last found once again
#[test]
fn used_up_tries_come_back_after_a_run_a_running_status_or_an_outside_reset() {
    for case in ["step", "run", "running status", "outside reset"] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, None);
        reset(&mut hub, session, &owner);
        blocks_at(&hub, Vec::new());
        hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        let from = sent_count(&hub);
        halted_past_the_wait(&mut hub, session);
        one_try_at(&sent_since(&hub, from), AXI_BLOCK);
        match case {
            "step" => {
                one_try_at(&step_halted(&mut hub, session, &owner), AXI_BLOCK);
                continue;
            }
            "run" => run(&mut hub, session, &owner),
            "running status" => {
                hub.workers.script().set_status(Ok(running_status()));
                tick(&mut hub, session);
            }
            _ => hub
                .workers
                .script()
                .set_status(Ok(reset_reply(WorkerRunState::Halted))),
        }
        let from = sent_count(&hub);
        if case == "outside reset" {
            halted_ticks(&mut hub, session, 1);
            hub.workers
                .script()
                .set_status(Ok(halted_status(StopReason::Fault)));
        } else {
            hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        }
        halted_past_the_wait(&mut hub, session);
        // The tick that sees the halt may still send one running scan step
        let tries = attach_scans(&sent_since(&hub, from));
        let exact_tries = tries.iter().filter(|scan| **scan == exact(AXI_BLOCK));
        assert_eq!(exact_tries.count(), 1, "{case}: {tries:?}");
    }
}

// D1: an erase, then a program answered expired, then a halt: the
// halted tries stay off (no try at any address, the ELF block included)
#[test]
fn an_expired_program_after_an_erase_leaves_no_halted_try() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
    erased(&mut hub, session, &owner);
    let script = Arc::clone(hub.workers.script());
    script.expire_next();
    let programmed = program_with_block(
        &mut hub,
        &script,
        session,
        &owner,
        Some(DTCM_BLOCK),
        opi_protocol::ResetAfterProgram::Run,
    );
    assert!(
        matches!(programmed, Err(SessionError::Worker(WorkerError::Expired))),
        "{programmed:?}"
    );
    blocks_at(&hub, vec![AXI_BLOCK, DTCM_BLOCK]);
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let sent = halted_past_the_wait(&mut hub, session);
    assert!(!sent.iter().any(is_rtt), "{sent:?}");
}

// E3: an erase, then a program that ends halted (as GDB `load`): the
// finished program turns the halted tries on, last found is tried once
// and attaches
#[test]
fn a_finished_program_after_an_erase_tries_last_found_while_halted() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    erased(&mut hub, session, &owner);
    let script = Arc::clone(hub.workers.script());
    program_with_block(
        &mut hub,
        &script,
        session,
        &owner,
        None,
        opi_protocol::ResetAfterProgram::Halt,
    )
    .unwrap();
    // The program's halt has no block yet; the firmware then runs
    blocks_at(&hub, Vec::new());
    run(&mut hub, session, &owner);
    tick(&mut hub, session);
    target_writes(&hub, 0, &held_at_halt());
    blocks_at(&hub, vec![AXI_BLOCK]);
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    one_try_at(&sent_since(&hub, from), AXI_BLOCK);
    ends_halted_with_the_backlog(&mut hub, session, &owner, "programmed");
}

// A4: a halted try attaches without one subscribed channel, then a
// status shows the core running; the channel retry fails and waits out
// its retry time (no try again at once)
#[test]
fn a_failed_channel_retry_on_a_halted_try_handle_waits() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    subscribe_ram(&mut hub, session, &owner, 1);
    reset(&mut hub, session, &owner);
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0])));
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    one_try_at(&halted_past_the_wait(&mut hub, session), AXI_BLOCK);
    hub.workers.script().rtt().exact_misses = u32::MAX;
    hub.workers.script().set_status(Ok(running_status()));
    tick(&mut hub, session);
    std::thread::sleep(RTT_REATTACH_INTERVAL);
    let from = sent_count(&hub);
    tick(&mut hub, session);
    one_try_at(&sent_since(&hub, from), AXI_BLOCK);
    let from = sent_count(&hub);
    for _ in 0..3 {
        tick(&mut hub, session);
    }
    let sent = sent_since(&hub, from);
    assert!(attach_scans(&sent).is_empty(), "{sent:?}");
}

// Main flash erased by its owner (the token names the session target)
fn erased(hub: &mut Scripted, session: SessionId, owner: &ConnectionCredential) {
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    test_driver::execute_authorized(
        &mut *hub,
        session,
        owner,
        Method::FlashErase,
        main_erase(),
        Some(&token),
    )
    .unwrap();
}

// B2: breakpoint hit after a reset, last found known: the first halt's
// exact try attaches and reads the backlog; a later halt keeps the
// handle (no attach, catch-up polls)
#[test]
fn a_breakpoint_after_a_reset_attaches_at_the_first_halt_and_keeps_the_handle() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    reset(&mut hub, session, &owner);
    hub.workers.script().set_status(Ok(running_status()));
    tick(&mut hub, session);
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Breakpoint, hub, session, &owner);
    let sent = halted_ticks(&mut hub, session, 2);
    assert_eq!(attach_scans(&sent), [exact(AXI_BLOCK)], "{sent:?}");
    ends_halted_with_the_backlog(&mut hub, session, &owner, "first halt");
    run(&mut hub, session, &owner);
    tick(&mut hub, session);
    target_writes(&hub, 0, b"again");
    let mut hub = halt_with_no_handle(HaltPath::Breakpoint, hub, session, &owner);
    let sent = halted_ticks(&mut hub, session, 2);
    assert_eq!(attach_scans(&sent), [], "{sent:?}");
    let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
    assert_eq!(lost, 0);
    assert!(
        bytes == [held_at_halt(), b"again".to_vec()].concat(),
        "{} bytes",
        bytes.len()
    );
}

// B3: breakpoint after a reset, nothing known: no try while halted; the
// running scan goes on from its cursor when the core runs
#[test]
fn a_breakpoint_with_nothing_known_tries_nothing_and_the_scan_keeps_its_cursor() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = never_found(&mut hub, &owner);
    reset(&mut hub, session, &owner);
    hub.workers.script().set_status(Ok(running_status()));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    tick(&mut hub, session);
    assert_eq!(scan_goes_on(&sent_since(&hub, from)).len(), 2);
    // The tick that sees the halt may still send one step (base)
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let before = scan_goes_on(&sent_since(&hub, from)).len();
    let sent = halted_past_the_wait(&mut hub, session);
    assert!(!sent.iter().any(is_rtt), "{sent:?}");
    run(&mut hub, session, &owner);
    tick(&mut hub, session);
    assert_eq!(scan_goes_on(&sent_since(&hub, from)).len(), before + 1);
}

// B4b: same, nothing known: no attach while halted; the running scan
// keeps its cursor over each halt and attaches after one pass of
// running ticks
#[test]
fn short_run_halt_cycles_with_nothing_known_scan_on_with_the_cursor_kept() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = never_found(&mut hub, &owner);
    reset(&mut hub, session, &owner);
    target_writes(&hub, 0, &held_at_halt());
    let start = sent_count(&hub);
    for _ in 0..=steps_over(&H743_RAM).len() + 1 {
        hub.workers.script().set_status(Ok(running_status()));
        tick(&mut hub, session);
        hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        let from = sent_count(&hub);
        // The first halted tick only starts the halted poll interval
        halted_ticks(&mut hub, session, 2);
        let scans = attach_scans(&sent_since(&hub, from));
        assert!(scans.is_empty(), "{scans:?}");
        run(&mut hub, session, &owner);
    }
    // One pass of running steps, then the attach at the block it found
    let mut pass = steps_over(&H743_RAM);
    pass.push(exact(AXI_BLOCK));
    assert_eq!(attach_scans(&sent_since(&hub, start)), pass);
    let (bytes, lost, _) = read_rtt(&mut hub, session, &owner, 0, 0);
    assert_eq!(lost, 0);
    assert!(bytes == held_at_halt(), "{} bytes", bytes.len());
}

// C1: worker lost and rebuilt, core found halted: with an ELF the halted
// try at the ELF block reads the backlog; without one (last found gone
// with the worker) nothing until a run, which scans
#[test]
fn a_rebuilt_session_found_halted_tries_the_elf_block_only() {
    for elf in [Some(AXI_BLOCK), None] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, elf);
        target_writes(&hub, 0, &held_at_halt());
        hub.workers
            .script()
            .set_status(Ok(halted_status(StopReason::Breakpoint)));
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(state_of(&hub, session), SessionState::Connected);
        let sent = halted_past_the_wait(&mut hub, session);
        if elf.is_some() {
            assert_eq!(attach_scans(&sent), [exact(AXI_BLOCK)], "{sent:?}");
            ends_halted_with_the_backlog(&mut hub, session, &owner, "elf");
            continue;
        }
        assert!(!sent.iter().any(is_rtt), "{sent:?}");
        shows_nothing(&mut hub, session, &owner, "no elf");
        run(&mut hub, session, &owner);
        let from = sent_count(&hub);
        tick(&mut hub, session);
        assert_eq!(
            attach_scans(&sent_since(&hub, from)),
            steps_over(&H743_RAM)[..1]
        );
    }
}

// R4: reset without an ELF, last found known, the core runs before any
// attach: the running ticks scan from the first byte (no exact try at
// last found) and find the block
#[test]
fn a_running_core_after_a_reset_scans_without_trying_last_found() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    reset(&mut hub, session, &owner);
    target_writes(&hub, 0, b"running");
    hub.workers.script().set_status(Ok(running_status()));
    let from = sent_count(&hub);
    for _ in 0..=steps_over(&H743_RAM).len() + 1 {
        tick(&mut hub, session);
    }
    let scans = attach_scans(&sent_since(&hub, from));
    assert_eq!(
        scans[..steps_over(&H743_RAM).len()],
        steps_over(&H743_RAM),
        "{scans:?}"
    );
    let (bytes, _, _) = read_rtt(&mut hub, session, &owner, 0, 0);
    assert_eq!(bytes, b"running");
}

// N1: last found known but no subscriber left: a halted core after a
// reset gets no attach
#[test]
fn a_halted_core_with_no_subscriber_gets_no_attach() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    reset(&mut hub, session, &owner);
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let sent = halted_past_the_wait(&mut hub, session);
    assert!(sent.contains(&WorkerCommand::Status), "{sent:?}");
    assert!(!sent.iter().any(is_rtt), "{sent:?}");
}

// C2: a halted exact try at the ELF block answers target_lost, or a
// worker crash cuts it off: the rebuild turns the halted tries off; no
// try in that halt (one log line), at a step or after a run, until a hub
// reset, which tries the ELF block again
#[test]
fn a_halted_try_cut_off_by_a_worker_loss_is_not_repeated_in_that_halt() {
    for case in ["target lost", "worker crash"] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let handed = Arc::new(std::sync::Mutex::new(Vec::new()));
        hub.set_event_sink(Box::new(HandedSink(Arc::clone(&handed))));
        let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
        reset(&mut hub, session, &owner);
        target_writes(&hub, 0, &held_at_halt());
        let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        hub.set_halted_poll(Duration::ZERO);
        // The first halted tick makes the try, the loss cuts it off
        std::thread::sleep(RTT_REATTACH_INTERVAL);
        let script = Arc::clone(hub.workers.script());
        let tries = attach_scans(&script.commands()).len();
        let mut hub = if case == "target lost" {
            let found = script
                .rtt()
                .attach
                .replace(Err(rtt_refusal(WorkerErrorCode::TargetLost)));
            let _ = test_driver::poll_tick(&mut hub, session);
            script.rtt().attach = found;
            hub
        } else {
            script.rtt().attach_delay = Some(STEP_DELAY);
            let hub: Shared = Arc::new(std::sync::Mutex::new(hub));
            let ticked = {
                let hub = Arc::clone(&hub);
                std::thread::spawn(move || test_driver::poll_tick(&*hub, session))
            };
            until_attaches(&script, tries + 1);
            test_driver::handle_loss(&*hub, session, HubLoss::WorkerCrashed).unwrap();
            let _ = ticked.join().unwrap();
            script.rtt().attach_delay = None;
            Arc::try_unwrap(hub).ok().unwrap().into_inner().unwrap()
        };
        assert_eq!(attach_scans(&script.commands()).len(), tries + 1, "{case}");
        assert_eq!(state_of(&hub, session), SessionState::Connected, "{case}");
        assert!(hub.halted(session).unwrap(), "{case}");
        let sent = halted_past_the_wait(&mut hub, session);
        assert!(!sent.iter().any(is_rtt), "{case}: {sent:?}");
        assert_eq!(halted_lines(&handed), 1, "{case}");
        let sent = step_halted(&mut hub, session, &owner);
        assert!(attach_scans(&sent).is_empty(), "{case}: {sent:?}");
        // RAM holds no block while it runs, so no running scan finds one
        blocks_at(&hub, Vec::new());
        run(&mut hub, session, &owner);
        // A halt command: no running tick (its exact phase) sees the halt
        hub = halt_with_no_handle(HaltPath::Command, hub, session, &owner);
        let sent = halted_past_the_wait(&mut hub, session);
        assert!(!sent.iter().any(is_rtt), "{case}: {sent:?}");
        blocks_at(&hub, vec![AXI_BLOCK]);
        reset(&mut hub, session, &owner);
        hub = halt_with_no_handle(HaltPath::Command, hub, session, &owner);
        let from = sent_count(&hub);
        halted_past_the_wait(&mut hub, session);
        one_try_at(&sent_since(&hub, from), AXI_BLOCK);
        ends_halted_with_the_backlog(&mut hub, session, &owner, case);
    }
}

// F5: the ELF block misses, last found holds the block: last found is
// tried in the same halt, after the ELF block, and attaches
#[test]
fn a_missed_elf_block_then_tries_last_found_in_the_same_halt() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    flashed(&mut hub, session, &owner, Some(DTCM_BLOCK));
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(
        attach_scans(&sent),
        [exact(DTCM_BLOCK), exact(AXI_BLOCK)],
        "{sent:?}"
    );
    ends_halted_with_the_backlog(&mut hub, session, &owner, "last found");
}

// X1: a client's exact address is tried alone (not the ELF block)
#[test]
fn a_client_exact_address_is_tried_alone_while_halted() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = subscribed_with(
        &mut hub,
        &owner,
        vec![DTCM_BLOCK],
        Some(AXI_BLOCK),
        exact(DTCM_BLOCK),
    );
    reset(&mut hub, session, &owner);
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(attach_scans(&sent), [exact(DTCM_BLOCK)], "{sent:?}");
    ends_halted_with_the_backlog(&mut hub, session, &owner, "exact");
}

// X2: a client gave a range and last found lies inside it: last found
// alone is tried while halted (not the ELF block outside the range)
#[test]
fn a_range_client_gets_a_try_at_last_found_inside_its_range() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let scan = range(AXI_BLOCK - 0x100, AXI_BLOCK + 0x1000);
    let session = subscribed_with(&mut hub, &owner, vec![AXI_BLOCK], Some(DTCM_BLOCK), scan);
    reset(&mut hub, session, &owner);
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    let sent = sent_since(&hub, from);
    assert_eq!(attach_scans(&sent), [exact(AXI_BLOCK)], "{sent:?}");
    ends_halted_with_the_backlog(&mut hub, session, &owner, "range");
}

// S2: every halted try used up, then the core seen running by a status
// or by a rebuild, the block not at the ELF address: the running ELF
// try waits and the scan starts
#[test]
fn used_up_tries_let_a_core_seen_running_fall_back_to_the_scan() {
    for case in ["running status", "rebuild"] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
        reset(&mut hub, session, &owner);
        blocks_at(&hub, Vec::new());
        hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        let from = sent_count(&hub);
        halted_past_the_wait(&mut hub, session);
        one_try_at(&sent_since(&hub, from), AXI_BLOCK);
        hub.workers.script().set_status(Ok(running_status()));
        if case == "rebuild" {
            test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
            assert_eq!(state_of(&hub, session), SessionState::Connected, "{case}");
        }
        blocks_at(&hub, vec![DTCM_BLOCK]);
        let from = sent_count(&hub);
        let deadline = Instant::now() + HubBounds::rtt_exact_wait() * 3;
        let first = steps_over(&H743_RAM)[0];
        while !attach_scans(&sent_since(&hub, from)).contains(&first) {
            let scans = attach_scans(&sent_since(&hub, from));
            assert!(Instant::now() < deadline, "{case}: {scans:?}");
            tick(&mut hub, session);
            std::thread::sleep(RTT_REATTACH_INTERVAL / 10);
        }
    }
}

// C3: a halted try attached, then the worker is lost for another reason
// in the same halt: the rebuild keeps the halted tries on, an outside
// reset seen halted tries the ELF block once and attaches
#[test]
fn a_worker_lost_after_a_halted_try_attached_tries_the_elf_block_again() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
    reset(&mut hub, session, &owner);
    target_writes(&hub, 0, &held_at_halt());
    hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    let from = sent_count(&hub);
    halted_past_the_wait(&mut hub, session);
    one_try_at(&sent_since(&hub, from), AXI_BLOCK);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert_eq!(state_of(&hub, session), SessionState::Connected);
    assert!(hub.halted(session).unwrap());
    halted_past_the_wait(&mut hub, session);
    hub.workers
        .script()
        .set_status(Ok(reset_reply(WorkerRunState::Halted)));
    let from = sent_count(&hub);
    halted_ticks(&mut hub, session, 1);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Fault)));
    halted_past_the_wait(&mut hub, session);
    one_try_at(&sent_since(&hub, from), AXI_BLOCK);
    assert!(
        test_driver::rtt_window(&mut hub, session, &owner, 0, 0)
            .unwrap()
            .2
    );
}

// F6: an erase or a halt, then a program asked to run whose run reset
// failed (restarted: false): the old header may stay, no halted try
#[test]
fn a_program_whose_run_reset_failed_leaves_no_halted_try() {
    for case in ["erase", "halt"] {
        let owner = ConnectionCredential::issue();
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
        if case == "erase" {
            erased(&mut hub, session, &owner);
        } else {
            hub = halt_with_no_handle(HaltPath::Command, hub, session, &owner);
        }
        hub.workers
            .script()
            .set_program_reply(WorkerReply::FlashResult {
                bytes_written: 1,
                outcome: opi_protocol::FlashOutcome::Verified,
                restarted: false,
                rtt_control_block: Some(AXI_BLOCK),
                lowest_address: None,
                warnings: Vec::new(),
                reset_halted: false,
                verify_effect: None,
            });
        let programmed = test_driver::execute_command(
            &mut hub,
            session,
            &owner,
            Method::FlashProgram,
            program_command(),
        );
        let run_missed = matches!(
            programmed,
            Ok((
                _,
                WorkerReply::FlashResult {
                    restarted: false,
                    ..
                }
            ))
        );
        assert!(run_missed, "{case}: {programmed:?}");
        hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
        let sent = halted_past_the_wait(&mut hub, session);
        assert!(!sent.iter().any(is_rtt), "{case}: {sent:?}");
    }
}

// L1: an erase turns the halted tries off, then the running scan finds
// the block: the tries are on again, an outside reset seen halted tries
// last found once
#[test]
fn a_block_found_by_the_scan_after_an_erase_brings_the_halted_try_back() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, None);
    erased(&mut hub, session, &owner);
    run(&mut hub, session, &owner);
    for _ in 0..=steps_over(&H743_RAM).len() {
        tick(&mut hub, session);
    }
    assert!(
        test_driver::rtt_window(&mut hub, session, &owner, 0, 0)
            .unwrap()
            .2
    );
    hub.workers
        .script()
        .set_status(Ok(reset_reply(WorkerRunState::Halted)));
    let from = sent_count(&hub);
    halted_ticks(&mut hub, session, 1);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Fault)));
    halted_past_the_wait(&mut hub, session);
    // The tick that sees the halt may still send one running scan step
    let tries = attach_scans(&sent_since(&hub, from));
    let exact_tries = tries.iter().filter(|scan| **scan == exact(AXI_BLOCK));
    assert_eq!(exact_tries.count(), 1, "{tries:?}");
}

// G1: the log line comes once when every try missed, not again over
// later halts, again after a new handle, and also when nothing was
// there to try
#[test]
fn the_halted_log_line_comes_once_per_handle() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let handed = Arc::new(std::sync::Mutex::new(Vec::new()));
    hub.set_event_sink(Box::new(HandedSink(Arc::clone(&handed))));
    let session = found_at_axi(&mut hub, &owner, None);
    reset(&mut hub, session, &owner);
    blocks_at(&hub, Vec::new());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    halted_past_the_wait(&mut hub, session);
    assert_eq!(halted_lines(&handed), 1, "missed");
    for _ in 0..2 {
        step_halted(&mut hub, session, &owner);
    }
    assert_eq!(halted_lines(&handed), 1, "later halts");
    // A new handle (the block back, found while halted at a step)
    blocks_at(&hub, vec![AXI_BLOCK]);
    step_halted(&mut hub, session, &owner);
    assert!(
        test_driver::rtt_window(&mut hub, session, &owner, 0, 0)
            .unwrap()
            .2
    );
    // Moved block, flash without ELF: the try misses, the line comes again
    blocks_at(&hub, vec![DTCM_BLOCK]);
    flashed(&mut hub, session, &owner, None);
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    halted_past_the_wait(&mut hub, session);
    assert_eq!(halted_lines(&handed), 2, "moved block");
    // Nothing to try (never found, no ELF): the line too
    let mut other = test_hub(vec![probe("a", Some("A"))]);
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    other.set_event_sink(Box::new(HandedSink(Arc::clone(&lines))));
    let session = never_found(&mut other, &owner);
    reset(&mut other, session, &owner);
    blocks_at(&other, Vec::new());
    let mut other = halt_with_no_handle(HaltPath::Status, other, session, &owner);
    halted_past_the_wait(&mut other, session);
    assert_eq!(halted_lines(&lines), 1, "nothing to try");
}

// Target with no down channel reports an empty list, not a missing one
// (a missing list means an opi-hub that does not report them)
#[test]
fn a_target_without_down_channels_reports_an_empty_list() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = rtt_session(&mut hub, &owner);
    let reply = subscribe_ram(&mut hub, session, &owner, 0);
    assert_eq!(reply.channels, rtt_channels(&[0, 1]));
    assert_eq!(reply.down_channels, Some(Vec::new()));
}

// Count not read: probe-rs answers each set, no target: still refused
#[test]
fn a_comparator_set_on_an_unread_count_reaches_the_worker() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let unread = ScriptedAttach::Counts(None, None);
    hub.workers.script().set_attach(unread);
    let owner = ConnectionCredential::issue();
    let session = attached_session(&mut hub, &owner);
    let commands = [
        (Method::DebugSetBreakpoint, breakpoint_set(0x10)),
        (
            Method::DebugSetWatchpoint,
            watchpoint_set(0x20, WatchAccess::Write),
        ),
        (
            Method::DebugClearWatchpoint,
            WorkerCommand::WatchpointClear { address: 0x20 },
        ),
    ];
    for (method, command) in commands.clone() {
        let from = sent_count(&hub);
        let sent = command.clone();
        test_driver::execute_command(&mut hub, session, &owner, method, sent).unwrap();
        assert!(sent_since(&hub, from).contains(&command), "{command:?}");
    }
    hub.runtime_mut(session).unwrap().facts = None;
    let from = sent_count(&hub);
    let watchpoints = || SessionError::CapabilityRefused(CapabilityRefusal::Watchpoints);
    let breakpoints =
        SessionError::BreakpointRefused(BreakpointRefusal::BreakpointUnitsExhausted { limit: 0 });
    let refusals = [breakpoints, watchpoints(), watchpoints()];
    for ((method, mut command), refusal) in commands.into_iter().zip(refusals) {
        if let WorkerCommand::BreakpointSet { address, .. } = &mut command {
            *address = 0x30;
        }
        let refused = test_driver::execute_command(&mut hub, session, &owner, method, command);
        assert_eq!(refused, Err(refusal));
    }
    assert_eq!(sent_since(&hub, from), []);
}

// Attach with a refused status, under reset too: unknown until a status is read
// A due poll makes observer reads wait meanwhile
#[test]
fn an_attach_is_unknown_and_polled_until_a_status_is_read() {
    let halted = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    let states = [CoreExecution::Running, CoreExecution::LockedUp, halted];
    let attaches = [attach_command(), under_reset_attach()];
    for (attach, read) in attaches
        .iter()
        .flat_map(|attach| states.map(|read| (attach, read)))
    {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        hub.workers.script().set_status(Err(WorkerError::Typed {
            code: WorkerErrorCode::CoreStateUnknown,
            message: "scripted".into(),
            target_state_uncertain: TargetStateKnowledge::Known,
            flash_unchanged: false,
            verify_effect: None,
        }));
        let owner = ConnectionCredential::issue();
        let session = test_driver::attach_target(&mut hub, "a", &owner, attach.clone()).unwrap();
        assert_eq!(execution_now(&hub, session), CoreExecution::Unknown);
        assert!(!hub.runtime(session).unwrap().not_run_since_reset);
        let observer = ConnectionCredential::issue();
        let begin_read = |hub: &mut SessionHub<_>| {
            hub.begin_command(session, &observer, Method::DebugReadMemory, &read_word())
        };
        let reading = begin_read(&mut hub).unwrap();
        assert!(hub.begin_poll(session).unwrap().is_none());
        hub.complete_command(session, reading, CommandOutcome::Succeeded(None))
            .unwrap();
        assert!(matches!(
            begin_read(&mut hub),
            Err(SessionError::StatusInFlight)
        ));
        // Refused poll changes nothing, the next one still comes
        let poll = hub.begin_poll(session).unwrap().unwrap();
        hub.finish_status(session, &poll, Ok(None)).unwrap();
        assert_eq!(execution_now(&hub, session), CoreExecution::Unknown);
        let poll = hub.begin_poll(session).unwrap().unwrap();
        hub.finish_status(session, &poll, Ok(Some(read))).unwrap();
        assert_eq!(execution_now(&hub, session), read);
    }
}

// A failed clear at the new attach may leave the watchpoint on the chip,
// so the session keeps it and a client can clear it
#[test]
fn a_rebuild_keeps_the_watchpoints_its_attach_could_not_clear() {
    let watch = WorkerCommand::WatchpointClear { address: 0x20 };
    let not_set = SessionError::WatchpointRefused(WatchpointRefusal::WatchpointNotSet);
    for (again, sent, answer) in [
        (ScriptedAttach::WatchpointsStay, vec![watch.clone()], None),
        (ScriptedAttach::Watchpoints, vec![], Some(not_set)),
    ] {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        hub.workers.script().set_attach(ScriptedAttach::Watchpoints);
        let session = attached_session(&mut hub, &owner);
        let set = watchpoint_set(0x20, WatchAccess::Write);
        test_driver::execute_command(&mut hub, session, &owner, Method::DebugSetWatchpoint, set)
            .unwrap();
        hub.workers.script().set_attach(again.clone());
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(
            state_of(&hub, session),
            SessionState::Connected,
            "{again:?}"
        );
        let from = sent_count(&hub);
        let method = Method::DebugClearWatchpoint;
        let cleared =
            test_driver::execute_command(&mut hub, session, &owner, method, watch.clone());
        assert_eq!(cleared.err(), answer, "{again:?}");
        assert_eq!(sent_since(&hub, from), sent, "{again:?}");
    }
}

// Recovery compares only counts both attaches read, keeps first facts
#[test]
fn a_rebuild_compares_only_the_counts_both_attaches_read() {
    use SessionState::{Connected, Detached};
    let (both, neither) = ((Some(4), Some(2)), (None, None));
    let rows = [
        (both, neither, Connected),
        (neither, both, Connected),
        ((None, Some(2)), (Some(4), None), Connected),
        ((None, Some(2)), (None, Some(4)), Detached),
        ((Some(4), None), (Some(2), None), Detached),
        (both, (Some(4), Some(0)), Detached),
    ];
    for (first, again, state) in rows {
        let mut hub = test_hub(vec![probe("a", Some("A"))]);
        let owner = ConnectionCredential::issue();
        let script = |(breakpoints, watchpoints)| ScriptedAttach::Counts(breakpoints, watchpoints);
        hub.workers.script().set_attach(script(first));
        let session = attached_session(&mut hub, &owner);
        let facts = |hub: &SessionHub<ScriptedWorker>| hub.snapshots().remove(0).facts;
        let kept = facts(&hub);
        hub.workers.script().set_attach(script(again));
        test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
        assert_eq!(state_of(&hub, session), state, "{first:?} {again:?}");
        assert_eq!(facts(&hub), kept, "{first:?} {again:?}");
        if state == Detached {
            let word = status_of_session(&hub, session).detached_reason;
            let word = serde_json::to_value(word).unwrap();
            assert_eq!(word, "capability_mismatch");
        }
    }
}

// Number of the event that told of the latest halt
fn halt_event(hub: &mut Scripted, events: &mut Subscription) -> u64 {
    let halted = |event: &&SessionEvent| {
        stored_status(event)
            .is_some_and(|status| matches!(status.execution, CoreExecution::Halted { .. }))
    };
    let told = hub.poll(events).unwrap();
    told.iter().rfind(halted).unwrap().event_seq
}

// Session at a breakpoint whose text on channel 0 was all read
//   return: its halt event as well
fn read_at_a_halt(owner: &ConnectionCredential) -> (Scripted, SessionId, Subscription, u64) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = rtt_flash_session(&mut hub, owner);
    subscribe_ram(&mut hub, session, owner, 0);
    let mut events = recording(&mut hub);
    target_writes(&hub, 0, b"last words");
    let mut hub = halt_by(HaltPath::Breakpoint, hub, session, owner);
    let halt = halt_event(&mut hub, &mut events);
    assert_eq!(hub.rtt_read_halt(session), Some(halt));
    (hub, session, events, halt)
}

// Halt named only once a drain of every channel left budget over:
// not after a full one, nor after the one-channel catch-up of a command
#[test]
fn a_halt_counts_as_read_only_after_a_short_drain() {
    const FULL: usize = RTT_DRAIN_BYTES_PER_TICK;
    for path in HALT_PATHS {
        for waiting in [0, FULL - 1, FULL, 2 * FULL + 1] {
            let row = format!("{path:?} {waiting}");
            let owner = ConnectionCredential::issue();
            let (mut hub, session) = waiting_rtt_session(&owner);
            let mut events = recording(&mut hub);
            target_writes(&hub, 0, &vec![b'x'; waiting]);
            let mut hub = halt_by(path, hub, session, &owner);
            let halt = halt_event(&mut hub, &mut events);
            let drains = match path {
                // The halting tick drains every channel itself
                HaltPath::Breakpoint => waiting / FULL,
                HaltPath::Command => waiting.saturating_sub(FULL) / FULL + 1,
                HaltPath::WaitedCommand | HaltPath::Status => waiting / FULL + 1,
            };
            for _ in 0..drains {
                assert_eq!(hub.rtt_read_halt(session), None, "{row}");
                assert_eq!(next_drain(&mut hub, session), NextDrain::Ran, "{row}");
            }
            assert_eq!(hub.rtt_read_halt(session), Some(halt), "{row}");
            halted_tick(&mut hub, session);
            assert_eq!(hub.rtt_read_halt(session), Some(halt), "{row}");
            let (bytes, _, _) = read_rtt(&mut hub, session, &owner, 0, 0);
            assert_eq!(bytes.len(), waiting, "{row}");
        }
    }
}

// Budget shared by two channels: spent on the first, or by both
// together, it proves nothing about the second
#[test]
fn a_halt_counts_as_read_only_with_every_channel_empty() {
    const FULL: usize = RTT_DRAIN_BYTES_PER_TICK;
    for (first, second) in [(FULL, 0), (FULL - 1, 1), (0, FULL)] {
        let owner = ConnectionCredential::issue();
        let (mut hub, session) = waiting_rtt_session(&owner);
        subscribe_ram(&mut hub, session, &owner, 1);
        target_writes(&hub, 0, &vec![b'x'; first]);
        target_writes(&hub, 1, &vec![b'y'; second]);
        let mut hub = halt_by(HaltPath::Breakpoint, hub, session, &owner);
        assert_eq!(hub.rtt_read_halt(session), None, "{first} {second}");
        assert_eq!(next_drain(&mut hub, session), NextDrain::Ran);
        assert!(hub.rtt_read_halt(session).is_some(), "{first} {second}");
    }
}

// Drains before the halt covered both channels, the one-channel catch-up
// of the halt command, or of the tick after one that waited, says nothing
// about the other
#[test]
fn a_one_channel_catch_up_leaves_the_halt_unread() {
    for path in [HaltPath::Command, HaltPath::WaitedCommand] {
        let owner = ConnectionCredential::issue();
        let (mut hub, session) = waiting_rtt_session(&owner);
        subscribe_ram(&mut hub, session, &owner, 1);
        let from = sent_count(&hub);
        tick(&mut hub, session);
        assert_eq!(rtt_polls(&sent_since(&hub, from)).len(), 2);
        for channel in [0, 1] {
            target_writes(&hub, channel, b"last words");
        }
        let from = sent_count(&hub);
        let mut hub = halt_by(path, hub, session, &owner);
        let owed = hub.catch_up_owed(session).unwrap();
        assert_eq!(owed, matches!(path, HaltPath::WaitedCommand), "{path:?}");
        if owed {
            halted_tick(&mut hub, session);
        }
        assert_eq!(rtt_polls(&sent_since(&hub, from)).len(), 1, "{path:?}");
        assert_eq!(hub.rtt_read_halt(session), None, "{path:?}");
        drain_run(&mut hub, session, path);
        assert!(hub.rtt_read_halt(session).is_some(), "{path:?}");
    }
}

// Drain that failed with the handle kept proves nothing, nor does a
// drain while a subscribed channel is missing from the block
#[test]
fn a_failed_drain_or_a_missing_channel_leaves_the_halt_unread() {
    let owner = ConnectionCredential::issue();
    let (hub, session) = waiting_rtt_session(&owner);
    hub.workers.script().rtt().poll_error = Some(rtt_refusal(WorkerErrorCode::AccessFault));
    let mut hub = halt_by(HaltPath::Breakpoint, hub, session, &owner);
    let (_, _, attached) = test_driver::rtt_window(&mut hub, session, &owner, 0, 0).unwrap();
    assert!(attached);
    assert_eq!(hub.rtt_read_halt(session), None);

    let (mut hub, session) = waiting_rtt_session(&owner);
    subscribe_ram(&mut hub, session, &owner, 1);
    let reset = WorkerCommand::Reset;
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugReset, reset).unwrap();
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0])));
    tick(&mut hub, session);
    let from = sent_count(&hub);
    let mut hub = halt_by(HaltPath::Breakpoint, hub, session, &owner);
    drain_run(&mut hub, session, HaltPath::Breakpoint);
    assert_eq!(rtt_polls(&sent_since(&hub, from)).len(), 1);
    assert_eq!(hub.rtt_read_halt(session), None);
}

// Every command that may run or reset the core, whatever its outcome
#[test]
fn a_command_that_may_run_the_core_forgets_the_read_halt() {
    let reset_halt = WorkerCommand::ResetHalt { timeout_ms: 100 };
    for (method, command) in [
        (Method::DebugRun, WorkerCommand::Run),
        (Method::DebugStep, WorkerCommand::Step),
        (Method::DebugReset, WorkerCommand::Reset),
        (Method::DebugResetHalt, reset_halt),
        (Method::FlashProgram, program_command()),
        (Method::FlashErase, main_erase()),
    ] {
        let owner = ConnectionCredential::issue();
        let (mut hub, session, _, _) = read_at_a_halt(&owner);
        let token = erase_token("STM32F072RB", FlashRegion::Main);
        let token = (method == Method::FlashErase).then_some(&token);
        let sent = command.clone();
        test_driver::execute_authorized(&mut hub, session, &owner, method, sent, token).unwrap();
        assert_eq!(hub.rtt_read_halt(session), None, "{command:?}");
    }
    // Forgotten when sent, kept by a command that cannot run the core
    let owner = ConnectionCredential::issue();
    let (mut hub, session, _, halt) = read_at_a_halt(&owner);
    let read = read_word();
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugReadMemory, read).unwrap();
    assert_eq!(hub.rtt_read_halt(session), Some(halt));
    hub.begin_command(session, &owner, Method::DebugRun, &WorkerCommand::Run)
        .unwrap();
    assert_eq!(hub.rtt_read_halt(session), None);
}

// Core that ran, was reset or lost its worker with no command of ours
#[test]
fn a_core_that_may_have_run_unseen_forgets_the_read_halt() {
    let seen = |run_state, stop_reason, reset_seen| WorkerReply::Status {
        run_state,
        stop_reason,
        reset_seen,
        semihosting: None,
        watchpoints: Vec::new(),
    };
    let breakpoint = Some(StopReason::Breakpoint);
    for status in [
        seen(WorkerRunState::Running, None, false),
        seen(WorkerRunState::LockedUp, None, false),
        seen(WorkerRunState::Running, None, true),
        seen(WorkerRunState::Halted, breakpoint, true),
    ] {
        let owner = ConnectionCredential::issue();
        let (mut hub, session, mut events, halt) = read_at_a_halt(&owner);
        hub.workers.script().set_status(Ok(status.clone()));
        test_driver::refresh_status(&mut hub, session, &owner).unwrap();
        assert_eq!(hub.rtt_read_halt(session), None, "{status:?}");
        if hub.halted(session).unwrap() {
            // Drains after the reset are of its own event
            let reset = halt_event(&mut hub, &mut events);
            let still = seen(WorkerRunState::Halted, breakpoint, false);
            hub.workers.script().set_status(Ok(still));
            halted_ticks(&mut hub, session, 2);
            assert!(reset > halt);
            assert_eq!(hub.rtt_read_halt(session), Some(reset), "{status:?}");
        } else {
            if matches!(status, WorkerReply::Status { reset_seen, .. } if reset_seen) {
                // Running core is read again, its text is of no halt
                let running = seen(WorkerRunState::Running, None, false);
                hub.workers.script().set_status(Ok(running));
                let from = sent_count(&hub);
                tick(&mut hub, session);
                tick(&mut hub, session);
                assert!(!rtt_polls(&sent_since(&hub, from)).is_empty());
                assert_eq!(hub.rtt_read_halt(session), None, "{status:?}");
            }
            // The next halt is read again, under its own number
            let mut hub = halt_by(HaltPath::Status, hub, session, &owner);
            let next = halt_event(&mut hub, &mut events);
            drain_run(&mut hub, session, HaltPath::Status);
            assert!(next > halt);
            assert_eq!(hub.rtt_read_halt(session), Some(next), "{status:?}");
        }
    }
    let owner = ConnectionCredential::issue();
    let (mut hub, session, _, _) = read_at_a_halt(&owner);
    test_driver::handle_loss(&mut hub, session, HubLoss::WorkerCrashed).unwrap();
    assert!(hub.halted(session).unwrap());
    tick(&mut hub, session);
    drain_run(&mut hub, session, HaltPath::Status);
    assert_eq!(hub.rtt_read_halt(session), None);
}

// Halt command on the halted core changes nothing: no event of its own,
// the first one still names the read halt
#[test]
fn a_halt_of_a_halted_core_keeps_the_event_that_names_it() {
    let owner = ConnectionCredential::issue();
    let (hub, session, mut events, halt) = read_at_a_halt(&owner);
    let mut hub = halt_by(HaltPath::Command, hub, session, &owner);
    let told = hub.poll(&mut events).unwrap();
    assert!(told.iter().all(|event| stored_status(event).is_none()));
    assert_eq!(hub.rtt_read_halt(session), Some(halt));
}

// Attach to a halted core tells of no halt, nor does a halt command on it:
// the next halt that changes the state is the first one named, once read
#[test]
fn a_halt_no_event_told_of_is_named_by_the_next_one() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    hub.workers.script().set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    let attach = attach_command();
    let session = test_driver::attach_target(&mut hub, "a", &owner, attach).unwrap();
    assert!(hub.halted(session).unwrap());
    hub.workers.script().rtt().attach = Some(Ok(rtt_channels(&[0])));
    subscribe_ram(&mut hub, session, &owner, 0);
    drain_run(&mut hub, session, HaltPath::Status);
    assert_eq!(hub.rtt_read_halt(session), None);
    let mut events = recording(&mut hub);
    let mut hub = halt_by(HaltPath::Command, hub, session, &owner);
    let quiet = hub.poll(&mut events).unwrap();
    assert!(quiet.iter().all(|event| stored_status(event).is_none()));
    drain_run(&mut hub, session, HaltPath::Command);
    assert_eq!(hub.rtt_read_halt(session), None);

    let step = WorkerCommand::Step;
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugStep, step).unwrap();
    let told = halt_event(&mut hub, &mut events);
    assert_eq!(hub.rtt_read_halt(session), None);
    drain_run(&mut hub, session, HaltPath::Command);
    assert_eq!(hub.rtt_read_halt(session), Some(told));
}

// Drain before a step is not of the step's halt, the one after it is
// A refused run may have run the core, so the halt stays forgotten
#[test]
fn a_step_is_read_by_the_drain_after_it_and_a_refused_run_by_none() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session, mut events, halt) = read_at_a_halt(&owner);
    let step = WorkerCommand::Step;
    test_driver::execute_command(&mut hub, session, &owner, Method::DebugStep, step).unwrap();
    let stepped = halt_event(&mut hub, &mut events);
    assert!(stepped > halt);
    assert_eq!(hub.rtt_read_halt(session), None);
    drain_run(&mut hub, session, HaltPath::Command);
    assert_eq!(hub.rtt_read_halt(session), Some(stepped));

    let run = hub
        .begin_command(session, &owner, Method::DebugRun, &WorkerCommand::Run)
        .unwrap();
    let refused = CommandOutcome::Refused(rtt_refusal(WorkerErrorCode::AccessFault));
    hub.complete_command(session, run, refused).unwrap();
    assert!(hub.halted(session).unwrap());
    drain_run(&mut hub, session, HaltPath::Status);
    assert_eq!(hub.rtt_read_halt(session), None);
}

// New channel is read before the halt counts again, a second client or
// a channel that goes changes nothing, the last one ends it
#[test]
fn a_new_channel_is_read_before_the_halt_counts_again() {
    let (owner, observer) = (ConnectionCredential::issue(), ConnectionCredential::issue());
    let (mut hub, session, _, halt) = read_at_a_halt(&owner);
    subscribe_ram(&mut hub, session, &observer, 0);
    assert_eq!(hub.rtt_read_halt(session), Some(halt));
    target_writes(&hub, 1, b"other");
    subscribe_ram(&mut hub, session, &owner, 1);
    assert_eq!(hub.rtt_read_halt(session), None);
    drain_run(&mut hub, session, HaltPath::Breakpoint);
    assert_eq!(hub.rtt_read_halt(session), Some(halt));
    let (bytes, _, _) = read_rtt(&mut hub, session, &owner, 1, 0);
    assert_eq!(bytes, b"other");
    let who = owner.connection_id();
    hub.rtt_unsubscribe(session, who, 1).unwrap();
    assert_eq!(hub.rtt_read_halt(session), Some(halt));
    hub.rtt_unsubscribe(session, who, 0).unwrap();
    hub.rtt_unsubscribe(session, observer.connection_id(), 0)
        .unwrap();
    assert_eq!(hub.rtt_read_halt(session), None);
}

// Access that subscribes channel 1 while a drain is under way
// (planned, its result not yet applied)
struct SubscribesMidDrain<'a> {
    hub: &'a mut Scripted,
    session: SessionId,
    who: ConnectionId,
    accesses: usize,
}

impl HubAccess<ScriptedWorker> for SubscribesMidDrain<'_> {
    type Door = NoDoor;

    fn with<R>(&mut self, f: impl FnOnce(&mut SessionHub<ScriptedWorker>) -> R) -> R {
        // Begin, plan, then the finish
        self.accesses += 1;
        let (session, who, now) = (self.session, self.who, self.accesses == 3);
        (&mut *self.hub).with(|h| {
            if now {
                h.rtt_subscribe(session, who, 1, RttScan::Ram).unwrap();
            }
            f(h)
        })
    }

    fn discover(&mut self) -> Result<Vec<ProbeRecord>, DiscoveryFailure> {
        (&mut *self.hub).discover()
    }

    fn start(&mut self, probe: &ProbeRecord) -> Result<ScriptedWorker, WorkerError> {
        (&mut *self.hub).start(probe)
    }

    fn wait_deadlines(&self) -> WaitDeadlines {
        self.hub.wait_deadlines
    }
}

// Drain planned before a channel was subscribed says nothing about it
#[test]
fn a_channel_subscribed_mid_drain_leaves_the_halt_unread() {
    let owner = ConnectionCredential::issue();
    let (hub, session) = waiting_rtt_session(&owner);
    let mut hub = halt_by(HaltPath::Status, hub, session, &owner);
    target_writes(&hub, 1, b"not read yet");
    let from = sent_count(&hub);
    let mut access = SubscribesMidDrain {
        hub: &mut hub,
        session,
        who: owner.connection_id(),
        accesses: 0,
    };
    let drain = exchange_next_drain(&mut access, session).unwrap();
    assert_eq!((drain, access.accesses), (NextDrain::Ran, 3));
    let sent = sent_since(&hub, from);
    assert_eq!(rtt_polls(&sent), [(0, RTT_DRAIN_BYTES_PER_TICK)]);
    assert_eq!(hub.rtt_read_halt(session), None);
}

// What the hub reads after a flash in the reset-halt rows
enum Then {
    Reset,
    Read,
    NotReset,
}

// What the worker answers a flash in the reset-halt rows
enum FlashAnswer {
    Reply(WorkerReply),
    Failed(WorkerError),
    Refused,
}

// Flash from a user halt whose status after it reads a breakpoint
// Gives the stop reason after the flash and whether the hub holds the
// core at its reset (nothing run since)
fn flashed_from_a_user_halt(method: Method, answer: FlashAnswer) -> (CoreExecution, bool) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = halted_flash_session(&mut hub, &owner);
    let script = hub.workers.script().clone();
    let erase = method == Method::FlashErase;
    match answer {
        FlashAnswer::Reply(reply) if erase => script.set_erase_reply(reply),
        FlashAnswer::Reply(reply) => script.set_program_reply(reply),
        FlashAnswer::Failed(error) => script.set_program_error(Some(error)),
        FlashAnswer::Refused => script.set_refuse_flash(true),
    }
    script.set_status(Ok(WorkerReply::Status {
        run_state: WorkerRunState::Halted,
        stop_reason: Some(StopReason::Breakpoint),
        reset_seen: false,
        semihosting: None,
        watchpoints: Vec::new(),
    }));
    let command = if erase {
        main_erase()
    } else {
        let mut command = program_command();
        if let WorkerCommand::FlashProgram { reset, .. } = &mut command {
            *reset = opi_protocol::ResetAfterProgram::Halt;
        }
        command
    };
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    let token = erase.then_some(&token);
    let _ = test_driver::execute_authorized(&mut hub, session, &owner, method, command, token);
    (
        execution_now(&hub, session),
        hub.runtime(session).unwrap().not_run_since_reset,
    )
}

// After a reset a poll saw, the firmware may have run; a verify that only
// read keeps the core at that reset and does not say it has not run since
#[test]
fn a_verify_that_kept_the_core_after_a_reset_a_poll_saw_does_not_say_it_has_not_run() {
    let at_reset = CoreExecution::Halted {
        stop_reason: StopReason::Reset,
    };
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let session = semihosting_session(&mut hub, &owner);
    let script = Arc::clone(hub.workers.script());
    script.set_status(Ok(reset_reply(WorkerRunState::Halted)));
    poll_once(&mut hub, session);
    assert_eq!(execution_now(&hub, session), at_reset);
    assert!(!hub.runtime(session).unwrap().not_run_since_reset);
    script.set_status(Ok(halted_with(StopReason::Breakpoint, None)));
    let verify = verify_command();
    test_driver::execute_command(
        &mut hub,
        session,
        &owner,
        Method::FlashVerify,
        verify.clone(),
    )
    .unwrap();
    assert!(script.commands().contains(&verify));
    assert_eq!(execution_now(&hub, session), at_reset);
    assert!(!hub.runtime(session).unwrap().not_run_since_reset);
}

// Flash result whose reset-halt fact is `reset_halted`
fn flash_result_at(reset_halted: bool, warnings: &[&str]) -> WorkerReply {
    WorkerReply::FlashResult {
        bytes_written: 1,
        outcome: opi_protocol::FlashOutcome::Programmed,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: warnings.iter().map(|line| (*line).to_owned()).collect(),
        verify_effect: None,
        reset_halted,
    }
}

// A flash reads `reset`, and holds the core at its reset, only when its
// result says the core sits at a reset halt; any other result keeps the
// halt reason the status read, and a reply with no result never says reset
#[test]
fn a_flash_reads_reset_only_when_its_reply_says_the_core_sits_at_its_reset() {
    // Read: the status's reason; NotReset: any reason but reset (the
    // hub may read no status after a reply with no fact)
    use Then::{NotReset, Read, Reset};
    let reset = CoreExecution::Halted {
        stop_reason: StopReason::Reset,
    };
    let read = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    let fallback = opi_protocol::FALLBACK_ERASE_WARNING;
    let program = Method::FlashProgram;
    let erase = Method::FlashErase;
    for (row, method, answer, then) in [
        // Program asked to halt, its reset halt worked or failed
        (
            "program at reset",
            program,
            FlashAnswer::Reply(flash_result_at(true, &[])),
            Reset,
        ),
        (
            "program, reset halt failed",
            program,
            FlashAnswer::Reply(flash_result_at(false, &["reset halt failed"])),
            Read,
        ),
        // No fact
        (
            "program timed out",
            program,
            FlashAnswer::Failed(WorkerError::Timeout),
            NotReset,
        ),
        ("program refused", program, FlashAnswer::Refused, NotReset),
        // A finished erase ran its routine after any reset
        (
            "keep-core erase",
            erase,
            FlashAnswer::Reply(flash_result_at(false, &[])),
            Read,
        ),
        (
            "fallback erase",
            erase,
            FlashAnswer::Reply(flash_result_at(false, &[fallback])),
            Read,
        ),
        ("erase refused", erase, FlashAnswer::Refused, NotReset),
    ] {
        let (execution, held) = flashed_from_a_user_halt(method, answer);
        match then {
            Reset => assert_eq!((execution, held), (reset, true), "{row}"),
            Read => assert_eq!((execution, held), (read, false), "{row}"),
            NotReset => {
                assert_ne!(execution, reset, "{row}");
                assert!(!held, "{row}");
            }
        }
    }
}

// Halted poll interval no tick of a test reaches
const UNDUE_HALTED_POLL: Duration = Duration::from_hours(1);
// Short halted poll interval a test waits past
const SHORT_HALTED_POLL: Duration = Duration::from_millis(200);
// Drains a halt record waits for at most (held text is none or one short)
const HALT_DRAINS: usize = 3;

// Sequence number and core state of each state event since the last poll
fn states_told(hub: &mut Scripted, events: &mut Subscription) -> Vec<(u64, CoreExecution)> {
    state_changes(&hub.poll(events).unwrap())
}

// Sequence number and core state of each state event in the list
fn state_changes(told: &[SessionEvent]) -> Vec<(u64, CoreExecution)> {
    told.iter()
        .filter(|event| matches!(event.kind, SessionEventKind::StateChanged { .. }))
        .filter_map(|event| stored_status(event).map(|status| (event.event_seq, status.execution)))
        .collect()
}

// Halt record once a halted tick and the drains a halt owes have run
// (the tick attaches again after a command that ended the handle)
fn read_halt_once_drained(hub: &mut Scripted, session: SessionId) -> Option<u64> {
    hub.set_halted_poll(Duration::ZERO);
    tick(hub, session);
    for _ in 0..HALT_DRAINS {
        if hub.rtt_read_halt(session).is_some() || next_drain(hub, session) != NextDrain::Ran {
            break;
        }
    }
    hub.rtt_read_halt(session)
}

// A command that runs the core and ends with it halted as before is told
// as a halt: one state event, and once drained the halt record names it
#[test]
fn a_command_that_runs_the_core_and_ends_at_the_same_stop_is_told_as_a_halt() {
    let reset_halt = WorkerCommand::ResetHalt { timeout_ms: 100 };
    // A flash or a verify that ran code ends the handle and this session
    // knows no block to try, a reset halt leaves the core not run since the
    // reset: none of these halts is read here (the rpc test reads a flash's)
    for (method, command, read) in [
        (Method::DebugStep, WorkerCommand::Step, true),
        (Method::FlashProgram, program_command(), false),
        (Method::FlashVerify, verify_command(), false),
        (Method::DebugResetHalt, reset_halt, false),
    ] {
        let row = format!("{command:?}");
        let owner = ConnectionCredential::issue();
        let (mut hub, session, mut events, first) = read_at_a_halt(&owner);
        let script = Arc::clone(hub.workers.script());
        script.set_status(Ok(halted_status(StopReason::Breakpoint)));
        if method == Method::FlashVerify {
            script.set_program_reply(WorkerReply::FlashResult {
                bytes_written: 0,
                outcome: opi_protocol::FlashOutcome::Verified,
                restarted: false,
                rtt_control_block: None,
                lowest_address: None,
                warnings: vec![opi_protocol::VERIFY_RAN_WARNING.to_owned()],
                verify_effect: Some(opi_protocol::VerifyEffect::Algorithm),
                reset_halted: false,
            });
        }
        // The first run of the command sets the stop it ends at, the
        // second ends at that same stop
        let again = command.clone();
        test_driver::execute_authorized(&mut hub, session, &owner, method, again, None).unwrap();
        read_halt_once_drained(&mut hub, session);
        let first = states_told(&mut hub, &mut events)
            .last()
            .map_or(first, |(seq, _)| *seq);
        let stop = status_of_session(&hub, session).execution;
        test_driver::execute_authorized(&mut hub, session, &owner, method, command, None).unwrap();
        let polled = hub.poll(&mut events).unwrap();
        // The state event comes after the operation result
        let result_at = polled
            .iter()
            .position(|event| matches!(event.kind, SessionEventKind::OperationResult { .. }));
        let state_at = polled
            .iter()
            .position(|event| matches!(event.kind, SessionEventKind::StateChanged { .. }));
        assert!(
            result_at.is_some() && result_at < state_at,
            "{row}: {result_at:?} {state_at:?}"
        );
        let told = state_changes(&polled);
        let states: Vec<CoreExecution> = told.iter().map(|(_, state)| *state).collect();
        assert_eq!(states, vec![stop], "{row}");
        let (halt, _) = told[0];
        assert!(halt > first, "{row}");
        let named = read.then_some(halt);
        assert_eq!(read_halt_once_drained(&mut hub, session), named, "{row}");
    }
}

// A step from a halt to a new stop is told once
#[test]
fn a_step_from_a_halt_to_a_new_stop_is_told_once() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session, mut events, _) = read_at_a_halt(&owner);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Step)));
    execute(
        &mut hub,
        session,
        &owner,
        Method::DebugStep,
        WorkerCommand::Step,
    );
    let states: Vec<CoreExecution> = states_told(&mut hub, &mut events)
        .into_iter()
        .map(|(_, state)| state)
        .collect();
    let stepped = CoreExecution::Halted {
        stop_reason: StopReason::Step,
    };
    assert_eq!(states, vec![stepped]);
}

// A flash refused or cancelled on a halted core, then a status poll and a
// halt that find the core as it was: none of them is told as a halt, and
// no halt record is set
#[test]
fn a_refused_or_cancelled_flash_on_a_halted_core_is_not_told_as_a_halt() {
    let grant = MutationGrant {
        erase_token: Some(erase_token("STM32F072RB", FlashRegion::Main)),
        acceptance: None,
    };
    for outcome in [
        CommandOutcome::Refused(WorkerError::Expired),
        CommandOutcome::Cancelled(None),
    ] {
        let row = format!("{outcome:?}");
        let owner = ConnectionCredential::issue();
        let (mut hub, session, mut events, _) = read_at_a_halt(&owner);
        hub.workers
            .script()
            .set_status(Ok(halted_status(StopReason::Breakpoint)));
        let pending = hub
            .begin_authorized_command(
                session,
                &owner,
                Method::FlashProgram,
                &program_command(),
                Some(&grant),
                None,
            )
            .unwrap();
        hub.complete_command(session, pending, outcome).unwrap();
        assert_eq!(states_told(&mut hub, &mut events), vec![], "{row}: flash");
        // Two halted ticks: a first one may only start the interval
        hub.set_halted_poll(Duration::ZERO);
        let from = sent_count(&hub);
        tick(&mut hub, session);
        tick(&mut hub, session);
        let sent = sent_since(&hub, from);
        assert!(sent.contains(&WorkerCommand::Status), "{row}: {sent:?}");
        assert_eq!(states_told(&mut hub, &mut events), vec![], "{row}: status");
        execute(
            &mut hub,
            session,
            &owner,
            Method::DebugHalt,
            WorkerCommand::Halt { timeout_ms: 100 },
        );
        assert_eq!(states_told(&mut hub, &mut events), vec![], "{row}: halt");
        assert_eq!(read_halt_once_drained(&mut hub, session), None, "{row}");
    }
}

// Subscribed session at the ELF block in AXI SRAM, reset, then halted at
// boot with no handle and its text in the ring, halted poll unset
fn halted_at_boot(owner: &ConnectionCredential) -> (Scripted, SessionId) {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, owner, Some(AXI_BLOCK));
    reset(&mut hub, session, owner);
    target_writes(&hub, 0, &held_at_halt());
    let hub = halt_with_no_handle(HaltPath::Status, hub, session, owner);
    (hub, session)
}

// One tick and the drain run it starts, what it sent
fn tick_and_drain(hub: &mut Scripted, session: SessionId) -> Vec<WorkerCommand> {
    let from = sent_count(hub);
    tick(hub, session);
    drain_run(hub, session, HaltPath::Status);
    sent_since(hub, from)
}

// The first halted tick reads status and tries the known block, so the
// text is read long before the halted poll interval
#[test]
fn the_first_halted_tick_tries_the_known_block() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = halted_at_boot(&owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    let sent = tick_and_drain(&mut hub, session);
    assert_eq!(sent.first(), Some(&WorkerCommand::Status), "{sent:?}");
    one_try_at(&sent, AXI_BLOCK);
    ends_halted_with_the_backlog(&mut hub, session, &owner, "first tick");
}

// No early try with the halted poll unset: the halted core is not asked
#[test]
fn no_early_try_with_the_halted_poll_unset() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = halted_at_boot(&owner);
    let sent = tick_and_drain(&mut hub, session);
    assert!(sent.is_empty(), "{sent:?}");
}

// Nothing owed, the first halted tick only starts the interval: with the
// handle attached, with nobody subscribed, and once the one known block
// was tried
#[test]
fn a_halted_tick_with_no_try_owed_asks_the_core_nothing() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
    let mut hub = halt_by(HaltPath::Status, hub, session, &owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    let sent = tick_and_drain(&mut hub, session);
    assert!(!sent.contains(&WorkerCommand::Status), "attached: {sent:?}");
    assert!(attach_scans(&sent).is_empty(), "attached: {sent:?}");

    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
    hub.rtt_unsubscribe(session, owner.connection_id(), 0)
        .unwrap();
    reset(&mut hub, session, &owner);
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    let sent = tick_and_drain(&mut hub, session);
    assert!(sent.is_empty(), "nobody subscribes: {sent:?}");

    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, Some(AXI_BLOCK));
    reset(&mut hub, session, &owner);
    blocks_at(&hub, Vec::new());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    one_try_at(&tick_and_drain(&mut hub, session), AXI_BLOCK);
    let sent = tick_and_drain(&mut hub, session);
    assert!(sent.is_empty(), "all tried: {sent:?}");
}

// A command holding the slot on the first halted tick goes first: that
// tick sends nothing, the try goes out on a later tick
#[test]
fn a_command_on_the_first_halted_tick_goes_before_the_try() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = halted_at_boot(&owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    let pending = hub
        .begin_command(session, &owner, Method::DebugReadMemory, &read_word())
        .unwrap();
    let sent = tick_and_drain(&mut hub, session);
    assert!(sent.is_empty(), "{sent:?}");
    hub.complete_command(session, pending, CommandOutcome::Succeeded(None))
        .unwrap();
    let sent = tick_and_drain(&mut hub, session);
    one_try_at(&sent, AXI_BLOCK);
}

// Two known blocks: the second is tried one halted interval after the
// first, not on the next tick
#[test]
fn a_second_known_block_is_tried_one_halted_interval_later() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, Some(ELF_BLOCK));
    reset(&mut hub, session, &owner);
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    hub.set_halted_poll(SHORT_HALTED_POLL);
    one_try_at(&tick_and_drain(&mut hub, session), ELF_BLOCK);
    let sent = tick_and_drain(&mut hub, session);
    assert!(attach_scans(&sent).is_empty(), "{sent:?}");
    std::thread::sleep(SHORT_HALTED_POLL);
    one_try_at(&tick_and_drain(&mut hub, session), AXI_BLOCK);
}

// A step on a core halted for over one halted interval: the first try
// after it starts a new interval, so the second known block waits one
// interval after that try, not the next tick
#[test]
fn a_second_block_after_a_step_waits_one_interval_after_the_first_try() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = found_at_axi(&mut hub, &owner, Some(ELF_BLOCK));
    reset(&mut hub, session, &owner);
    target_writes(&hub, 0, &held_at_halt());
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    // The blocks are gone, so no try leaves a handle
    blocks_at(&hub, Vec::new());
    hub.set_halted_poll(SHORT_HALTED_POLL);
    one_try_at(&tick_and_drain(&mut hub, session), ELF_BLOCK);
    std::thread::sleep(SHORT_HALTED_POLL);
    one_try_at(&tick_and_drain(&mut hub, session), AXI_BLOCK);
    // The earlier halt's last try is over one interval old at the step
    std::thread::sleep(SHORT_HALTED_POLL);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Fault)));
    test_driver::execute_authorized(
        &mut hub,
        session,
        &owner,
        Method::DebugStep,
        WorkerCommand::Step,
        None,
    )
    .unwrap();
    assert!(hub.halted(session).unwrap());
    let sent = tick_and_drain(&mut hub, session);
    assert_eq!(sent.first(), Some(&WorkerCommand::Status), "{sent:?}");
    one_try_at(&sent, ELF_BLOCK);
    let sent = tick_and_drain(&mut hub, session);
    assert!(sent.is_empty(), "{sent:?}");
    std::thread::sleep(SHORT_HALTED_POLL);
    one_try_at(&tick_and_drain(&mut hub, session), AXI_BLOCK);
}

// A core halted again with no poll seeing it run (a flash that ends
// halted, a step on a halted core) owes a new first try: the next tick
// tries the known block, long before the halted poll interval
#[test]
fn a_core_halted_again_unseen_gets_its_first_try_on_the_next_tick() {
    for (method, command) in [
        (Method::FlashProgram, program_command()),
        (Method::DebugStep, WorkerCommand::Step),
    ] {
        let row = format!("{command:?}");
        let owner = ConnectionCredential::issue();
        let (mut hub, session) = halted_at_boot(&owner);
        // The block is gone, so the first try leaves no handle
        blocks_at(&hub, Vec::new());
        hub.set_halted_poll(UNDUE_HALTED_POLL);
        one_try_at(&tick_and_drain(&mut hub, session), AXI_BLOCK);
        assert!(
            attach_scans(&tick_and_drain(&mut hub, session)).is_empty(),
            "{row}"
        );
        blocks_at(&hub, vec![AXI_BLOCK]);
        hub.workers
            .script()
            .set_status(Ok(halted_status(StopReason::Fault)));
        let from = sent_count(&hub);
        test_driver::execute_authorized(&mut hub, session, &owner, method, command, None).unwrap();
        let by_command = sent_since(&hub, from);
        assert!(hub.halted(session).unwrap(), "{row}");
        let sent = tick_and_drain(&mut hub, session);
        assert_eq!(
            sent.first(),
            Some(&WorkerCommand::Status),
            "{row}: {by_command:?} then {sent:?}"
        );
        assert_eq!(attach_scans(&sent), [exact(AXI_BLOCK)], "{row}");
    }
}

// Steps a step loop takes
const LOOP_STEPS: usize = 200;

// Session at a breakpoint, all text read, as read_at_a_halt, then a flash
// erase sent and answered by the worker as given, the core read at stop
fn erase_answered(
    owner: &ConnectionCredential,
    warnings: Vec<String>,
    stop: StopReason,
) -> (Scripted, SessionId, Subscription, u64) {
    let (mut hub, session, events, first) = read_at_a_halt(owner);
    let script = Arc::clone(hub.workers.script());
    script.set_status(Ok(halted_status(stop)));
    script.set_erase_reply(WorkerReply::erased(warnings));
    let token = erase_token("STM32F072RB", FlashRegion::Main);
    test_driver::execute_authorized(
        &mut hub,
        session,
        owner,
        Method::FlashErase,
        main_erase(),
        Some(&token),
    )
    .unwrap();
    (hub, session, events, first)
}

// An erase that kept the core (registers written back) is no new halt at
// the same stop: no state event and no read halt; read at another stop it
// is told once
#[test]
fn a_kept_erase_is_told_only_when_the_stop_changed() {
    let owner = ConnectionCredential::issue();
    let kept = StopReason::Breakpoint;
    let (mut hub, session, mut events, _) = erase_answered(&owner, Vec::new(), kept);
    assert_eq!(states_told(&mut hub, &mut events), vec![]);
    assert_eq!(read_halt_once_drained(&mut hub, session), None);

    let (mut hub, _, mut events, _) = erase_answered(&owner, Vec::new(), StopReason::Step);
    let states: Vec<CoreExecution> = states_told(&mut hub, &mut events)
        .into_iter()
        .map(|(_, state)| state)
        .collect();
    let moved = CoreExecution::Halted {
        stop_reason: StopReason::Step,
    };
    assert_eq!(states, vec![moved]);
}

// A fallback erase reset the core, so its halt at the same stop is told
// once
#[test]
fn a_fallback_erase_at_the_same_stop_is_told_as_a_halt() {
    let owner = ConnectionCredential::issue();
    let fallback = vec![opi_protocol::FALLBACK_ERASE_WARNING.to_owned()];
    let stop = StopReason::Breakpoint;
    let (mut hub, _, mut events, _) = erase_answered(&owner, fallback, stop);
    let states: Vec<CoreExecution> = states_told(&mut hub, &mut events)
        .into_iter()
        .map(|(_, state)| state)
        .collect();
    assert_eq!(states, vec![CoreExecution::Halted { stop_reason: stop }]);
}

// A verify that only read the flash ran nothing: no state event
#[test]
fn a_verify_that_only_read_is_not_told_as_a_halt() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session, mut events, _) = read_at_a_halt(&owner);
    let script = Arc::clone(hub.workers.script());
    script.set_status(Ok(halted_status(StopReason::Breakpoint)));
    script.set_program_reply(WorkerReply::FlashResult {
        bytes_written: 0,
        outcome: opi_protocol::FlashOutcome::Verified,
        restarted: false,
        rtt_control_block: None,
        lowest_address: None,
        warnings: Vec::new(),
        verify_effect: Some(opi_protocol::VerifyEffect::None),
        reset_halted: false,
    });
    execute(
        &mut hub,
        session,
        &owner,
        Method::FlashVerify,
        verify_command(),
    );
    assert_eq!(states_told(&mut hub, &mut events), vec![]);
}

// A program whose run reset failed still ran the core: at the same stop
// it is told once
#[test]
fn a_program_whose_reset_failed_at_the_same_stop_is_told_once() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session, mut events, _) = read_at_a_halt(&owner);
    let stop = status_of_session(&hub, session).execution;
    let pending = hub
        .begin_authorized_command(
            session,
            &owner,
            Method::FlashProgram,
            &program_command(),
            None,
            None,
        )
        .unwrap();
    let error = super::runtime::CodedError {
        code: -32028,
        data: opi_protocol::RpcErrorData::default(),
    };
    let outcome = CommandOutcome::FinishedWithError(Some(stop), Box::new(error));
    hub.complete_command(session, pending, outcome).unwrap();
    let states: Vec<CoreExecution> = states_told(&mut hub, &mut events)
        .into_iter()
        .map(|(_, state)| state)
        .collect();
    assert_eq!(states, vec![stop]);
}

// The halt record of a same-stop step names its event only once every
// drain after it ran: none before the first, none while more than a
// drain's worth waits
#[test]
fn a_same_stop_halt_is_read_only_after_the_last_drain() {
    for waiting in [0, 2 * RTT_DRAIN_BYTES_PER_TICK + 1] {
        let owner = ConnectionCredential::issue();
        let (mut hub, session, mut events, _) = read_at_a_halt(&owner);
        hub.workers
            .script()
            .set_status(Ok(halted_status(StopReason::Step)));
        // The first step sets the step stop, the second ends at it
        execute(
            &mut hub,
            session,
            &owner,
            Method::DebugStep,
            WorkerCommand::Step,
        );
        drain_run(&mut hub, session, HaltPath::Command);
        let _ = hub.poll(&mut events).unwrap();
        target_writes(&hub, 0, &vec![b'x'; waiting]);
        execute(
            &mut hub,
            session,
            &owner,
            Method::DebugStep,
            WorkerCommand::Step,
        );
        let told = states_told(&mut hub, &mut events);
        assert_eq!(told.len(), 1, "{waiting}: {told:?}");
        let (halt, _) = told[0];
        let mut drains = 0;
        while next_drain(&mut hub, session) == NextDrain::Ran {
            drains += 1;
            if hub.rtt_read_halt(session).is_some() {
                break;
            }
        }
        assert_eq!(hub.rtt_read_halt(session), Some(halt), "{waiting}");
        assert_eq!(drains, waiting / RTT_DRAIN_BYTES_PER_TICK + 1, "{waiting}");
    }
}

// A step the worker refused, on a halted core: no state event and no halt
// record
#[test]
fn a_refused_step_on_a_halted_core_is_not_told_as_a_halt() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session, mut events, _) = read_at_a_halt(&owner);
    let pending = hub
        .begin_command(session, &owner, Method::DebugStep, &WorkerCommand::Step)
        .unwrap();
    hub.complete_command(
        session,
        pending,
        CommandOutcome::Refused(WorkerError::Expired),
    )
    .unwrap();
    assert_eq!(states_told(&mut hub, &mut events), vec![]);
    assert_eq!(read_halt_once_drained(&mut hub, session), None);
}

// Two steps stopping at the same watchpoint: one state event each
#[test]
fn two_stops_at_the_same_watchpoint_are_each_told_once() {
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let owner = ConnectionCredential::issue();
    let address = 0x2000_0010;
    let session = watching_session(&mut hub, &owner, &[address]);
    hub.runtime_mut(session).unwrap().execution = CoreExecution::Halted {
        stop_reason: StopReason::Breakpoint,
    };
    let mut events = recording(&mut hub);
    for _ in 0..2 {
        let step = (Method::DebugStep, WorkerCommand::Step);
        watchpoint_stop(&mut hub, &owner, session, step, vec![address]);
    }
    let told: Vec<Option<u64>> = hub
        .poll(&mut events)
        .unwrap()
        .iter()
        .filter(|event| matches!(event.kind, SessionEventKind::StateChanged { .. }))
        .filter_map(stored_status)
        .map(|status| status.watchpoint_address)
        .collect();
    assert_eq!(told, vec![Some(address), Some(address)]);
}

// A halt a status poll finds: that poll already reads the first known
// block (the drain it planned while the core ran), the next tick tries it
// again as the first halted try, the second block comes one halted
// interval later, then one log line and no more tries
#[test]
fn a_halt_found_by_a_poll_is_tried_from_the_next_tick() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let handed = Arc::new(std::sync::Mutex::new(Vec::new()));
    hub.set_event_sink(Box::new(HandedSink(Arc::clone(&handed))));
    let session = found_at_axi(&mut hub, &owner, Some(ELF_BLOCK));
    reset(&mut hub, session, &owner);
    blocks_at(&hub, Vec::new());
    hub.set_halted_poll(SHORT_HALTED_POLL);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Breakpoint)));
    let from = sent_count(&hub);
    tick(&mut hub, session);
    let seen = sent_since(&hub, from);
    assert!(hub.halted(session).unwrap(), "{seen:?}");
    let mut ticks = vec![attach_scans(&seen)];
    ticks.push(attach_scans(&tick_and_drain(&mut hub, session)));
    ticks.push(attach_scans(&tick_and_drain(&mut hub, session)));
    std::thread::sleep(SHORT_HALTED_POLL);
    ticks.push(attach_scans(&tick_and_drain(&mut hub, session)));
    std::thread::sleep(SHORT_HALTED_POLL);
    ticks.push(attach_scans(&tick_and_drain(&mut hub, session)));
    std::thread::sleep(SHORT_HALTED_POLL);
    ticks.push(attach_scans(&tick_and_drain(&mut hub, session)));
    let elf = vec![exact(ELF_BLOCK)];
    let axi = vec![exact(AXI_BLOCK)];
    assert_eq!(ticks, [elf.clone(), elf, vec![], axi, vec![], vec![]]);
    assert_eq!(halted_lines(&handed), 1);
}

// A command waiting for the slot on the first halted tick goes first too:
// the try goes out on a later tick, once
#[test]
fn a_command_waiting_on_the_first_halted_tick_goes_before_the_try() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = halted_at_boot(&owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    hub.set_command_waiting(session, true).unwrap();
    let sent = tick_and_drain(&mut hub, session);
    assert!(sent.is_empty(), "{sent:?}");
    hub.set_command_waiting(session, false).unwrap();
    one_try_at(&tick_and_drain(&mut hub, session), AXI_BLOCK);
    let sent = tick_and_drain(&mut hub, session);
    assert!(attach_scans(&sent).is_empty(), "{sent:?}");
}

// A core at the hub's own reset halt ran nothing that set a block: no
// early poll
#[test]
fn a_core_at_the_hubs_reset_halt_gets_no_early_poll() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = halted_at_boot(&owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    execute(
        &mut hub,
        session,
        &owner,
        Method::DebugResetHalt,
        WorkerCommand::ResetHalt { timeout_ms: 100 },
    );
    assert!(hub.halted(session).unwrap());
    let sent = tick_and_drain(&mut hub, session);
    assert!(sent.is_empty(), "{sent:?}");
}

// Status and attach commands of a step loop, per step and its tick
fn step_loop(
    hub: &mut Scripted,
    session: SessionId,
    owner: &ConnectionCredential,
) -> (usize, usize) {
    let from = sent_count(hub);
    for _ in 0..LOOP_STEPS {
        let before = sent_count(hub);
        execute(hub, session, owner, Method::DebugStep, WorkerCommand::Step);
        tick(hub, session);
        let sent = sent_since(hub, before);
        let statuses = sent.iter().filter(|c| **c == WorkerCommand::Status).count();
        assert!(statuses <= 1 && attach_scans(&sent).len() <= 1, "{sent:?}");
    }
    let sent = sent_since(hub, from);
    let statuses = sent.iter().filter(|c| **c == WorkerCommand::Status).count();
    (statuses, attach_scans(&sent).len())
}

// A step loop with a subscriber and a known block: at most one status and
// one try per step and tick, with and without a handle (the counts are
// printed for the PR text)
#[test]
fn a_step_loop_reads_status_and_tries_at_most_once_per_step() {
    let owner = ConnectionCredential::issue();
    let (mut hub, session) = halted_at_boot(&owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    blocks_at(&hub, Vec::new());
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Step)));
    let (statuses, tries) = step_loop(&mut hub, session, &owner);
    eprintln!("{LOOP_STEPS} steps, no handle: {statuses} status, {tries} tries");

    let (mut hub, session) = halted_at_boot(&owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    one_try_at(&tick_and_drain(&mut hub, session), AXI_BLOCK);
    hub.workers
        .script()
        .set_status(Ok(halted_status(StopReason::Step)));
    let (statuses, tries) = step_loop(&mut hub, session, &owner);
    eprintln!("{LOOP_STEPS} steps, handle: {statuses} status, {tries} tries");
}

// A halted core while a subscribe's attach run is still trying: the
// first halted tick claims no status (the run owns the tries), and once
// the run is over nothing is asked again in that halt
#[test]
fn a_halted_tick_during_an_attach_run_asks_the_core_nothing() {
    let owner = ConnectionCredential::issue();
    let mut hub = test_hub(vec![probe("a", Some("A"))]);
    let session = rtt_flash_session(&mut hub, &owner);
    flashed(&mut hub, session, &owner, Some(ELF_BLOCK));
    let mut hub = halt_with_no_handle(HaltPath::Status, hub, session, &owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    let script = Arc::clone(hub.workers.script());
    script.rtt().exact_misses = u32::MAX;
    let hub: Shared = Arc::new(std::sync::Mutex::new(hub));
    let finished = subscribe_on_thread(&hub, session, &owner);
    until_attaches(&script, 1);
    let sent = {
        let mut hub = hub.lock().unwrap();
        let from = sent_count(&hub);
        tick(&mut hub, session);
        sent_since(&hub, from)
    };
    assert!(!sent.contains(&WorkerCommand::Status), "{sent:?}");
    let _ = finished.recv_timeout(run_bound()).unwrap();
}

// Ticks to send while another client's attach run is on
const TICKS_IN_A_RUN: usize = 3;

// A subscriber with no handle on a halted core, then a second client's
// subscribe runs its own attach: no halted tick asks the core anything
// during that run, and a run that found nothing leaves the first try owed
#[test]
fn a_second_clients_attach_run_gets_no_halted_try_between_its_steps() {
    let owner = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    let (mut hub, session) = halted_at_boot(&owner);
    hub.set_halted_poll(UNDUE_HALTED_POLL);
    // Nothing found: every exact try misses and RAM holds no block
    blocks_at(&hub, Vec::new());
    let script = Arc::clone(hub.workers.script());
    script.rtt().exact_misses = u32::MAX;
    let before = attach_scans(&script.commands()).len();
    let hub: Shared = Arc::new(std::sync::Mutex::new(hub));
    let finished = subscribe_on_thread(&hub, session, &second);
    until_attaches(&script, before + 1);
    for _ in 0..TICKS_IN_A_RUN {
        let sent = {
            let mut hub = hub.lock().unwrap();
            let from = sent_count(&hub);
            tick(&mut hub, session);
            sent_since(&hub, from)
        };
        assert!(!sent.contains(&WorkerCommand::Status), "{sent:?}");
        assert!(attach_scans(&sent).is_empty(), "{sent:?}");
    }
    let _ = finished.recv_timeout(run_bound()).unwrap();
    let mut hub = hub.lock().unwrap();
    assert!(hub.halted(session).unwrap());
    let sent = tick_and_drain(&mut hub, session);
    assert_eq!(sent.first(), Some(&WorkerCommand::Status), "{sent:?}");
    one_try_at(&sent, AXI_BLOCK);
}
