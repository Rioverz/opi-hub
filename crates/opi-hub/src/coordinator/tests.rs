use super::*;

#[test]
fn one_probe_has_one_session_and_one_bounded_queue() {
    let mut coordinator = ProbeCoordinator::default();
    coordinator.attach("probe-a").unwrap();
    assert_eq!(
        coordinator.attach("probe-a"),
        Err(CoordinationError::AlreadyAttached)
    );
    coordinator.enqueue("probe-a", Method::DebugHalt).unwrap();
}

#[test]
fn a_reserved_probe_cannot_be_attached_or_reserved_until_released() {
    let mut coordinator = ProbeCoordinator::default();
    let a = coordinator.reserve("probe-a").unwrap();
    assert_eq!(
        coordinator.reserve("probe-a"),
        Err(CoordinationError::Reserved)
    );
    assert_eq!(
        coordinator.attach("probe-a"),
        Err(CoordinationError::Reserved)
    );
    let b = coordinator.reserve("probe-b").unwrap();
    assert_ne!(a.id, b.id);
    assert!(coordinator.release(a));
    coordinator.attach("probe-a").unwrap();
    assert_eq!(
        coordinator.reserve("probe-a"),
        Err(CoordinationError::AlreadyAttached)
    );
    assert_eq!(coordinator.sessions().len(), 1);
    assert!(coordinator.holds(&b));
}

#[test]
fn probe_holds_name_the_session_of_each_held_probe() {
    let mut coordinator = ProbeCoordinator::default();
    let session = coordinator.attach("probe-b").unwrap();
    let closing = coordinator.attach("probe-d").unwrap();
    coordinator.begin_release("probe-d", closing, false);
    let reserved = coordinator.reserve("probe-a").unwrap();
    let released = coordinator.reserve("probe-c").unwrap();
    assert!(coordinator.release(released));
    assert_eq!(
        coordinator.probe_holds(),
        BTreeMap::from([
            ("probe-a".to_owned(), None),
            ("probe-b".to_owned(), Some(session)),
            ("probe-d".to_owned(), Some(closing)),
        ])
    );
    assert!(coordinator.holds(&reserved));
}

#[test]
fn a_stale_reservation_cannot_end_or_install_a_newer_one() {
    let mut coordinator = ProbeCoordinator::default();
    let first = coordinator.reserve("probe-a").unwrap();
    let stale = ProbeReservation::forged("probe-a", first.id.0);
    assert!(coordinator.release(first));
    let second = coordinator.reserve("probe-a").unwrap();
    assert!(second.id.0 > stale.id.0);
    assert!(!coordinator.holds(&stale));
    assert!(!coordinator.release(stale));
    assert_eq!(
        coordinator.attach_reserved(ProbeReservation::forged("probe-a", 1)),
        Err(CoordinationError::StaleReservation)
    );
    // Token for another probe id holds nothing
    assert!(!coordinator.release(ProbeReservation::forged("probe-b", second.id.0)));
    assert!(coordinator.holds(&second));
    assert_eq!(
        coordinator.attach("probe-a"),
        Err(CoordinationError::Reserved)
    );
    let session = coordinator.attach_reserved(second).unwrap();
    assert_eq!(coordinator.session_for_probe("probe-a"), Some(session));
    assert!(coordinator.reserved.is_empty());
}

#[test]
fn reservation_ids_are_never_reused_after_exhaustion() {
    let mut coordinator = ProbeCoordinator {
        last_reservation: u64::MAX - 1,
        ..ProbeCoordinator::default()
    };
    let last = coordinator.reserve("probe-a").unwrap();
    assert_eq!(last.id, ReservationId(u64::MAX));
    assert!(coordinator.release(last));
    assert_eq!(
        coordinator.reserve("probe-a"),
        Err(CoordinationError::ReservationsExhausted)
    );
    assert!(coordinator.reserved.is_empty());
    // Sessions need no reservation
    coordinator.attach("probe-a").unwrap();
}

// Failed random source
#[derive(Debug)]
struct NoIds;

impl SessionIdSource for NoIds {
    fn next_id(&mut self) -> Result<SessionId, CoordinationError> {
        Err(CoordinationError::SessionIdUnavailable)
    }
}

#[test]
fn a_session_id_that_cannot_be_drawn_fails_the_attach_and_frees_the_probe() {
    let mut coordinator = ProbeCoordinator::with_ids(Box::new(NoIds));
    let reservation = coordinator.reserve("probe-a").unwrap();
    assert_eq!(
        coordinator.attach_reserved(reservation),
        Err(CoordinationError::SessionIdUnavailable)
    );
    assert_eq!(
        coordinator.attach("probe-a"),
        Err(CoordinationError::SessionIdUnavailable)
    );
    assert!(coordinator.reserved.is_empty());
    assert!(coordinator.sessions().is_empty());
    coordinator.ids = Box::new(SequentialSessionIds::default());
    coordinator.check_free("probe-a").unwrap();
    let session = coordinator.attach("probe-a").unwrap();
    assert_eq!(coordinator.session_for_probe("probe-a"), Some(session));
}
