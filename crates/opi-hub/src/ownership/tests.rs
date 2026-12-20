use super::*;

#[test]
fn same_display_connection_cannot_forge_a_credential() {
    let first = ConnectionCredential::issue();
    let second = ConnectionCredential::issue();
    assert_ne!(first, second);
    let mut leases = LeaseTable::default();
    let session = SessionId::from_be_bytes(1_u128.to_be_bytes());
    leases.acquire(session, &first, 1).unwrap();
    assert_eq!(leases.require(session, &second), Err(LeaseError::NotOwner));
}

#[test]
fn stale_disconnect_does_not_release_new_owner() {
    let old = ConnectionCredential::issue();
    let new = ConnectionCredential::issue();
    let session = SessionId::from_be_bytes(1_u128.to_be_bytes());
    let mut leases = LeaseTable::default();
    leases.acquire(session, &old, 1).unwrap();
    leases.force(session, &new, 2);
    assert!(leases.release_connection(old.connection_id()).is_empty());
    leases.require(session, &new).unwrap();
}
