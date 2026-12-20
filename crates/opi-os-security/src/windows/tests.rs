use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_CALLBACK_ACE_TYPE;

use super::process::{table_bytes, table_rows};
use super::{ACCESS_ALLOWED_ACE_TYPE, ACE_SID, ACL_HEADER, AUTHENTICATED_USERS_SID as SIGNED_IN};
use super::{AceKind, Sid, TcpFamily, TcpRow, bad_list, parse_entries};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};

// Access list of one entry of type kind, body after its mask
fn list_of(kind: u8, body: &[u8]) -> Vec<u8> {
    let ace_size = u16::try_from(ACE_SID + body.len()).unwrap();
    let list_size = u16::try_from(ACL_HEADER).unwrap() + ace_size;
    let mut list = vec![2, 0];
    list.extend_from_slice(&list_size.to_le_bytes());
    list.extend_from_slice(&1u16.to_le_bytes());
    list.extend_from_slice(&[0, 0]);
    list.extend_from_slice(&[kind, 0]);
    list.extend_from_slice(&ace_size.to_le_bytes());
    list.extend_from_slice(&0x1u32.to_le_bytes());
    list.extend_from_slice(body);
    list
}

// Callback allow entry type, whose SID the reader does not read
fn callback_allow() -> u8 {
    u8::try_from(ACCESS_ALLOWED_CALLBACK_ACE_TYPE).unwrap()
}

// Signed-in SID whose header claims a second part it lacks
fn short_sid() -> [u8; 12] {
    let mut short = SIGNED_IN;
    short[1] = 2;
    short
}

// A padded SID equals the plain one and a short one is no SID
#[test]
fn a_sid_is_cut_to_its_own_length_and_a_short_one_is_refused() {
    let plain = Sid::parsed(&SIGNED_IN).unwrap();
    let mut padded = SIGNED_IN.to_vec();
    padded.extend_from_slice(&[0xAA; 4]);
    assert_eq!(Sid::parsed(&padded), Some(plain));
    assert_eq!(Sid::parsed(&short_sid()), None);
    assert_eq!(Sid::parsed(&SIGNED_IN[..10]), None);
}

// An allow entry whose SID is short fails the whole list read
#[test]
fn an_allow_entry_with_a_short_sid_fails_the_list() {
    let error = parse_entries(&list_of(ACCESS_ALLOWED_ACE_TYPE, &short_sid())).unwrap_err();
    assert_eq!(error.to_string(), bad_list().to_string());
}

// An entry type other than allow or deny reads no SID
#[test]
fn a_callback_entry_reads_as_other_with_no_sid() {
    let entries = parse_entries(&list_of(callback_allow(), &SIGNED_IN)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind, AceKind::Other);
    assert_eq!(entries[0].sid, None);
    assert_eq!(entries[0].mask, 0x1);
}

// Table read grows its buffer and gives up after its tries
#[test]
fn a_table_read_grows_its_buffer_and_gives_up_after_four_tries() {
    let mut calls = 0;
    let error = table_bytes(|_, size| {
        calls += 1;
        *size = 64;
        ERROR_INSUFFICIENT_BUFFER
    })
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(122));
    assert_eq!(calls, 4);

    let mut calls = 0;
    let bytes = table_bytes(|_, size| {
        calls += 1;
        if calls == 1 {
            *size = 8;
            ERROR_INSUFFICIENT_BUFFER
        } else {
            NO_ERROR
        }
    })
    .unwrap();
    assert_eq!(bytes.len(), 8);
    assert_eq!(calls, 2);
}

// IPv4 table of one row in the given state
fn v4_table(state: u32) -> Vec<u8> {
    [
        &1u32.to_le_bytes()[..],
        &state.to_le_bytes(),
        &[127, 0, 0, 1],
        &[0xC3, 0x50, 0, 0],
        &[127, 0, 0, 2],
        &[0x0D, 0x05, 0, 0],
        &4242u32.to_le_bytes(),
    ]
    .concat()
}

// IPv4 row reads its ports and addresses in network order
#[test]
fn an_ipv4_table_row_reads_its_ports_and_addresses_in_network_order() {
    let row = TcpRow {
        local: "127.0.0.1:50000".parse().unwrap(),
        remote: "127.0.0.2:3333".parse().unwrap(),
        listening: false,
        pid: 4242,
    };
    assert_eq!(table_rows(&v4_table(5), TcpFamily::V4).unwrap(), [row]);
    let listening = TcpRow {
        listening: true,
        ..row
    };
    assert_eq!(
        table_rows(&v4_table(2), TcpFamily::V4).unwrap(),
        [listening]
    );
}

// IPv6 row reads its addresses and a short table is refused
#[test]
fn an_ipv6_table_row_reads_its_addresses_and_a_short_table_is_refused() {
    let mut local = [0u8; 16];
    local[15] = 1;
    let mut remote = [0u8; 16];
    remote[10..].copy_from_slice(&[0xff, 0xff, 127, 0, 0, 1]);
    let row = [
        &local[..],
        &[0, 0, 0, 0],
        &[0xC3, 0x50, 0, 0],
        &remote,
        &[0, 0, 0, 0],
        &[0x0D, 0x05, 0, 0],
        &5u32.to_le_bytes(),
        &4242u32.to_le_bytes(),
    ]
    .concat();
    let table = [&1u32.to_le_bytes()[..], &row].concat();
    assert_eq!(table.len(), 60);
    assert_eq!(
        table_rows(&table, TcpFamily::V6).unwrap(),
        [TcpRow {
            local: "[::1]:50000".parse().unwrap(),
            remote: "[::ffff:127.0.0.1]:3333".parse().unwrap(),
            listening: false,
            pid: 4242,
        }]
    );
    let short = [&2u32.to_le_bytes()[..], &row].concat();
    let error = table_rows(&short, TcpFamily::V6).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}
