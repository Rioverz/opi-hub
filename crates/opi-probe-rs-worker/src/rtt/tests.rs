use opi_protocol::TargetStateKnowledge::{self, Known, Uncertain};
use opi_protocol::{RttRange, RttReadBytes, RttScan, RttWriteData, WorkerErrorCode, WorkerReply};
use probe_rs::Permissions;
use probe_rs::probe::fake_probe::FakeProbe;
use probe_rs::rtt::{Error as RttError, Rtt, RttTarget};

use super::{
    RTT_HEADER_BYTES, attach, check_id, clear_block, poll, read_after_id, rtt_outcome, write,
    write_after_id,
};
use crate::failure::CoreCall;
use crate::tests::{BusAccess, DebugBus, elf_at, image_file};

// Error, code, knowledge on attach and on poll or write, kept text
type MapCase = (
    fn() -> RttError,
    WorkerErrorCode,
    TargetStateKnowledge,
    TargetStateKnowledge,
    &'static str,
);

const RAM_START: u64 = 0x2000_0000;
// Mock core reads zeros here, so no control block is ever found
const RAM_PROBE_BYTES: u64 = 0x100;

fn fake_session() -> probe_rs::Session {
    session_on(FakeProbe::with_mocked_core())
}

fn session_on(probe: FakeProbe) -> probe_rs::Session {
    probe
        .into_probe()
        .attach("STM32F072RB", Permissions::default())
        .unwrap()
}

fn error_fields(reply: &WorkerReply) -> (WorkerErrorCode, TargetStateKnowledge, &str) {
    match reply {
        WorkerReply::Error {
            code,
            message,
            target_state_uncertain,
            ..
        } => (*code, *target_state_uncertain, message.as_str()),
        reply => panic!("expected an error reply, got {reply:?}"),
    }
}

// Each probe-rs RTT error maps to one code, known on attach
// Poll or write: uncertain only for memory read or other, may move RAM
#[test]
fn every_probe_rs_rtt_error_maps_to_its_code_and_knowledge() {
    use WorkerErrorCode::{
        InvalidWorkerState, ReadFailed, RttAmbiguous, RttChannelMissing, RttCorrupted, RttNotFound,
        TargetOperationFailed,
    };
    let cases: Vec<MapCase> = vec![
        (
            || RttError::NoControlBlockLocation,
            RttNotFound,
            Known,
            Known,
            "",
        ),
        (
            || RttError::ControlBlockNotFound,
            RttNotFound,
            Known,
            Known,
            "",
        ),
        (
            || RttError::MultipleControlBlocksFound(vec![0x2000_0010, 0x2000_0400]),
            RttAmbiguous,
            Known,
            Known,
            "0x20000400",
        ),
        (
            || RttError::ControlBlockCorrupted("bad flags".into()),
            RttCorrupted,
            Known,
            Known,
            "bad flags",
        ),
        (
            || RttError::ReadPointerChanged,
            RttCorrupted,
            Known,
            Known,
            "",
        ),
        (
            || RttError::BufferNotReachable {
                channel: 1,
                address: 0x2000_0000,
                size: 1024,
            },
            RttCorrupted,
            Known,
            Known,
            "0x20000000",
        ),
        (
            || RttError::MissingChannel(3),
            RttChannelMissing,
            Known,
            Known,
            "3",
        ),
        (
            || RttError::IncorrectCoreSpecified(1, 0),
            InvalidWorkerState,
            Known,
            Known,
            "",
        ),
        (
            || RttError::MemoryRead("short read".into()),
            ReadFailed,
            Known,
            Uncertain,
            "short read",
        ),
        (
            || RttError::Other(std::io::Error::other("odd cause").into()),
            TargetOperationFailed,
            Known,
            Uncertain,
            "odd cause",
        ),
    ];
    for (failure, code, on_attach, on_mutation, kept) in cases {
        for (call, knowledge) in [
            (CoreCall::Read, on_attach),
            (CoreCall::Mutation, on_mutation),
        ] {
            let failure = failure();
            let shown = failure.to_string();
            let reply = rtt_outcome(failure, call).unwrap();
            let (found, found_knowledge, message) = error_fields(&reply);
            assert_eq!((found, found_knowledge), (code, knowledge), "{shown}");
            assert!(message.contains(kept), "{message}");
            assert!(!message.is_empty(), "{shown}");
        }
    }
}

// Probe error inside RTT goes back to the probe classification
#[test]
fn a_probe_error_inside_rtt_is_left_to_the_probe_classification() {
    for call in [CoreCall::Read, CoreCall::Mutation] {
        let reply = rtt_outcome(RttError::Probe(probe_rs::Error::Timeout), call);
        assert!(matches!(reply, Err(probe_rs::Error::Timeout)), "{reply:?}");
    }
}

// Poll and write with no handle refuse before any core access
#[test]
fn a_poll_or_write_without_a_handle_is_rtt_not_attached_and_keeps_none() {
    let mut session = fake_session();
    let mut rtt: Option<Rtt> = None;
    let reply = poll(&mut session, &mut rtt, 0, RttReadBytes::new(16).unwrap());
    assert_eq!(error_fields(&reply).0, WorkerErrorCode::RttNotAttached);
    assert_eq!(error_fields(&reply).1, Known);
    assert!(rtt.is_none());
    let reply = write(
        &mut session,
        &mut rtt,
        0,
        &RttWriteData::new(b"x".to_vec()).unwrap(),
    );
    assert_eq!(error_fields(&reply).0, WorkerErrorCode::RttNotAttached);
    assert_eq!(error_fields(&reply).1, Known);
    assert!(rtt.is_none());
}

// A scan that finds no block answers rtt_not_found and keeps no handle
#[test]
fn an_attach_that_finds_no_block_is_rtt_not_found_and_keeps_none() {
    let mut session = fake_session();
    let scans = [
        RttScan::Exact { address: RAM_START },
        RttScan::Range(RttRange::new(RAM_START, RAM_START + RAM_PROBE_BYTES).unwrap()),
    ];
    for scan in scans {
        let mut rtt: Option<Rtt> = None;
        let reply = attach(&mut session, &mut rtt, &scan);
        let (code, knowledge, _) = error_fields(&reply);
        assert_eq!(
            (code, knowledge),
            (WorkerErrorCode::RttNotFound, Known),
            "{scan:?}"
        );
        assert!(rtt.is_none(), "{scan:?}");
    }
}

// Block id read once as 16 bytes, exact id passes
// One byte changed (target reset or block moved) refused
#[test]
fn an_rtt_block_whose_id_differs_by_one_byte_is_refused_before_any_channel_read() {
    let mut bus = DebugBus::default();
    for (at, byte) in (RAM_START..).zip(Rtt::RTT_ID) {
        bus.bytes.insert(at, byte);
    }
    assert!(check_id(&mut bus, RAM_START).unwrap());
    assert_eq!(bus.accesses, [BusAccess::ReadBytes(RAM_START, 16)]);
    for (at, byte) in (RAM_START..).zip(Rtt::RTT_ID) {
        let mut changed = DebugBus {
            bytes: bus.bytes.clone(),
            ..DebugBus::default()
        };
        changed.bytes.insert(at, byte ^ 1);
        assert!(
            !check_id(&mut changed, RAM_START).unwrap(),
            "byte at {at:#x}"
        );
        assert_eq!(changed.accesses, [BusAccess::ReadBytes(RAM_START, 16)]);
    }
}

// Poll call site: id one byte off answers before channel read
// Exact id reads channel once and replies with what it read
#[test]
fn a_poll_whose_block_id_differs_by_one_byte_never_reads_the_channel() {
    let channel_bytes = [7, 8, 9];
    let mut bus = DebugBus::default();
    for (at, byte) in (RAM_START..).zip(Rtt::RTT_ID) {
        bus.bytes.insert(at, byte);
    }
    let mut reads = 0;
    let reply = read_after_id(&mut bus, RAM_START, 1, vec![0; 8], |_, data| {
        reads += 1;
        data[..channel_bytes.len()].copy_from_slice(&channel_bytes);
        Ok(channel_bytes.len())
    })
    .unwrap();
    assert_eq!(reads, 1);
    assert_eq!(
        reply,
        WorkerReply::RttData {
            channel: 1,
            data: channel_bytes.to_vec(),
            lost: 0,
        }
    );
    let mut changed = changed_id_bus();
    let reply = read_after_id(&mut changed, RAM_START, 1, vec![0; 8], |_, _| {
        panic!("channel read after a changed RTT id")
    })
    .unwrap();
    let (code, knowledge, _) = error_fields(&reply);
    assert_eq!((code, knowledge), (WorkerErrorCode::RttCorrupted, Known));
    assert_eq!(changed.accesses, [BusAccess::ReadBytes(RAM_START, 16)]);
}

// Write after id check, id one byte off answers before channel write
// Exact id writes channel once and replies with what it took
#[test]
fn a_write_whose_block_id_differs_by_one_byte_never_writes_the_channel() {
    let taken = 5;
    let mut bus = header_bus();
    let mut writes = 0;
    let reply = write_after_id(&mut bus, RAM_START, 1, |_| {
        writes += 1;
        Ok(taken)
    })
    .unwrap();
    assert_eq!(writes, 1);
    assert_eq!(
        reply,
        WorkerReply::RttWritten {
            channel: 1,
            bytes_written: 5,
        }
    );
    assert_eq!(bus.accesses, [BusAccess::ReadBytes(RAM_START, 16)]);
    let mut changed = changed_id_bus();
    let reply = write_after_id(&mut changed, RAM_START, 1, |_| {
        panic!("channel write after a changed RTT id")
    })
    .unwrap();
    let (code, knowledge, message) = error_fields(&reply);
    assert_eq!((code, knowledge), (WorkerErrorCode::RttCorrupted, Known));
    assert_eq!(changed.accesses, [BusAccess::ReadBytes(RAM_START, 16)]);
    let mut polled = changed_id_bus();
    let poll_reply = read_after_id(&mut polled, RAM_START, 1, vec![0; 8], |_, _| {
        panic!("channel read after a changed RTT id")
    })
    .unwrap();
    assert_eq!(message, error_fields(&poll_reply).2);
}

// Channel counts after the id (3 up, 3 down) and a byte past the header
const HEADER_COUNTS: [u8; 8] = [3, 0, 0, 0, 3, 0, 0, 0];
const PAST_HEADER: u8 = 0x5a;
// Image block: one up and one down channel, buffers after descriptors
const IMAGE_COUNTS: [u8; 8] = [1, 0, 0, 0, 1, 0, 0, 0];
const IMAGE_DESCRIPTORS: u64 = 2;
const DESCRIPTOR_BYTES: u64 = 24;
const CHANNEL_BUFFER_BYTES: u64 = 16;
const UP_BUFFER_AT: u64 = RTT_HEADER_BYTES + IMAGE_DESCRIPTORS * DESCRIPTOR_BYTES;
const DOWN_BUFFER_AT: u64 = UP_BUFFER_AT + CHANNEL_BUFFER_BYTES;
const IMAGE_BYTES: u64 = DOWN_BUFFER_AT + CHANNEL_BUFFER_BYTES;

fn target_32() -> RttTarget {
    RttTarget {
        is_64_bit: false,
        memory_regions: Vec::new(),
    }
}

// Id, channel counts, one byte past the header
fn header_bus() -> DebugBus {
    let mut bus = DebugBus::default();
    for (at, byte) in (RAM_START..).zip(Rtt::RTT_ID.iter().chain(&HEADER_COUNTS)) {
        bus.bytes.insert(at, *byte);
    }
    bus.bytes.insert(RAM_START + RTT_HEADER_BYTES, PAST_HEADER);
    bus
}

// Header with id byte 5 changed (target reset or block moved)
fn changed_id_bus() -> DebugBus {
    let mut bus = header_bus();
    bus.bytes.insert(RAM_START + 5, Rtt::RTT_ID[5] ^ 1);
    bus
}

fn header(bus: &DebugBus) -> Vec<u8> {
    (RAM_START..RAM_START + RTT_HEADER_BYTES)
        .map(|at| bus.bytes.get(&at).copied().unwrap_or(0))
        .collect()
}

// Id read once, whole header zeroed by one 8-bit write, next byte kept
#[test]
fn a_held_block_with_its_id_has_its_whole_header_zeroed_in_one_write() {
    let mut bus = header_bus();
    clear_block(&mut bus, &target_32(), RAM_START).unwrap();
    assert_eq!(
        bus.accesses,
        [
            BusAccess::ReadBytes(RAM_START, 16),
            BusAccess::Write8(RAM_START, 24),
        ]
    );
    assert_eq!(header(&bus), [0; 24]);
    assert_eq!(bus.bytes[&(RAM_START + RTT_HEADER_BYTES)], PAST_HEADER);
}

// Id one byte off (block gone or moved): nothing written
#[test]
fn a_block_whose_id_differs_by_one_byte_is_left_unwritten() {
    for (at, byte) in (RAM_START..).zip(Rtt::RTT_ID) {
        let mut bus = header_bus();
        bus.bytes.insert(at, byte ^ 1);
        let before = header(&bus);
        clear_block(&mut bus, &target_32(), RAM_START).unwrap();
        assert_eq!(
            bus.accesses,
            [BusAccess::ReadBytes(RAM_START, 16)],
            "byte at {at:#x}"
        );
        assert_eq!(header(&bus), before, "byte at {at:#x}");
    }
}

// Refused write is the probe failure itself, text kept, not rewrapped
#[test]
fn a_refused_header_write_is_the_probe_failure_itself() {
    let mut bus = DebugBus {
        refuse_write: Some(RAM_START),
        ..header_bus()
    };
    let failure = clear_block(&mut bus, &target_32(), RAM_START).unwrap_err();
    assert!(
        matches!(&failure, probe_rs::Error::Other(text) if text == "scripted write refusal"),
        "{failure:?}"
    );
    assert_eq!(bus.accesses, [BusAccess::ReadBytes(RAM_START, 16)]);
}

// Channel descriptor: no name, buffer at offset, empty, no flags
fn descriptor(buffer_at: u64) -> Vec<u8> {
    let start = u32::try_from(RAM_START + buffer_at).unwrap();
    let size = u32::try_from(CHANNEL_BUFFER_BYTES).unwrap();
    [0, start, size, 0, 0, 0]
        .iter()
        .flat_map(|word: &u32| word.to_le_bytes())
        .collect()
}

// Image at RAM_START: id, counts, up then down descriptor, buffers
fn rtt_image() -> Vec<u8> {
    let mut image = Rtt::RTT_ID.to_vec();
    image.extend(IMAGE_COUNTS);
    image.extend(descriptor(UP_BUFFER_AT));
    image.extend(descriptor(DOWN_BUFFER_AT));
    image.resize(usize::try_from(IMAGE_BYTES).unwrap(), 0);
    image
}

// Held handle, target reads zeros: refused naming block, none written
// Odd length needs a byte write, where the mocked core panics
#[test]
fn a_held_handle_whose_block_id_is_gone_refuses_the_write_and_writes_nothing() {
    let path = image_file(&elf_at(u32::try_from(RAM_START).unwrap(), &rtt_image()));
    let mut image = session_on(FakeProbe::with_mocked_core_and_binary(&path));
    std::fs::remove_file(&path).unwrap();
    let mut rtt = None;
    let reply = attach(&mut image, &mut rtt, &RttScan::Exact { address: RAM_START });
    let WorkerReply::RttAttached {
        up_channels,
        down_channels,
        control_block,
    } = reply
    else {
        panic!("expected an attached reply, got {reply:?}");
    };
    assert_eq!(
        (up_channels.len(), down_channels.len(), control_block),
        (1, 1, Some(RAM_START))
    );
    assert!(rtt.is_some());
    let data = RttWriteData::new(b"hello".to_vec()).unwrap();
    let reply = write(&mut fake_session(), &mut rtt, 0, &data);
    let (code, knowledge, message) = error_fields(&reply);
    assert_eq!((code, knowledge), (WorkerErrorCode::RttCorrupted, Known));
    assert!(
        message.contains("no RTT id at 0x20000000 any more"),
        "{message}"
    );
    let reply = poll(
        &mut fake_session(),
        &mut rtt,
        0,
        RttReadBytes::new(16).unwrap(),
    );
    assert_eq!(error_fields(&reply).2, message);
}

// Not found: OPI's own advice on one line; no location keeps probe-rs's text
#[test]
fn a_missing_control_block_gives_opis_own_advice_on_one_line() {
    for call in [CoreCall::Read, CoreCall::Mutation] {
        let reply = rtt_outcome(RttError::ControlBlockNotFound, call).unwrap();
        let (code, knowledge, message) = error_fields(&reply);
        assert_eq!((code, knowledge), (WorkerErrorCode::RttNotFound, Known));
        assert!(
            message.starts_with("RTT control block not found in target memory. "),
            "{message}"
        );
        for foreign in ["launch.json", "VSCode", "probe-rs-debugger", "\n", ";"] {
            assert!(!message.contains(foreign), "{foreign:?} in {message}");
        }
    }
    let reply = rtt_outcome(RttError::NoControlBlockLocation, CoreCall::Read).unwrap();
    let (code, _, message) = error_fields(&reply);
    assert_eq!(code, WorkerErrorCode::RttNotFound);
    assert_eq!(
        message,
        crate::failure::chain_message(&RttError::NoControlBlockLocation)
    );
}
