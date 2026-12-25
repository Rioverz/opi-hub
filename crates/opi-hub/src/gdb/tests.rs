use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::load::{FlashImage, Overlap, flash_ranges, inside};
use gdbstub::target::TargetError;
use opi_protocol::RpcError;

use super::client::{Heard, OnMalformed, Owed, Written, on_malformed, write_bounded};
use super::errno::refused;
use super::packet::{
    Framer, MAX_PACKET_BYTES, Malformed, Packet, Received, body_checksum, error_text_packet,
};
use super::stub::{After, Stub};
use super::target::{HubTarget, Link};
use crate::{
    CommandDeadlines, ConnectionCredential, RpcState, SessionId, StaticTargetCatalog,
    SupervisorConfig, WorkerProgram,
};

// Packet frame $<body>#<checksum>
fn packet(body: &str) -> Vec<u8> {
    let sum = body.bytes().fold(0u8, u8::wrapping_add);
    format!("${body}#{sum:02x}").into_bytes()
}

fn framed(bytes: &[u8]) -> Framer {
    let mut framer = Framer::default();
    framer.extend(bytes);
    framer
}

fn received(body: &str) -> Received {
    Received::Packet(Packet { raw: packet(body) })
}

#[test]
fn acknowledgements_are_skipped() {
    let mut bytes = b"+-+".to_vec();
    bytes.extend(packet("?"));
    bytes.extend(b"+");
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Ok(Some(received("?"))));
    assert_eq!(framer.next(), Ok(None));
}

#[test]
fn a_split_packet_waits_for_its_end() {
    let whole = packet("qSupported:multiprocess+");
    let mut framer = Framer::default();
    // Cut before hash, then between two checksum digits
    let hash = whole.iter().position(|byte| *byte == b'#').unwrap();
    for part in [&whole[..hash], &whole[hash..=hash + 1]] {
        framer.extend(part);
        assert_eq!(framer.next(), Ok(None));
    }
    framer.extend(&whole[hash + 2..]);
    assert_eq!(
        framer.next(),
        Ok(Some(received("qSupported:multiprocess+")))
    );
}

#[test]
fn two_packets_in_one_read_come_out_in_order() {
    let mut bytes = packet("?");
    bytes.extend(packet("D"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Ok(Some(received("?"))));
    assert_eq!(framer.next(), Ok(Some(received("D"))));
    assert_eq!(framer.next(), Ok(None));
}

#[test]
fn a_packets_body_is_between_the_dollar_and_the_hash() {
    let Ok(Some(Received::Packet(packet))) = framed(&packet("D;1")).next() else {
        panic!("not a packet");
    };
    assert_eq!(packet.body(), b"D;1");
}

// RSP special and control bytes become ?, frame stays one valid packet
// Other bytes pass unchanged, multibyte text included
#[test]
fn the_error_packet_replaces_rsp_special_and_control_bytes() {
    let sent = error_text_packet("held by a$b#c}d*e\nf\r\t\x7f\x01g é (gdb) for 3 s");
    let shown = "E.held by a?b?c?d?e?f????g é (gdb) for 3 s";
    assert_eq!(sent, packet(shown));
    let Ok(Some(Received::Packet(framed_back))) = framed(&sent).next() else {
        panic!("not one valid packet: {}", String::from_utf8_lossy(&sent));
    };
    assert_eq!(framed_back.body(), shown.as_bytes());
    assert_eq!(sent.iter().rposition(|byte| *byte == b'$'), Some(0));
    assert_eq!(
        sent.iter().position(|byte| *byte == b'#'),
        Some(sent.len() - 3)
    );
}

#[test]
fn a_bare_ctrl_c_is_an_interrupt() {
    let mut bytes = vec![0x03];
    bytes.extend(packet("?"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Ok(Some(Received::Interrupt)));
    assert_eq!(framer.next(), Ok(Some(received("?"))));
}

#[test]
fn a_bad_checksum_is_refused() {
    let mut bytes = packet("?");
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
    assert_eq!(framed(&bytes).next(), Err(Malformed::BadChecksum));
    // Non-hex checksum refused same way
    assert_eq!(framed(b"$?#zz").next(), Err(Malformed::BadChecksum));
}

#[test]
fn a_first_byte_other_than_a_dollar_is_not_a_packet() {
    assert_eq!(
        framed(b"GET / HTTP/1.1\r\n").next(),
        Err(Malformed::NotAPacket)
    );
}

#[test]
fn a_packet_longer_than_the_limit_is_refused() {
    let mut bytes = vec![b'$'];
    bytes.extend(std::iter::repeat_n(b'a', MAX_PACKET_BYTES - 1));
    // At limit with no hash yet still waiting
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Ok(None));
    framer.extend(b"a");
    assert_eq!(framer.next(), Err(Malformed::TooLong));
}

#[test]
fn a_framing_error_after_entry_is_answered_or_dropped_and_before_it_closes() {
    for (entered, found, expected) in [
        (true, Malformed::BadChecksum, OnMalformed::Nak),
        (true, Malformed::NotAPacket, OnMalformed::Drop),
        (true, Malformed::TooLong, OnMalformed::Close),
        (false, Malformed::BadChecksum, OnMalformed::Close),
        (false, Malformed::NotAPacket, OnMalformed::Close),
        (false, Malformed::TooLong, OnMalformed::Close),
    ] {
        assert_eq!(
            on_malformed(entered, found),
            expected,
            "entered {entered}, {found:?}"
        );
    }
}

#[test]
fn a_dropped_bad_checksum_leaves_the_next_packet_whole() {
    // Checksum of ? is 3f
    let mut bytes = b"$?#00".to_vec();
    bytes.extend(packet("?"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Err(Malformed::BadChecksum));
    assert_eq!(framer.drop_unit(Malformed::BadChecksum), 5);
    assert_eq!(framer.next(), Ok(Some(received("?"))));
    assert_eq!(framer.next(), Ok(None));

    // Non-hex checksum
    let mut bytes = b"$?#zz".to_vec();
    bytes.extend(packet("g"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Err(Malformed::BadChecksum));
    assert_eq!(framer.drop_unit(Malformed::BadChecksum), 5);
    assert_eq!(framer.next(), Ok(Some(received("g"))));

    // Checksum digits split across two reads
    let mut framer = framed(b"$?#0");
    assert_eq!(framer.next(), Ok(None));
    let mut rest = b"0".to_vec();
    rest.extend(packet("?"));
    framer.extend(&rest);
    assert_eq!(framer.next(), Err(Malformed::BadChecksum));
    assert_eq!(framer.drop_unit(Malformed::BadChecksum), 5);
    assert_eq!(framer.next(), Ok(Some(received("?"))));
}

#[test]
fn dropped_stray_bytes_leave_the_next_packet_or_interrupt_whole() {
    let mut bytes = b"xyz".to_vec();
    bytes.extend(packet("?"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Err(Malformed::NotAPacket));
    assert_eq!(framer.drop_unit(Malformed::NotAPacket), 3);
    assert_eq!(framer.next(), Ok(Some(received("?"))));

    let mut bytes = b"ab\x03".to_vec();
    bytes.extend(packet("?"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Err(Malformed::NotAPacket));
    assert_eq!(framer.drop_unit(Malformed::NotAPacket), 2);
    assert_eq!(framer.next(), Ok(Some(Received::Interrupt)));
    assert_eq!(framer.next(), Ok(Some(received("?"))));
}

#[test]
fn a_corrupted_hash_joins_two_copies_into_one_bad_unit() {
    // First copy lost its hash, the resend closes the joined unit
    let mut corrupted = packet("?");
    corrupted[2] = b'X';
    let mut bytes = corrupted.clone();
    bytes.extend(packet("?"));
    bytes.extend(packet("?"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Err(Malformed::BadChecksum));
    assert_eq!(
        framer.drop_unit(Malformed::BadChecksum),
        corrupted.len() + packet("?").len()
    );
    assert_eq!(framer.next(), Ok(Some(received("?"))));
    assert_eq!(framer.next(), Ok(None));
}

#[test]
fn a_body_byte_corrupted_into_a_hash_leaves_stray_bytes_then_the_next_packet() {
    // $q#upported#xx fails its checksum at the early hash
    let mut corrupted = packet("qSupported");
    corrupted[2] = b'#';
    let mut bytes = corrupted.clone();
    bytes.extend(packet("?"));
    let mut framer = framed(&bytes);
    assert_eq!(framer.next(), Err(Malformed::BadChecksum));
    assert_eq!(framer.drop_unit(Malformed::BadChecksum), 5);
    assert_eq!(framer.next(), Err(Malformed::NotAPacket));
    assert_eq!(framer.drop_unit(Malformed::NotAPacket), corrupted.len() - 5);
    assert_eq!(framer.next(), Ok(Some(received("?"))));
}

// Target on opi-hub without session, worker or description
// Packets these tests send never reach the target
fn hub_target() -> HubTarget {
    let config = SupervisorConfig {
        program: WorkerProgram::scripted(PathBuf::from("no-worker"), &[]),
        queue_capacity: 1,
        startup_timeout: Duration::from_secs(1),
        deadlines: CommandDeadlines::uniform(Duration::from_secs(1)),
        max_restarts: 0,
        discovery_deadline: Duration::from_secs(1),
    };
    let link = Link {
        state: RpcState::with_supervisor(config, Arc::new(StaticTargetCatalog::default())),
        credential: ConnectionCredential::issue(),
        session: SessionId::from_be_bytes(0_u128.to_be_bytes()),
    };
    HubTarget::new(link, None)
}

fn stub() -> Stub {
    Stub::new(hub_target()).unwrap()
}

// Stub answer to body
fn answer(stub: &mut Stub, body: &str) -> (String, bool) {
    let answer = stub
        .answer(&Packet { raw: packet(body) })
        .unwrap_or_else(|error| panic!("{body}: {error}"));
    (
        String::from_utf8(answer.bytes).unwrap(),
        answer.after == After::Detached,
    )
}

#[test]
fn packets_this_step_does_not_serve_get_the_empty_reply_never_ok() {
    let mut stub = stub();
    for body in [
        "QStartNoAckMode",
        "qOffsets",
        "x20000000,4",
        "qTStatus",
        "vMustReplyEmpty",
    ] {
        assert_eq!(answer(&mut stub, body), ("$#00".into(), false), "{body}");
    }
}

#[test]
fn q_supported_offers_the_hubs_packet_size_and_no_no_ack_mode() {
    let mut stub = stub();
    let (offered, detached) = answer(&mut stub, "qSupported:multiprocess+;swbreak+");
    assert!(!detached);
    assert!(
        offered.starts_with(&format!("$PacketSize={MAX_PACKET_BYTES:x};")),
        "{offered}"
    );
    assert!(!offered.contains("QStartNoAckMode"), "{offered}");
}

#[test]
fn the_stop_reason_is_t05() {
    let mut stub = stub();
    let (reason, detached) = answer(&mut stub, "?");
    assert!(reason.starts_with("$T05"), "{reason}");
    assert!(!detached);
}

#[test]
fn d_and_its_multiprocess_form_answer_ok_and_detach() {
    for body in ["D", "D;1"] {
        let mut stub = stub();
        assert_eq!(answer(&mut stub, body), ("$OK#9a".into(), true), "{body}");
    }
}

// Hub answers unserved monitor command, as gdbstub would end client
// Line naming the five served commands, then E16
#[test]
fn an_unknown_monitor_command_is_refused_by_the_hub() {
    let mut stub = stub();
    // Hex of served monitor command list (reset, reset halt, halt, accept-user-file, load-warnings)
    let line = "O537570706f72746564206d6f6e69746f7220636f6d6d616e64733a2072657365742c2072657365742068616c742c2068616c742c206163636570742d757365722d66696c65205b636865636b5d2c206c6f61642d7761726e696e67730a";
    // Hex of bogus
    assert_eq!(
        answer(&mut stub, "qRcmd,626f677573"),
        (
            format!("${line}#{:02x}$E16#ac", body_checksum(line.as_bytes())),
            false
        )
    );
}

// Only the exact text halt is served: an argument, upper case or a trailing space
// gets the help line and E16, as any unknown command
#[test]
fn halt_with_an_argument_or_another_case_is_an_unknown_monitor_command() {
    let mut stub = stub();
    let (help, detached) = answer(&mut stub, "qRcmd,626f677573");
    assert!(!detached);
    // halt 100, HALT, halt with a trailing space
    for hex in ["68616c7420313030", "48414c54", "68616c7420"] {
        assert_eq!(
            answer(&mut stub, &format!("qRcmd,{hex}")),
            (help.clone(), false),
            "{hex}"
        );
    }
}

// halt is served: with no session behind the link the halt fails, and the
// hub prints the error line, then OK (never the help line or E16)
#[test]
fn a_failed_monitor_halt_prints_the_error_line_and_answers_ok() {
    let mut stub = stub();
    let (sent, detached) = answer(&mut stub, "qRcmd,68616c74");
    assert!(!detached);
    let (console, last) = sent.split_at(sent.find("$OK#9a").unwrap_or_else(|| panic!("{sent}")));
    assert_eq!(last, "$OK#9a");
    let hex = console
        .strip_prefix("$O")
        .and_then(|rest| rest.split('#').next())
        .unwrap_or_else(|| panic!("{sent}"));
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("Error while halting target: "), "{text}");
    assert!(
        text.ends_with('\n') && text.len() > "Error while halting target: \n".len(),
        "{text}"
    );
}

// Every kept warning line of the last load is printed, in order
#[test]
fn load_warnings_prints_every_kept_line_in_order() {
    let mut target = hub_target();
    target.load_warnings = Some(vec!["first warning".into(), "second warning".into()]);
    let mut stub = Stub::new(target).unwrap();
    // Hex of "first warning\nsecond warning\n"
    let lines = "O6669727374207761726e696e670a7365636f6e64207761726e696e670a";
    // Hex of load-warnings
    assert_eq!(
        answer(&mut stub, "qRcmd,6c6f61642d7761726e696e6773"),
        (
            format!("${lines}#{:02x}$OK#9a", body_checksum(lines.as_bytes())),
            false
        )
    );
}

// Load blocks as runs by address, gap between them kept
#[test]
fn a_load_is_its_runs_with_the_gaps_kept() {
    let mut image = FlashImage::default();
    image.insert(0x0800_0000, b"0123456789abcdef").unwrap();
    image.insert(0x0800_0100, b"ghijklmn").unwrap();
    assert_eq!(
        image.into_runs(),
        [
            (0x0800_0000, b"0123456789abcdef".to_vec()),
            (0x0800_0100, b"ghijklmn".to_vec()),
        ]
    );
}

// Run across a 64 KiB boundary stays one run
#[test]
fn a_block_across_a_64k_boundary_stays_one_run() {
    let mut image = FlashImage::default();
    let bytes: Vec<u8> = (0..16).collect();
    image.insert(0x0800_fff8, &bytes).unwrap();
    assert_eq!(image.into_runs(), [(0x0800_fff8, bytes)]);
}

// Touching blocks join in any order
#[test]
fn touching_blocks_join_into_one_run() {
    let mut image = FlashImage::default();
    image.insert(0x0800_0008, b"89abcdef").unwrap();
    image.insert(0x0800_0000, b"01234567").unwrap();
    image.insert(0x0800_0010, b"ghijklmn").unwrap();
    assert_eq!(
        image.into_runs(),
        [(0x0800_0000, b"0123456789abcdefghijklmn".to_vec())]
    );
}

// Block overlapping a kept run refused (image unchanged)
// Empty block ignored
#[test]
fn an_overlapping_block_is_refused_and_an_empty_one_ignored() {
    let mut image = FlashImage::default();
    image.insert(0x0800_0008, b"89abcdef").unwrap();
    for (start, data) in [
        (0x0800_000c_u64, &b"CDEF0123"[..]),
        (0x0800_0004, &b"4567CDEF"[..]),
        (0x0800_0000, &b"0123456789abcdefghij"[..]),
    ] {
        assert_eq!(image.insert(start, data), Err(Overlap), "{start:x}");
    }
    assert_eq!(image.insert(0x0800_000c, b""), Ok(()));
    assert_eq!(image.into_runs(), [(0x0800_0008, b"89abcdef".to_vec())]);
    let mut empty = FlashImage::default();
    assert_eq!(empty.insert(0x0800_0000, b""), Ok(()));
    assert!(empty.is_empty());
}

// Address past 32 bits kept (no Intel HEX limit on the runs)
#[test]
fn an_address_past_32_bits_keeps_its_run() {
    let mut image = FlashImage::default();
    image.insert(0x1_0000_0000, b"0").unwrap();
    assert_eq!(image.into_runs(), [(0x1_0000_0000, b"0".to_vec())]);
}

// Memory map flash regions (probe-rs worker form)
// Touching regions join, RAM, ROM and unparsable regions left out
#[test]
fn flash_ranges_are_the_maps_flash_regions_joined() {
    let probe_rs = "<?xml version=\"1.0\"?>\n<memory-map>\n\
        <memory type=\"ram\" start=\"0x20000000\" length=\"0x4000\"/>\n\
        <memory type=\"rom\" start=\"0x1fffc800\" length=\"0x3000\"/>\n\
        <memory type=\"flash\" start=\"0x8010000\" length=\"0x10000\">\n\
        <property name=\"blocksize\">0x800</property>\n</memory>\n\
        <memory type=\"flash\" start=\"0x8000000\" length=\"0x10000\">\n\
        <property name=\"blocksize\">0x400</property>\n</memory>\n\
        <memory type='flash' start='0x1ffff800' length='16'>\n\
        <property name=\"blocksize\">0x10</property>\n</memory>\n</memory-map>";
    assert_eq!(
        flash_ranges(probe_rs),
        [0x0800_0000..0x0802_0000, 0x1fff_f800..0x1fff_f810]
    );
    assert!(
        flash_ranges(
            "<memory-map><memory type=\"flash\" start=\"x\" length=\"0x10\"/></memory-map>"
        )
        .is_empty()
    );
}

// STM32H743VITx Armv7em map entries as the probe-rs worker gives them
// before the gap fill (opi-engine 71b04b3c)
const H743_LISTED: &str = concat!(
    r#"<memory type="ram" start="0x0" length="0x10000"/>\n"#,
    r#"<memory type="ram" start="0x20000000" length="0x20000"/>\n"#,
    r#"<memory type="ram" start="0x24000000" length="0x80000"/>\n"#,
    r#"<memory type="ram" start="0x30000000" length="0x20000"/>\n"#,
    r#"<memory type="ram" start="0x30020000" length="0x20000"/>\n"#,
    r#"<memory type="ram" start="0x30040000" length="0x8000"/>\n"#,
    r#"<memory type="ram" start="0x38000000" length="0x10000"/>\n"#,
    r#"<memory type="flash" start="0x8000000" length="0x100000"><property name="blocksize">0x20000</property></memory>\n"#,
    r#"<memory type="flash" start="0x8100000" length="0x100000"><property name="blocksize">0x20000</property></memory>\n"#,
    r#"<memory type="flash" start="0x60000000" length="0x4000000"><property name="blocksize">0x20000</property></memory>\n"#,
    r#"<memory type="flash" start="0x90000000" length="0x4000000"><property name="blocksize">0x10000</property></memory>\n"#,
    r#"<memory type="flash" start="0xa0000000" length="0x20000000"><property name="blocksize">0x200</property></memory>\n"#,
);
// The ram entries the gap fill adds for every H743 address no entry covers
const H743_GAPS: &str = concat!(
    r#"<memory type="ram" start="0x10000" length="0x7ff0000"/>\n"#,
    r#"<memory type="ram" start="0x8200000" length="0x17e00000"/>\n"#,
    r#"<memory type="ram" start="0x20020000" length="0x3fe0000"/>\n"#,
    r#"<memory type="ram" start="0x24080000" length="0xbf80000"/>\n"#,
    r#"<memory type="ram" start="0x30048000" length="0x7fb8000"/>\n"#,
    r#"<memory type="ram" start="0x38010000" length="0x27ff0000"/>\n"#,
    r#"<memory type="ram" start="0x64000000" length="0x2c000000"/>\n"#,
    r#"<memory type="ram" start="0x94000000" length="0xc000000"/>\n"#,
    r#"<memory type="ram" start="0xc0000000" length="0x3fffffff"/>\n"#,
);

// GDB load sees the same flash on the H743 with or without the gap fill
#[test]
fn ram_gap_entries_leave_the_flash_ranges_unchanged() {
    let head = "<?xml version=\"1.0\"?>\n<memory-map>\n";
    let before = format!("{head}{H743_LISTED}</memory-map>");
    let after = format!("{head}{H743_LISTED}{H743_GAPS}</memory-map>");
    assert_eq!(
        flash_ranges(&before),
        [
            0x0800_0000..0x0820_0000,
            0x6000_0000..0x6400_0000,
            0x9000_0000..0x9400_0000,
            0xa000_0000..0xc000_0000
        ]
    );
    assert_eq!(flash_ranges(&after), flash_ranges(&before));
}

// Program skips erase only when every run lies in the erased ranges
// Touching or overlapping ranges join in any order, no ranges is false
#[test]
fn runs_inside_the_erased_ranges_skip_the_erase() {
    let runs = [(0x0800_0000, vec![0; 16]), (0x0800_07fc, vec![0; 8])];
    let seam = [0x0800_0800..0x0800_1000, 0x0800_0000..0x0800_0800];
    assert!(inside(&runs, &seam));
    assert!(inside(
        &runs,
        &[0x0800_0000..0x0800_0900, 0x0800_0400..0x0800_0c00]
    ));
    assert!(!inside(&runs, &seam[1..]));
    assert!(!inside(
        &runs,
        &[0x0800_0000..0x0800_0800, 0x0800_0804..0x0800_1000]
    ));
    assert!(!inside(&runs, &[]));
    assert!(!inside(&[(u64::MAX, vec![0; 2])], &[0..1, 1..u64::MAX]));
}

// Earlier block not touching a run stays apart (image as address order)
#[test]
fn a_block_before_a_run_it_does_not_touch_keeps_the_gap() {
    let mut image = FlashImage::default();
    image.insert(0x0800_0100, b"ghijklmn").unwrap();
    image.insert(0x0800_0000, b"0123456789abcdef").unwrap();
    assert_eq!(
        image.into_runs(),
        [
            (0x0800_0000, b"0123456789abcdef".to_vec()),
            (0x0800_0100, b"ghijklmn".to_vec()),
        ]
    );
}

// Matrix thread packets get gdbstub one-thread answers
#[test]
fn the_matrix_thread_packets_answer_for_one_thread() {
    let mut stub = stub();
    for (body, reply) in [
        ("Hg0", "$OK#9a"),
        ("Hc-1", "$OK#9a"),
        ("qAttached", "$1#31"),
        ("qfThreadInfo", "$m01#ce"),
        ("qsThreadInfo", "$l#6c"),
    ] {
        assert_eq!(answer(&mut stub, body), (reply.into(), false), "{body}");
    }
}

// vCont passes only as one c or s, then at most one plain c
// Every other form is E16 from opi-hub before gdbstub sees it
#[test]
fn a_vcont_outside_the_single_thread_forms_is_einval() {
    for body in [
        "vCont;t",
        "vCont;r0,4",
        "vCont;c;s",
        "vCont;C1e",
        "vCont;S05",
        "vCont;s;s",
        "vCont;c;c;c",
        "vCont;",
    ] {
        let mut stub = stub();
        assert_eq!(answer(&mut stub, body), ("$E16#ac".into(), false), "{body}");
    }
    for body in ["vCont;c", "vCont;s", "vCont;s:p1.1;c", "vCont;c:p1.1;c"] {
        let mut stub = stub();
        let resumed = stub
            .answer(&Packet { raw: packet(body) })
            .unwrap_or_else(|error| panic!("{body}: {error}"));
        assert_eq!(resumed.after, After::Resumed, "{body}");
    }
    let mut stub = stub();
    assert_eq!(
        answer(&mut stub, "vCont?").0,
        format!("$vCont;c;C;s;S#{:02x}", body_checksum(b"vCont;c;C;s;S"))
    );
}

// k and vKill end client uncleanly (no bytes, client acked it)
#[test]
fn k_and_vkill_end_the_client_uncleanly() {
    for body in ["k", "vKill;1"] {
        let mut stub = stub();
        let ended = stub
            .answer(&Packet { raw: packet(body) })
            .unwrap_or_else(|error| panic!("{body}: {error}"));
        assert_eq!(
            (ended.bytes, ended.after),
            (Vec::new(), After::Killed),
            "{body}"
        );
    }
}

// Session error names errno (RPC argument refusal EINVAL whatever data)
// No free comparator ENOSPC, any other refusal EIO
#[test]
fn a_session_refusal_names_its_errno() {
    let refusal = |code: i32, data: Option<serde_json::Value>| {
        let error = RpcError {
            code,
            message: "refused".into(),
            data,
        };
        match refused::<()>(&error) {
            TargetError::Errno(errno) => errno,
            _ => panic!("{code}: not an errno"),
        }
    };
    let exhausted_breakpoints =
        serde_json::json!({"code": "breakpoint_units_exhausted", "limit": 4});
    let exhausted_watchpoints =
        serde_json::json!({"code": "watchpoint_units_exhausted", "limit": 2});
    assert_eq!(refusal(-32602, None), 22);
    assert_eq!(refusal(-32602, Some(exhausted_breakpoints.clone())), 22);
    assert_eq!(refusal(-32004, Some(exhausted_breakpoints)), 28);
    assert_eq!(refusal(-32004, Some(exhausted_watchpoints)), 28);
    assert_eq!(
        refusal(
            -32004,
            Some(serde_json::json!({"code": "breakpoint_not_set"}))
        ),
        5
    );
    assert_eq!(
        refusal(
            -32004,
            Some(serde_json::json!({"code": "watchpoint_not_set"}))
        ),
        5
    );
    assert_eq!(refusal(-32012, None), 5);
}

// Contract -32031 exhausted-unit replies are ENOSPC
#[test]
fn a_contract_exhausted_unit_reply_is_enospc() {
    for text in [
        include_str!("../../../../contracts/fixtures/err_32031_breakpoint_units_exhausted.json"),
        include_str!("../../../../contracts/fixtures/err_32031_watchpoint_units_exhausted.json"),
    ] {
        let reply: serde_json::Value = serde_json::from_str(text).unwrap();
        let error: RpcError = serde_json::from_value(reply["error"].clone()).unwrap();
        assert_eq!(error.code, -32031);
        match refused::<()>(&error) {
            TargetError::Errno(errno) => assert_eq!(errno, 28, "{text}"),
            _ => panic!("{text}: not an errno"),
        }
    }
}

// Write test stall bound and pipe size (small so reply taken in pieces)
const WRITE_STALL: Duration = Duration::from_millis(300);
const PIPE_BYTES: usize = 64;
const REPLY_BYTES: usize = 1024;
// Slow reader take per third of bound (a byte well inside each bound)
const SLOW_STEP_BYTES: usize = 128;
// Stall notice slack after bound
const STALL_MARGIN: Duration = Duration::from_millis(500);

fn reply_bytes() -> Vec<u8> {
    (0..REPLY_BYTES)
        .map(|at| u8::try_from(at % 251).unwrap())
        .collect()
}

// Slow steady reader lets reply write run past stall bound intact
// Stall clock restarts per byte taken, not once per reply
#[tokio::test(start_paused = true)]
async fn a_reply_taken_slowly_but_steadily_is_sent_whole_past_the_stall_bound() {
    use tokio::io::AsyncReadExt;

    let (mut writer, mut reader) = tokio::io::duplex(PIPE_BYTES);
    let slow = tokio::spawn(async move {
        let mut taken = Vec::new();
        let mut chunk = [0u8; SLOW_STEP_BYTES];
        while taken.len() < REPLY_BYTES {
            tokio::time::sleep(WRITE_STALL / 3).await;
            let read = reader.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0, "the writer ended after {} bytes", taken.len());
            taken.extend_from_slice(&chunk[..read]);
        }
        taken
    });
    let reply = reply_bytes();
    let started = tokio::time::Instant::now();
    assert_eq!(
        write_bounded(&mut writer, &reply, WRITE_STALL).await,
        Written::Sent
    );
    let writing = started.elapsed();
    assert!(
        writing > WRITE_STALL,
        "the write took {writing:?}, not more than the stall bound, so nothing was proven"
    );
    assert_eq!(slow.await.unwrap(), reply);
}

// Reader taking nothing ends write as stall at bound
#[tokio::test]
async fn a_reply_nobody_takes_stalls_at_the_bound() {
    let (mut writer, _reader) = tokio::io::duplex(PIPE_BYTES);
    let started = std::time::Instant::now();
    assert_eq!(
        write_bounded(&mut writer, &reply_bytes(), WRITE_STALL).await,
        Written::Stalled
    );
    let waited = started.elapsed();
    assert!(
        waited >= WRITE_STALL && waited < WRITE_STALL + STALL_MARGIN,
        "stalled after {waited:?}"
    );
}

// Gone reader ends write as gone, not as stall
#[tokio::test]
async fn a_reply_to_a_closed_reader_is_gone() {
    let (mut writer, reader) = tokio::io::duplex(PIPE_BYTES);
    drop(reader);
    assert_eq!(
        write_bounded(&mut writer, &reply_bytes(), WRITE_STALL).await,
        Written::Gone
    );
}

// GDB port table (no test here binds a port, so ranges are any numbers)
use super::ports::{GDB_PORTS_FILE, PortTable};

// Fresh empty folder per table
fn table_dir(label: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("opi-hub-gdb-ports-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// Table file read back as JSON
fn saved_ports(dir: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.join(GDB_PORTS_FILE)).unwrap()).unwrap()
}

// New serial takes lowest free port and keeps it
// Table reread from folder (as next opi-hub) keeps ports, then next free
#[test]
fn a_serial_keeps_its_port_across_a_reload_and_a_new_one_takes_the_next() {
    let dir = table_dir("reload");
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, 5000, 4);
    assert_eq!(table.port_for("S"), Some(5000));
    assert_eq!(table.port_for("T"), Some(5001));
    assert_eq!(table.port_for("S"), Some(5000));
    assert_eq!(saved_ports(&dir), serde_json::json!({"S": 5000, "T": 5001}));
    let raw = std::fs::read_to_string(dir.join(GDB_PORTS_FILE)).unwrap();
    assert!(raw.ends_with("}\n"), "{raw:?}");
    assert!(!dir.join("gdb-ports.json.tmp").exists());
    drop(table);
    let again = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, 5000, 4);
    assert_eq!(again.port_for("T"), Some(5001));
    assert_eq!(again.port_for("S"), Some(5000));
    assert_eq!(again.port_for("U"), Some(5002));
    std::fs::remove_dir_all(dir).unwrap();
}

// New serial save leaves table 0600, known serial saves none (POSIX)
#[test]
fn a_new_serials_save_leaves_the_table_owner_only() {
    let dir = table_dir("owner-only");
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, 5000, 4);
    assert_eq!(table.port_for("S"), Some(5000));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = dir.join(GDB_PORTS_FILE);
        let mode = || std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(table.port_for("S"), Some(5000));
        assert_eq!(mode(), 0o644);
        assert_eq!(table.port_for("T"), Some(5001));
        assert_eq!(mode(), 0o600);
    }
    drop(table);
    std::fs::remove_dir_all(dir).unwrap();
}

// Saved port outside range stays serial port (range still from start)
#[test]
fn a_saved_port_outside_the_range_is_kept() {
    let dir = table_dir("outside");
    std::fs::write(dir.join(GDB_PORTS_FILE), r#"{"OLD": 9000, "MID": 5001}"#).unwrap();
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, 5000, 3);
    assert_eq!(table.port_for("OLD"), Some(9000));
    assert_eq!(table.port_for("NEW"), Some(5000));
    assert_eq!(table.port_for("NEXT"), Some(5002));
    assert_eq!(
        saved_ports(&dir),
        serde_json::json!({"OLD": 9000, "MID": 5001, "NEW": 5000, "NEXT": 5002})
    );
    std::fs::remove_dir_all(dir).unwrap();
}

// Two concurrent new serials get two ports and file names both
// Choice and save are one step
#[test]
fn two_new_serials_asked_at_once_get_two_ports_and_both_are_saved() {
    for round in 0..20 {
        let dir = table_dir(&format!("concurrent-{round}"));
        let table = Arc::new(PortTable::load(
            &dir,
            crate::lifecycle::FolderFound::Private,
            5000,
            4,
        ));
        let start = Arc::new(std::sync::Barrier::new(2));
        let ask = |serial: &'static str| {
            let (table, start) = (Arc::clone(&table), Arc::clone(&start));
            std::thread::spawn(move || {
                start.wait();
                table.port_for(serial).unwrap()
            })
        };
        let (first, second) = (ask("S"), ask("T"));
        let (first, second) = (first.join().unwrap(), second.join().unwrap());
        assert_ne!(first, second, "round {round}");
        assert_eq!(
            saved_ports(&dir),
            serde_json::json!({"S": first, "T": second}),
            "round {round}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}

// Full range gives new serial no port and leaves file unchanged
// Saved serial still gets its port
#[test]
fn a_full_range_gives_no_port_and_writes_nothing() {
    let dir = table_dir("full");
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, 5000, 1);
    assert_eq!(table.port_for("S"), Some(5000));
    let before = std::fs::read(dir.join(GDB_PORTS_FILE)).unwrap();
    assert_eq!(table.port_for("T"), None);
    assert_eq!(table.port_for("T"), None);
    assert_eq!(table.port_for("S"), Some(5000));
    assert_eq!(std::fs::read(dir.join(GDB_PORTS_FILE)).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

// Set only in process table log test starts
const TABLE_LOG_CHILD: &str = "OPI_HUB_TEST_GDB_TABLE_LOG_CHILD";
const TABLE_LOG_TEST: &str =
    "gdb::tests::a_bad_table_file_logs_once_and_starts_empty_and_a_failed_save_keeps_the_port";

// Bad file logs one line, empty table, next save writes only new serial
// Failed save logs one line, port kept for run (child stderr read here)
#[test]
fn a_bad_table_file_logs_once_and_starts_empty_and_a_failed_save_keeps_the_port() {
    // Child names folders by parent tag (so both read same paths)
    let child = std::env::var(TABLE_LOG_CHILD).ok();
    let tag = child
        .clone()
        .unwrap_or_else(|| std::process::id().to_string());
    let dir = |label: &str| std::env::temp_dir().join(format!("opi-hub-gdb-ports-{label}-{tag}"));
    let (malformed, unreadable, missing) = (dir("malformed"), dir("unreadable"), dir("missing"));
    if child.is_some() {
        for dir in [&malformed, &unreadable, &missing] {
            let _ = std::fs::remove_dir_all(dir);
        }
        std::fs::create_dir_all(&malformed).unwrap();
        std::fs::write(malformed.join(GDB_PORTS_FILE), b"{\"S\": 5000,").unwrap();
        let table = PortTable::load(&malformed, crate::lifecycle::FolderFound::Private, 5000, 4);
        assert_eq!(table.port_for("T"), Some(5000));
        assert_eq!(saved_ports(&malformed), serde_json::json!({"T": 5000}));
        // Folder in file place cannot be read as file
        std::fs::create_dir_all(unreadable.join(GDB_PORTS_FILE)).unwrap();
        let table = PortTable::load(&unreadable, crate::lifecycle::FolderFound::Private, 5000, 4);
        assert_eq!(table.port_for("U"), Some(5000));
        // No folder at all (every save fails)
        let table = PortTable::load(&missing, crate::lifecycle::FolderFound::Private, 5000, 4);
        assert_eq!(table.port_for("V"), Some(5000));
        assert_eq!(table.port_for("W"), Some(5001));
        assert_eq!(table.port_for("V"), Some(5000));
        assert!(!missing.exists());
        return;
    }
    let child = opi_spawn::rerun_test(TABLE_LOG_TEST, &[(TABLE_LOG_CHILD, tag.as_ref())]).unwrap();
    let output = opi_spawn::wait_rerun(child, opi_spawn::RERUN_BOUND)
        .expect("the table-log child did not finish");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    let lines_with = |head: &str| stderr.lines().filter(|line| line.starts_with(head)).count();
    let table_line = |dir: &std::path::Path, what: &str| {
        format!(
            "gdb: port table {}: {what}",
            dir.join(GDB_PORTS_FILE).display()
        )
    };
    assert_eq!(
        lines_with(&table_line(&malformed, "malformed, starting empty: ")),
        1,
        "{stderr}"
    );
    assert_eq!(
        lines_with(&table_line(&unreadable, "unreadable, starting empty: ")),
        1,
        "{stderr}"
    );
    // Folder in file place also refuses save
    assert_eq!(
        lines_with(&table_line(
            &unreadable,
            "not saved, port 5000 kept for this run: "
        )),
        1,
        "{stderr}"
    );
    assert_eq!(
        lines_with(&table_line(
            &missing,
            "not saved, port 5000 kept for this run: "
        )),
        1,
        "{stderr}"
    );
    assert_eq!(
        lines_with(&table_line(
            &missing,
            "not saved, port 5001 kept for this run: "
        )),
        1,
        "{stderr}"
    );
    assert_eq!(lines_with("gdb: port table "), 5, "{stderr}");
    std::fs::remove_dir_all(malformed).unwrap();
    std::fs::remove_dir_all(unreadable).unwrap();
}

// Door port as bind chooses it from table
use super::{Bound, Door, DoorFault, Fallback, Limits, bind, peer};
use crate::sessions::ProbeSerial;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

// Port run per test, reserved across test processes, free on loopback
// Below system ranges (Linux 32768, Windows 49152), RPC tests 26000 up
fn free_ports(count: u16) -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(25_000);
    crate::test_ports::free_ports(&NEXT, 26_000, count)
}

fn loopback(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn unique(serial: &str) -> ProbeSerial {
    ProbeSerial::Unique(serial.into())
}

// Door listener takes a connect
async fn accepts(address: SocketAddr) {
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(address),
    )
    .await
    .expect("the door did not accept in time")
    .expect("the door refused a connect");
}

// Door of a bind that opened one (a withheld door fails the test)
fn open(bound: std::io::Result<Bound>) -> std::io::Result<(Door, Option<Fallback>)> {
    bound.map(|bound| match bound {
        Bound::Open(door, fallback) => (door, fallback),
        Bound::Withheld(withheld) => panic!("door withheld: {withheld:?}"),
    })
}

// Limits whose port holders all read as this account
fn same_holder() -> Limits {
    holder_limits(peer::Holder::Same).0
}

// Bind on the current runtime with no port release wait (as attach)
fn bind_here(
    limits: &Limits,
    table: Option<&PortTable>,
    serial: &ProbeSerial,
) -> std::io::Result<Bound> {
    let runtime = tokio::runtime::Handle::try_current().ok();
    bind(limits, table, serial, runtime.as_ref(), Duration::ZERO)
}

// Door of a bind on the current runtime
fn bind_now(
    limits: &Limits,
    table: Option<&PortTable>,
    serial: &ProbeSerial,
) -> std::io::Result<(Door, Option<Fallback>)> {
    open(bind_here(limits, table, serial))
}

// Both door listen ways (plain listener, socket from test send buffer)
fn both_listens() -> [Limits; 2] {
    [
        same_holder(),
        Limits {
            send_buffer: Some(64 * 1024),
            ..same_holder()
        },
    ]
}

// Two probes with own serials get first two range ports on loopback
// No fallback, table saves both, doors accept
#[tokio::test]
async fn two_probes_with_their_own_serials_get_the_first_two_ports() {
    for limits in both_listens() {
        let dir = table_dir(&format!("two-{}", limits.send_buffer.is_some()));
        let first = free_ports(2);
        let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 2);
        let (s, fallback) = bind_now(&limits, Some(&table), &unique("S")).unwrap();
        assert!(fallback.is_none(), "{fallback:?}");
        assert_eq!(s.address(), loopback(first));
        let (t, fallback) = bind_now(&limits, Some(&table), &unique("T")).unwrap();
        assert!(fallback.is_none(), "{fallback:?}");
        assert_eq!(t.address(), loopback(first + 1));
        accepts(s.address()).await;
        accepts(t.address()).await;
        assert_eq!(
            saved_ports(&dir),
            serde_json::json!({"S": first, "T": first + 1})
        );
        drop((s, t));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

// No, shared or new serial on full range gets system port and reason
// Table file unchanged
#[tokio::test]
async fn a_probe_without_a_port_of_its_own_gets_a_system_port_and_its_reason() {
    let dir = table_dir("reasons");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    assert_eq!(table.port_for("OTHER"), Some(first));
    let before = std::fs::read(dir.join(GDB_PORTS_FILE)).unwrap();
    for (serial, expected) in [
        (ProbeSerial::Missing, "no probe serial"),
        (ProbeSerial::Shared, "probe serial shared"),
        (unique("NEW"), "port range full"),
    ] {
        let (door, fallback) = bind_now(&Limits::default(), Some(&table), &serial).unwrap();
        let fallback = fallback.unwrap_or_else(|| panic!("{serial:?}: no fallback"));
        assert_eq!(fallback.to_string(), expected, "{serial:?}");
        let expected_kind = match serial {
            ProbeSerial::Missing => matches!(fallback, Fallback::NoSerial),
            ProbeSerial::Shared => matches!(fallback, Fallback::SharedSerial),
            ProbeSerial::Unique(_) => matches!(fallback, Fallback::RangeFull),
        };
        assert!(expected_kind, "{serial:?}: {fallback:?}");
        assert_eq!(door.address().ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(door.address().port(), first, "{serial:?}");
        assert!(
            door.address().port() >= 32_768,
            "{serial:?}: {}",
            door.address()
        );
        accepts(door.address()).await;
    }
    assert_eq!(std::fs::read(dir.join(GDB_PORTS_FILE)).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

// No table puts every door on system port without fallback (any serial)
#[tokio::test]
async fn without_a_table_every_door_is_on_a_system_port_with_no_fallback() {
    for serial in [unique("S"), ProbeSerial::Missing, ProbeSerial::Shared] {
        let (door, fallback) = bind_now(&Limits::default(), None, &serial).unwrap();
        assert!(fallback.is_none(), "{serial:?}: {fallback:?}");
        assert!(
            door.address().port() >= 32_768,
            "{serial:?}: {}",
            door.address()
        );
        accepts(door.address()).await;
    }
}

// Holder greeting read by a connect to held port
const HOLDER_GREETING: &[u8] = b"holder\n";

// Other program on probe port (listener or socket only bound)
enum Holder {
    Listening(std::net::TcpListener),
    Bound(tokio::net::TcpSocket),
}

// Port held on loopback by other program sends door to system port
// Table keeps probe port, connect reaches holder, freed port comes back
#[tokio::test]
async fn a_port_another_program_holds_falls_back_and_comes_back_when_freed() {
    a_held_port_falls_back_and_comes_back(Ipv4Addr::LOCALHOST).await;
}

// Same on wildcard address, holder bound without listen (no prompt)
// Connect then refused, proving door did not take port
#[tokio::test]
async fn a_port_held_on_the_wildcard_address_falls_back_and_comes_back_when_freed() {
    a_held_port_falls_back_and_comes_back(Ipv4Addr::UNSPECIFIED).await;
}

async fn a_held_port_falls_back_and_comes_back(holder_ip: Ipv4Addr) {
    for limits in both_listens() {
        let label = format!("held-{holder_ip}-{}", limits.send_buffer.is_some());
        let dir = table_dir(&label.replace(['.', ':'], "-"));
        let first = free_ports(1);
        let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
        let holder = if holder_ip.is_loopback() {
            Holder::Listening(std::net::TcpListener::bind((holder_ip, first)).unwrap())
        } else {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((holder_ip, first).into()).unwrap();
            Holder::Bound(socket)
        };
        let (door, fallback) = bind_now(&limits, Some(&table), &unique("S")).unwrap();
        let Some(Fallback::Refused { port, error }) = &fallback else {
            panic!("{label}: not refused: {fallback:?}");
        };
        assert_eq!(*port, first, "{label}");
        assert_eq!(
            fallback.as_ref().unwrap().to_string(),
            format!("port {first} refused: {error}"),
            "{label}"
        );
        assert_ne!(door.address().port(), first, "{label}");
        accepts(door.address()).await;
        assert_eq!(
            saved_ports(&dir),
            serde_json::json!({"S": first}),
            "{label}"
        );
        match holder {
            Holder::Listening(holder) => {
                let greeted = std::thread::spawn(move || {
                    let (mut client, _) = holder.accept().unwrap();
                    std::io::Write::write_all(&mut client, HOLDER_GREETING).unwrap();
                    holder
                });
                let mut reached = tokio::net::TcpStream::connect(loopback(first))
                    .await
                    .unwrap();
                let mut greeting = vec![0; HOLDER_GREETING.len()];
                tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::io::AsyncReadExt::read_exact(&mut reached, &mut greeting),
                )
                .await
                .unwrap_or_else(|_| panic!("{label}: the holder was not reached"))
                .unwrap();
                assert_eq!(greeting, HOLDER_GREETING, "{label}");
                drop(reached);
                drop(greeted.join().unwrap());
            }
            Holder::Bound(holder) => {
                let reached = tokio::net::TcpStream::connect(loopback(first)).await;
                assert!(reached.is_err(), "{label}: the door took the port");
                drop(holder);
            }
        }
        drop(door);
        let (again, fallback) = bind_now(&limits, Some(&table), &unique("S")).unwrap();
        assert!(fallback.is_none(), "{label}: {fallback:?}");
        assert_eq!(again.address(), loopback(first), "{label}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}

// Failed fixed-port bind falls back with error and keeps table entry
// System-port fault fails only a door needing system port
#[tokio::test]
async fn a_failed_fixed_bind_falls_back_and_a_failed_system_bind_is_no_door() {
    let dir = table_dir("faults");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    let fixed_fault = Limits {
        fault: Some(DoorFault::FixedBind),
        ..same_holder()
    };
    let (door, fallback) = bind_now(&fixed_fault, Some(&table), &unique("S")).unwrap();
    let Some(Fallback::Refused { port, error }) = fallback else {
        panic!("not refused: {fallback:?}");
    };
    assert_eq!(port, first);
    assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    assert_ne!(door.address().port(), first);
    assert_eq!(saved_ports(&dir), serde_json::json!({"S": first}));
    drop(door);
    let system_fault = Limits {
        fault: Some(DoorFault::Bind),
        ..Limits::default()
    };
    let (door, fallback) = bind_now(&system_fault, Some(&table), &unique("S")).unwrap();
    assert!(fallback.is_none(), "{fallback:?}");
    assert_eq!(door.address(), loopback(first));
    drop(door);
    // Failed system bind after fallback names it, bare error with no table
    let cause = std::io::Error::from(std::io::ErrorKind::AddrNotAvailable);
    for (table, serial, text) in [
        (
            Some(&table),
            ProbeSerial::Missing,
            format!("{cause} (after port fallback: no probe serial)"),
        ),
        (None, unique("S"), cause.to_string()),
    ] {
        let failed = bind_now(&system_fault, table, &serial).err();
        assert_eq!(
            failed.as_ref().map(std::io::Error::kind),
            Some(std::io::ErrorKind::AddrNotAvailable),
            "{serial:?}"
        );
        assert_eq!(failed.unwrap().to_string(), text, "{serial:?}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

// Bind with no runtime handle fails, so caller logs no door
#[test]
fn a_bind_with_no_handle_fails_as_before() {
    let failed = bind(&Limits::default(), None, &unique("S"), None, Duration::ZERO).err();
    assert_eq!(
        failed.map(|error| error.to_string()),
        Some("no reactor running".to_owned())
    );
}

// Handle kept past runtime shutdown binds on plain thread
// Bind returns within bound with no door (no panic, no hang)
#[test]
fn a_bind_on_a_shut_down_runtime_returns_no_door_within_a_bound() {
    const BIND_BOUND: Duration = Duration::from_secs(5);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = runtime.handle().clone();
    drop(runtime);
    let (sent, bound) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let door = bind(
            &Limits::default(),
            None,
            &unique("S"),
            Some(&handle),
            Duration::ZERO,
        );
        sent.send(open(door).map(|(door, _)| door.address()))
            .unwrap();
    });
    let door = bound
        .recv_timeout(BIND_BOUND)
        .expect("bind panicked or hung");
    assert!(door.is_err(), "{door:?}");
}

// Fixed port of an old door still listening is retried within the wait
// Taken once the old listener closes (same address, no fallback)
#[test]
fn a_fixed_port_held_by_an_old_listener_is_taken_once_it_closes_within_the_wait() {
    const OLD_CLOSES_AFTER: Duration = Duration::from_millis(100);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = runtime.handle();
    let dir = table_dir("release");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    let limits = Limits::default();
    let (old, _) = open(bind(
        &limits,
        Some(&table),
        &unique("S"),
        Some(handle),
        Duration::ZERO,
    ))
    .unwrap();
    assert_eq!(old.address(), loopback(first));
    let closer = std::thread::spawn(move || {
        std::thread::sleep(OLD_CLOSES_AFTER);
        drop(old);
    });
    let (door, fallback) = open(bind(
        &limits,
        Some(&table),
        &unique("S"),
        Some(handle),
        Duration::from_secs(5),
    ))
    .unwrap();
    closer.join().unwrap();
    assert!(fallback.is_none(), "{fallback:?}");
    assert_eq!(door.address(), loopback(first));
    drop(door);
    std::fs::remove_dir_all(dir).unwrap();
}

// Fixed port still held when the wait ends falls back with its cause
#[test]
fn a_fixed_port_still_held_after_the_wait_falls_back_with_its_cause() {
    const WAIT: Duration = Duration::from_millis(100);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = runtime.handle();
    let dir = table_dir("release-held");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    let limits = same_holder();
    let (old, _) = open(bind(
        &limits,
        Some(&table),
        &unique("S"),
        Some(handle),
        Duration::ZERO,
    ))
    .unwrap();
    let started = std::time::Instant::now();
    let (door, fallback) = open(bind(
        &limits,
        Some(&table),
        &unique("S"),
        Some(handle),
        WAIT,
    ))
    .unwrap();
    assert!(started.elapsed() >= WAIT, "{:?}", started.elapsed());
    let Some(Fallback::Refused { port, error }) = fallback else {
        panic!("not refused: {fallback:?}");
    };
    assert_eq!((port, error.kind()), (first, std::io::ErrorKind::AddrInUse));
    assert_ne!(door.address().port(), first);
    drop((old, door));
    std::fs::remove_dir_all(dir).unwrap();
}

// No hub source or test listens on wildcard (Windows firewall prompt)
// Only gdb/mod.rs binds it, without listen, which measured no prompt
#[test]
fn no_hub_source_or_test_listens_on_the_wildcard_address() {
    // Names split so this file passes its own scan
    let wildcard = [
        format!("Ipv4Addr::{}", "UNSPECIFIED"),
        format!("Ipv6Addr::{}", "UNSPECIFIED"),
        format!("\"0.0.0.{}\"", 0),
        format!("\"0.0.0.{}:", 0),
        format!("[0, 0, 0, {}]", 0),
        format!("\":{}\"", ":"),
    ];
    let listener = format!("TcpListener::{}", "bind");
    let listen = format!(".{}(", "listen");
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let mut pending = vec![crates.to_path_buf()];
    let mut found = Vec::new();
    let mut exempt = 0;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                let lines: Vec<&str> = text.lines().collect();
                let test_code = path.ends_with("tests.rs")
                    || path.components().any(|part| part.as_os_str() == "tests");
                let fixed_port_check = path.ends_with("opi-hub/src/gdb/mod.rs");
                let helper_file = path.ends_with("opi-hub/src/gdb/tests.rs");
                for (number, line) in lines.iter().enumerate() {
                    if !wildcard.iter().any(|name| line.contains(name.as_str())) {
                        continue;
                    }
                    // The one dual-stack test listener, Linux only, counted
                    let in_helper = lines[..number]
                        .iter()
                        .rposition(|above| {
                            let above = above.trim_start();
                            above.starts_with("fn ") || above.starts_with("async fn ")
                        })
                        .is_some_and(|at| {
                            lines[at].starts_with(DUAL_STACK_HELPER)
                                && at > 0
                                && lines[at - 1] == LINUX_ONLY
                        });
                    if helper_file && in_helper {
                        exempt += 1;
                        continue;
                    }
                    let after = &lines[number..lines.len().min(number + WILDCARD_LISTEN_WINDOW)];
                    if line.contains(&listener)
                        || after.iter().any(|next| next.contains(&listen))
                        || !(test_code || fixed_port_check)
                    {
                        found.push(format!(
                            "{}:{}: {}",
                            path.display(),
                            number + 1,
                            line.trim()
                        ));
                    }
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "wildcard listeners:\n{}",
        found.join("\n")
    );
    assert_eq!(exempt, 1, "wildcard lines in the dual-stack helper");
}

// Lines after wildcard bind guard checks for listen
const WILDCARD_LISTEN_WINDOW: usize = 8;
// Only test helper the guard lets listen on the wildcard address
const DUAL_STACK_HELPER: &str = "fn dual_stack_listener(";
// Gate the helper must carry (no firewall prompt off Windows)
const LINUX_ONLY: &str = "#[cfg(target_os = \"linux\")]";

fn owed(body: &str) -> Owed {
    Owed::new(Packet { raw: packet(body) })
}

fn sent(body: &str) -> Packet {
    Packet { raw: packet(body) }
}

// Same packet again while its reply is owed is a resend (one reply)
#[test]
fn a_resend_of_the_owed_packet_is_not_run_again() {
    let mut owed = owed("g");
    assert_eq!(owed.hear(received("g")), Heard::Resend);
    assert!(owed.wanted);
    assert_eq!(owed.queued, None);
}

// Other packet means client gave up, so reply unwanted, packet waits
// A later one replaces it, at most one waits, the replaced is not run
#[test]
fn another_packet_drops_the_owed_reply_and_waits_its_turn() {
    let mut owed = owed("G00");
    assert_eq!(owed.hear(received("m0,4")), Heard::Queued { dropped: None });
    assert!(!owed.wanted);
    assert_eq!(owed.queued, Some(sent("m0,4")));
    assert_eq!(
        owed.hear(received("m4,4")),
        Heard::Queued {
            dropped: Some(sent("m0,4"))
        }
    );
    assert_eq!(owed.queued, Some(sent("m4,4")));
    assert!(!owed.wanted);
}

// Resend of the waiting packet changes nothing
#[test]
fn a_resend_of_the_waiting_packet_changes_nothing() {
    let mut owed = owed("G00");
    owed.hear(received("m0,4"));
    assert_eq!(owed.hear(received("m0,4")), Heard::Resend);
    assert_eq!(owed.queued, Some(sent("m0,4")));
    assert!(!owed.wanted);
}

// First packet repeated after another means client gave up on that one
// Owed reply wanted again, waiting packet dropped and not run
#[test]
fn the_owed_packet_repeated_after_another_is_wanted_again() {
    let mut owed = owed("G00");
    owed.hear(received("m0,4"));
    assert_eq!(
        owed.hear(received("G00")),
        Heard::Queued {
            dropped: Some(sent("m0,4"))
        }
    );
    assert!(owed.wanted);
    assert_eq!(owed.queued, None);
}

// During resume other packets count for error replies after stop reply
// Resend stays a resend, stop reply stays wanted
#[test]
fn packets_during_a_resume_are_counted_and_the_stop_reply_stays_wanted() {
    for resume in ["c", "C05", "s", "S05", "vCont;c", "vCont;s:p1.1"] {
        let mut owed = owed(resume);
        assert!(owed.resume, "{resume}");
        assert_eq!(owed.hear(received(resume)), Heard::Resend, "{resume}");
        assert_eq!(owed.hear(received("m0,4")), Heard::WhileRunning, "{resume}");
        assert_eq!(owed.hear(received("g")), Heard::WhileRunning, "{resume}");
        assert_eq!(owed.while_running, 2, "{resume}");
        assert!(owed.wanted, "{resume}");
        assert_eq!(owed.queued, None, "{resume}");
    }
    for query in ["vCont?", "g", "qC"] {
        assert!(!owed(query).resume, "{query}");
    }
}

// Ctrl-C while answering is kept, never queued
#[test]
fn a_ctrl_c_while_answering_is_kept() {
    let mut owed = owed("s");
    assert_eq!(owed.hear(Received::Interrupt), Heard::Interrupt);
    assert!(owed.interrupted);
    assert_eq!(owed.while_running, 0);
}

// opi-hub log line of each refused peer names the port and no pid
#[test]
fn the_door_refusal_log_line_names_the_port_the_account_or_reason_and_no_pid() {
    use peer::{Peer, UnknownReason, refusal_log_line};
    let other = Peer::Other {
        account: "other-user".into(),
        pid: None,
    };
    assert_eq!(refusal_log_line(3333, &Peer::Same, "hub-account"), None);
    assert_eq!(
        refusal_log_line(3333, &other, "hub-account").unwrap(),
        "gdb: door 3333: refused a connection of OS account other-user (opi-hub account hub-account), \
         pid unknown"
    );
    let unknown = |reason| Peer::Unknown { reason };
    assert_eq!(
        refusal_log_line(3333, &unknown(UnknownReason::NoRow), "hub-account").unwrap(),
        "gdb: door 3333: refused a connection whose socket was not found, pid unknown"
    );
    assert_eq!(
        refusal_log_line(3333, &unknown(UnknownReason::Unsupported), "hub-account").unwrap(),
        "gdb: door 3333: refused a connection, no account check on this OS, pid unknown"
    );
    for (cause, text) in unreadable_causes() {
        assert_eq!(
            refusal_log_line(
                3333,
                &unknown(UnknownReason::Unparsed(cause)),
                "hub-account"
            )
            .unwrap(),
            format!(
                "gdb: door 3333: refused a connection whose OS account could not be read \
                 ({text}), pid unknown"
            )
        );
    }
}

// Each unreadable cause with the text a line gives it
fn unreadable_causes() -> [(peer::Unreadable, &'static str); 3] {
    use peer::Unreadable;
    [
        (Unreadable::Errno(13), "errno 13"),
        (Unreadable::Decode("short row"), "reply: short row"),
        (Unreadable::QueryPanicked, "query panicked"),
    ]
}

// Unreadable holder line names the port and its cause
#[test]
fn the_unreadable_holder_line_names_the_port_and_the_cause() {
    use peer::unreadable_holder_line;
    for (cause, text) in unreadable_causes() {
        assert_eq!(
            unreadable_holder_line(3333, &cause),
            format!("gdb: port 3333: the account holding it could not be read ({text})")
        );
    }
}

// Refusal texts name both accounts or say why none was read
#[test]
fn the_door_refusal_texts_name_both_accounts_or_the_reason() {
    use peer::{Peer, UnknownReason, Unreadable, refusal_text};
    assert_eq!(refusal_text(&Peer::Same, "hub-account"), None);
    let other = Peer::Other {
        account: "other-user".into(),
        pid: None,
    };
    assert_eq!(
        refusal_text(&other, "hub-account").unwrap(),
        "opi-hub: this GDB door belongs to OS account hub-account; your debugger runs as \
         other-user. Start OPI as other-user, or run the debugger as hub-account."
    );
    let unknown = |reason| Peer::Unknown { reason };
    assert_eq!(
        refusal_text(&unknown(UnknownReason::NoRow), "hub-account").unwrap(),
        "opi-hub: this connection's socket was not found on this PC, so the door refuses it. \
         Connect the debugger again from this PC."
    );
    let unreadable = "opi-hub: a process connected, but its OS account could not be read, so \
                      the door refuses it. Run the debugger without elevation, or as hub-account.";
    for reason in [
        UnknownReason::Unparsed(Unreadable::Errno(13)),
        UnknownReason::Unsupported,
    ] {
        assert_eq!(
            refusal_text(&unknown(reason), "hub-account").unwrap(),
            unreadable
        );
    }
}

// Limits whose fixed-port holder reads as the given holder
fn holder_limits(holder: peer::Holder) -> (Limits, Arc<peer::scripted::ScriptedAccounts>) {
    let accounts = peer::scripted::scripted(peer::Peer::Same, holder);
    let limits = Limits {
        accounts: Arc::clone(&accounts) as Arc<dyn peer::PeerAccounts>,
        ..Limits::default()
    };
    (limits, accounts)
}

// Bind on the current runtime with the outcome kept
fn bind_kept(limits: &Limits, table: &PortTable) -> Bound {
    bind_here(limits, Some(table), &unique("S")).unwrap()
}

// Fixed port another account holds gives no door and names it
// The holder keeps the port (a connect reaches it)
#[tokio::test]
async fn a_fixed_port_held_by_another_account_binds_no_door_and_names_the_holder() {
    let dir = table_dir("withheld-other");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    let _holder = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, first)).unwrap();
    let (limits, _) = holder_limits(peer::Holder::Other {
        account: "other-user".into(),
    });
    let Bound::Withheld(withheld) = bind_kept(&limits, &table) else {
        panic!("a door opened");
    };
    assert_eq!(
        withheld,
        opi_protocol::GdbDoorWithheld {
            port: first,
            holder: Some("other-user".into()),
        }
    );
    accepts(loopback(first)).await;
    std::fs::remove_dir_all(dir).unwrap();
}

// Fixed port whose holder cannot be named gives no door and no name
#[tokio::test]
async fn a_fixed_port_whose_holder_cannot_be_named_binds_no_door_and_no_holder() {
    let dir = table_dir("withheld-unnamed");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    let _holder = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, first)).unwrap();
    for holder in [
        peer::Holder::Unknown(None),
        peer::Holder::Unknown(Some(peer::Unreadable::Errno(13))),
    ] {
        let (limits, _) = holder_limits(holder.clone());
        let Bound::Withheld(withheld) = bind_kept(&limits, &table) else {
            panic!("{holder:?}: a door opened");
        };
        assert_eq!(
            withheld,
            opi_protocol::GdbDoorWithheld {
                port: first,
                holder: None,
            },
            "{holder:?}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

// Fixed port this account holds falls back after one holder question
#[tokio::test]
async fn a_fixed_port_held_by_this_account_falls_back_with_a_warning() {
    let dir = table_dir("held-same");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    let _holder = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, first)).unwrap();
    let (limits, accounts) = holder_limits(peer::Holder::Same);
    let Bound::Open(door, Some(Fallback::Refused { port, error })) = bind_kept(&limits, &table)
    else {
        panic!("no fallback door");
    };
    assert_eq!((port, error.kind()), (first, std::io::ErrorKind::AddrInUse));
    assert_ne!(door.address().port(), first);
    assert_eq!(
        accounts
            .listener_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    accepts(door.address()).await;
    std::fs::remove_dir_all(dir).unwrap();
}

// Warning of the same-account fallback names its port
#[test]
fn the_same_account_fallback_warning_names_the_port() {
    assert_eq!(
        super::same_account_line(3333),
        "gdb: port 3333 is held by another program of this OS account; the door falls back to \
         a system port"
    );
}

// Fixed bind refused for another cause never asks the holder
#[tokio::test]
async fn a_fixed_bind_refused_for_another_cause_falls_back_without_asking_the_holder() {
    let dir = table_dir("denied");
    let first = free_ports(1);
    let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
    let (limits, accounts) = holder_limits(peer::Holder::Unknown(None));
    let limits = Limits {
        fault: Some(DoorFault::FixedBindDenied),
        ..limits
    };
    let Bound::Open(door, Some(Fallback::Refused { port, error })) = bind_kept(&limits, &table)
    else {
        panic!("no fallback door");
    };
    assert_eq!(
        (port, error.kind()),
        (first, std::io::ErrorKind::PermissionDenied)
    );
    assert_eq!(
        accounts
            .listener_calls
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    accepts(door.address()).await;
    std::fs::remove_dir_all(dir).unwrap();
}

// Module of an OS with no account check answers unknown everywhere
#[test]
fn an_unsupported_os_module_answers_unknown_for_every_peer_and_port() {
    let module = peer::select(opi_protocol::HostOs::Unsupported);
    assert_eq!(
        module.peer(loopback(3333), loopback(40_000)),
        peer::Peer::Unknown {
            reason: peer::UnknownReason::Unsupported,
        }
    );
    assert_eq!(module.listener(3333), peer::Holder::Unknown(None));
    assert_eq!(module.own_account(), "opi-hub's OS account");
}

// Dual-stack listener on the IPv6 wildcard (Linux, no firewall prompt)
#[cfg(target_os = "linux")]
fn dual_stack_listener(port: u16) -> std::net::TcpListener {
    std::net::TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, port)).unwrap()
}

// Door end of the peer rule tests
const DOOR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3333);

// The v4-mapped IPv6 form of an IPv4 end
fn mapped(end: SocketAddr) -> SocketAddr {
    let IpAddr::V4(ip) = end.ip() else {
        return end;
    };
    SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), end.port())
}

#[cfg(target_os = "linux")]
mod linux_peer {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use nix::libc;
    use opi_protocol::HostOs;

    use super::super::peer::linux::{
        AF_INET, AF_INET6, Found, IPPROTO_TCP, NLM_F_DUMP, NLM_F_REQUEST, answer_ended, holder_of,
        listener_found, listener_request, peer_found, peer_of, peer_request, rows,
    };
    use super::super::peer::{Holder, Peer, UnknownReason, Unreadable, select};
    use super::{
        Bound, DOOR, Fallback, Limits, PortTable, dual_stack_listener, free_ports, mapped,
        table_dir,
    };

    // Uid no passwd entry names
    const STRANGER: u32 = 4_000_001;
    // Bound of one parse that must not loop
    const PARSE_BOUND: Duration = Duration::from_secs(5);
    // Listening socket state
    const LISTEN: u8 = 10;
    // Connected socket state
    const ESTABLISHED: u8 = 1;
    const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000);

    // Zeroed reply message of given length with its header filled
    fn reply_message(length: u32, kind: u16) -> Vec<u8> {
        let mut message = vec![0; length as usize];
        message[0..4].copy_from_slice(&length.to_ne_bytes());
        message[4..6].copy_from_slice(&kind.to_ne_bytes());
        message
    }

    // One socket row message of a reply (offsets of the kernel layout)
    fn reply_row(state: u8, source: SocketAddr, destination: SocketAddr, uid: u32) -> Vec<u8> {
        let mut message = reply_message(88, 20);
        message[17] = state;
        let mut family = AF_INET;
        for (port, address, end) in [(20, 24, source), (22, 40, destination)] {
            message[port..port + 2].copy_from_slice(&end.port().to_be_bytes());
            match end.ip() {
                IpAddr::V4(ip) => message[address..address + 4].copy_from_slice(&ip.octets()),
                IpAddr::V6(ip) => {
                    family = AF_INET6;
                    message[address..address + 16].copy_from_slice(&ip.octets());
                }
            }
        }
        message[16] = family;
        message[80..84].copy_from_slice(&uid.to_ne_bytes());
        message
    }

    // Kernel error message with an errno (0 an ack)
    fn reply_error(errno: i32) -> Vec<u8> {
        let mut message = reply_message(20, 2);
        message[16..20].copy_from_slice(&(-errno).to_ne_bytes());
        message
    }

    // Kernel end-of-dump message
    fn reply_done() -> Vec<u8> {
        reply_message(20, 3)
    }

    // Loopback connection of this process (listener, client, accepted)
    fn connection() -> (
        std::net::TcpListener,
        std::net::TcpStream,
        std::net::TcpStream,
    ) {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        (listener, client, accepted)
    }

    fn own() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    // Result of work run on its own thread, failing past PARSE_BOUND
    fn answered<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (sent, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(work());
        });
        result
            .recv_timeout(PARSE_BOUND)
            .expect("the parse did not end")
    }

    #[test]
    fn a_row_chunk_does_not_end_the_answer_and_an_error_chunk_does() {
        assert!(!answer_ended(&reply_row(LISTEN, CLIENT, CLIENT, own())));
        assert!(answer_ended(&reply_error(0)));
    }

    #[test]
    fn a_zero_length_header_ends_the_answer_without_looping() {
        assert!(answered(|| answer_ended(&[0; 16])));
    }

    #[test]
    fn rows_of_a_zero_length_header_is_an_error_without_looping() {
        assert!(answered(|| rows(&[0; 16]).is_err()));
    }

    #[test]
    fn the_own_account_is_the_name_another_peer_check_gives_the_euid() {
        let Peer::Other { account, .. } = peer_of(Found::Uid(own()), STRANGER) else {
            panic!("another uid reads as Other");
        };
        assert_eq!(select(HostOs::Linux).own_account(), account);
    }

    // Connection of this process reads as the hub account
    #[test]
    fn a_loopback_connection_of_this_process_reads_same() {
        let (listener, client, _accepted) = connection();
        let module = select(HostOs::Linux);
        assert_eq!(
            module.peer(listener.local_addr().unwrap(), client.local_addr().unwrap()),
            Peer::Same
        );
    }

    // Peer row of another uid reads as that account
    #[test]
    fn a_peer_reply_with_another_uid_reads_other_with_that_uid() {
        let reply = reply_row(ESTABLISHED, CLIENT, DOOR, STRANGER);
        assert_eq!(
            peer_of(peer_found(&reply, DOOR, CLIENT), own()),
            Peer::Other {
                account: format!("uid {STRANGER}"),
                pid: None,
            }
        );
    }

    // No row reads none, a broken reply reads its cause
    #[test]
    fn an_empty_peer_reply_reads_no_row_and_a_broken_one_reads_unparsed() {
        for reply in [Vec::new(), reply_done(), reply_error(libc::ENOENT)] {
            assert_eq!(peer_found(&reply, DOOR, CLIENT), Found::NoRow, "{reply:?}");
        }
        let row = reply_row(ESTABLISHED, CLIENT, DOOR, STRANGER);
        let mut cut = row[..60].to_vec();
        cut[0..4].copy_from_slice(&60u32.to_ne_bytes());
        let mut past = row.clone();
        past[0..4].copy_from_slice(&200u32.to_ne_bytes());
        let mut family = row.clone();
        family[16] = 7;
        for (reply, reason) in [
            (cut, "short row"),
            (past, "message length"),
            (family, "family"),
        ] {
            assert_eq!(
                peer_found(&reply, DOOR, CLIENT),
                Found::Unparsed(Unreadable::Decode(reason))
            );
        }
        assert_eq!(
            peer_found(&reply_error(libc::EACCES), DOOR, CLIENT),
            Found::Unparsed(Unreadable::Errno(13))
        );
        let cause = Found::Unparsed(Unreadable::Errno(13));
        assert_eq!(
            peer_of(cause, own()),
            Peer::Unknown {
                reason: UnknownReason::Unparsed(Unreadable::Errno(13)),
            }
        );
        assert_eq!(
            holder_of(cause, own()),
            Holder::Unknown(Some(Unreadable::Errno(13)))
        );
        assert_eq!(holder_of(Found::NoRow, own()), Holder::Unknown(None));
    }

    // Uid with a passwd entry reads by its name
    #[test]
    fn a_uid_with_a_passwd_entry_reads_other_with_its_name() {
        assert_eq!(
            peer_of(Found::Uid(0), STRANGER),
            Peer::Other {
                account: "root".into(),
                pid: None,
            }
        );
    }

    // Kept request header values equal the libc ones
    #[test]
    fn the_request_header_values_equal_libcs() {
        assert_eq!(i32::from(NLM_F_REQUEST), libc::NLM_F_REQUEST);
        assert_eq!(i32::from(NLM_F_DUMP), libc::NLM_F_DUMP);
        assert_eq!(i32::from(AF_INET), libc::AF_INET);
        assert_eq!(i32::from(AF_INET6), libc::AF_INET6);
        assert_eq!(i32::from(IPPROTO_TCP), libc::IPPROTO_TCP);
    }

    // Listener of this process on a port reads as the hub account
    #[test]
    fn a_loopback_listener_of_this_process_reads_same_for_its_port() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(select(HostOs::Linux).listener(port), Holder::Same);
    }

    // Other uid listener wins, other states and addresses do not count
    #[test]
    fn a_listener_reply_with_another_uid_reads_other_and_none_reads_unknown() {
        let on = |ip: Ipv4Addr| SocketAddr::new(IpAddr::V4(ip), 3333);
        let nowhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let other = reply_row(LISTEN, on(Ipv4Addr::LOCALHOST), nowhere, STRANGER);
        let same = reply_row(LISTEN, on(Ipv4Addr::LOCALHOST), nowhere, own());
        let stranger = Holder::Other {
            account: format!("uid {STRANGER}"),
        };
        for reply in [other.clone(), [same.clone(), other].concat()] {
            assert_eq!(
                holder_of(listener_found(&reply, 3333, own()), own()),
                stranger
            );
        }
        let connected = reply_row(ESTABLISHED, on(Ipv4Addr::LOCALHOST), nowhere, STRANGER);
        let elsewhere = reply_row(LISTEN, on(Ipv4Addr::new(192, 0, 2, 1)), nowhere, STRANGER);
        for reply in [connected, elsewhere, Vec::new()] {
            assert_eq!(
                holder_of(listener_found(&reply, 3333, own()), own()),
                Holder::Unknown(None)
            );
        }
    }

    // Port only bound on the wildcard address has no listener
    #[test]
    fn a_port_bound_on_the_wildcard_address_without_listening_reads_unknown() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
        let port = socket.local_addr().unwrap().port();
        assert_eq!(select(HostOs::Linux).listener(port), Holder::Unknown(None));
    }

    // IPv6 client of the IPv4 door is found by the IPv4 query
    #[test]
    fn a_dual_stack_ipv6_client_of_an_ipv4_listener_reads_same() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let _client =
            std::net::TcpStream::connect((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), port)).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(
            select(HostOs::Linux).peer(
                accepted.local_addr().unwrap(),
                accepted.peer_addr().unwrap()
            ),
            Peer::Same
        );
    }

    // Dual-stack listener on the IPv6 wildcard is found for its port
    #[test]
    fn a_dual_stack_listener_on_the_ipv6_wildcard_reads_same_for_its_port() {
        let listener = dual_stack_listener(0);
        let port = listener.local_addr().unwrap().port();
        assert_eq!(select(HostOs::Linux).listener(port), Holder::Same);
    }

    // IPv6 row with v4-mapped ends matches the IPv4 ends
    #[test]
    fn a_v4_mapped_peer_row_matches_its_ipv4_ends() {
        let reply = reply_row(ESTABLISHED, mapped(CLIENT), mapped(DOOR), STRANGER);
        assert_eq!(peer_found(&reply, DOOR, CLIENT), Found::Uid(STRANGER));
    }

    // Accepted socket of opi-hub (door as source) is never the answer
    #[test]
    fn the_hubs_own_accepted_socket_is_never_the_peers_answer() {
        let reply = [
            reply_row(ESTABLISHED, DOOR, CLIENT, own()),
            reply_row(ESTABLISHED, CLIENT, DOOR, STRANGER),
        ]
        .concat();
        assert_eq!(
            peer_of(peer_found(&reply, DOOR, CLIENT), own()),
            Peer::Other {
                account: format!("uid {STRANGER}"),
                pid: None,
            }
        );
    }

    // Row of peer end to another local socket is not the door answer
    #[test]
    fn a_peer_row_to_another_local_socket_is_never_the_answer() {
        let elsewhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444);
        let reply = [
            reply_row(ESTABLISHED, CLIENT, elsewhere, STRANGER),
            reply_row(ESTABLISHED, CLIENT, DOOR, own()),
        ]
        .concat();
        assert_eq!(peer_of(peer_found(&reply, DOOR, CLIENT), own()), Peer::Same);
    }

    // Peer query bytes, peer end as source and door as destination
    #[cfg(target_endian = "little")]
    #[test]
    fn a_peer_request_holds_the_peer_as_source_the_door_as_destination_and_no_cookie() {
        let expected: [u8; 72] = [
            72, 0, 0, 0, // length
            20, 0, // socket query type
            1, 0, // request flag
            1, 0, 0, 0, // sequence
            0, 0, 0, 0, // kernel
            2, 6, 0, 0, // IPv4, TCP
            0xff, 0xff, 0xff, 0xff, // any state
            0x9c, 0x40, // source port 40000
            0x0d, 0x05, // destination port 3333
            127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // source
            127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // destination
            0, 0, 0, 0, // interface
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // no cookie
        ];
        assert_eq!(peer_request(DOOR, CLIENT), expected);
    }

    // Listener dump bytes with listening state, its port, no address
    #[cfg(target_endian = "little")]
    #[test]
    fn a_listener_request_dumps_listening_sockets_on_its_port() {
        let mut expected = [0u8; 72];
        expected[..28].copy_from_slice(&[
            72, 0, 0, 0, // length
            20, 0, // socket query type
            1, 3, // request and dump flags
            1, 0, 0, 0, // sequence
            0, 0, 0, 0, // kernel
            10, 6, 0, 0, // IPv6, TCP
            0, 4, 0, 0, // listening state
            0x0d, 0x05, // source port 3333
            0, 0, // any destination port
        ]);
        expected[64..].copy_from_slice(&[0xff; 8]);
        assert_eq!(listener_request(AF_INET6, 3333), expected);
    }

    // Fixed port this account holds on the IPv6 wildcard falls back
    #[tokio::test]
    async fn a_fixed_port_held_by_a_dual_stack_listener_of_this_account_falls_back() {
        let dir = table_dir("dual-stack-same");
        let first = free_ports(1);
        let table = PortTable::load(&dir, crate::lifecycle::FolderFound::Private, first, 1);
        let _holder = dual_stack_listener(first);
        let bound = super::bind_kept(&Limits::default(), &table);
        let Bound::Open(door, Some(Fallback::Refused { port, .. })) = bound else {
            panic!("no fallback door: {bound:?}");
        };
        assert_eq!(port, first);
        assert_ne!(door.address().port(), first);
        std::fs::remove_dir_all(dir).unwrap();
    }

    // Selector gives the Linux module for Linux
    #[test]
    fn the_selector_gives_the_linux_module_for_linux() {
        let module = select(HostOs::Linux);
        assert!(format!("{module:?}").starts_with("Linux"), "{module:?}");
    }
}

// Windows peer rule over scripted OS calls (every host)
mod windows_rule {
    use std::collections::VecDeque;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use opi_protocol::HostOs;

    use super::super::peer::windows::scripted::{Call, PEER_PID as PID, ScriptedCalls, hub_script};
    use super::super::peer::windows::{Family, TableRow, Windows, cause, own_unread_line};
    use super::super::peer::{
        self, Peer, PeerAccounts, UnknownReason, Unreadable, refusal_log_line, refusal_text, select,
    };
    use super::{DOOR, mapped};

    const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50_000);
    const OTHER_PID: u32 = 4343;
    const HUB_PID: u32 = 777;

    // Connected row of one process
    fn row(local: SocketAddr, remote: SocketAddr, pid: u32) -> TableRow {
        TableRow {
            local,
            remote,
            listening: false,
            pid,
        }
    }

    // Listening row of one process
    fn listening(local: SocketAddr, pid: u32) -> TableRow {
        TableRow {
            local,
            remote: SocketAddr::new(local.ip(), 0),
            listening: true,
            pid,
        }
    }

    // Table answers read in turn
    fn reads<const N: usize>(
        tables: [Result<Vec<TableRow>, i32>; N],
    ) -> Mutex<VecDeque<Result<Vec<TableRow>, i32>>> {
        Mutex::new(VecDeque::from(tables))
    }

    // Rule over a script and the script it asks
    fn rule(script: ScriptedCalls) -> (Windows<Arc<ScriptedCalls>>, Arc<ScriptedCalls>) {
        let calls = Arc::new(script);
        (Windows::new(Arc::clone(&calls)), calls)
    }

    // Calls the rule asked so far
    fn asked(calls: &ScriptedCalls) -> Vec<Call> {
        calls.asked.lock().unwrap().clone()
    }

    // Peer answer of the door connection under one script
    fn peer_of(script: ScriptedCalls) -> Peer {
        rule(script).0.peer(DOOR, PEER)
    }

    fn unknown(reason: UnknownReason) -> Peer {
        Peer::Unknown { reason }
    }

    // Script whose peer row reads the same twice
    fn matched() -> ScriptedCalls {
        ScriptedCalls {
            v4: reads([
                Ok(vec![row(PEER, DOOR, PID)]),
                Ok(vec![row(PEER, DOOR, PID)]),
            ]),
            ..hub_script()
        }
    }

    // Unreadable reason of the peer process
    fn unreadable(program: Option<&str>, code: i32) -> Peer {
        unknown(UnknownReason::ProcessUnreadable {
            pid: PID,
            program: program.map(str::to_owned),
            cause: Unreadable::Win32(code),
        })
    }

    // Changed reason of the peer process
    fn changed(program: Option<&str>) -> Peer {
        unknown(UnknownReason::Changed {
            pid: Some(PID),
            program: program.map(str::to_owned),
        })
    }

    // Another pid at the second read is a change and is refused
    #[test]
    fn a_row_naming_another_pid_at_the_second_read_is_changed_and_refused() {
        let (module, _) = rule(ScriptedCalls {
            v4: reads([
                Ok(vec![row(PEER, DOOR, PID)]),
                Ok(vec![row(PEER, DOOR, OTHER_PID)]),
            ]),
            ..hub_script()
        });
        let answer = module.peer(DOOR, PEER);
        assert_eq!(answer, changed(Some("gdb.exe")));
        assert_eq!(
            refusal_text(&answer, module.own_account()).unwrap(),
            "opi-hub: process 4242 (gdb.exe) connected, but its OS account could not be read, \
             so the door refuses it. Run the debugger without elevation, or as PC\\hub."
        );
    }

    // A row gone at the second read is a change
    #[test]
    fn a_row_gone_at_the_second_read_is_changed() {
        let answer = peer_of(ScriptedCalls {
            v4: reads([Ok(vec![row(PEER, DOOR, PID)]), Ok(Vec::new())]),
            ..hub_script()
        });
        assert_eq!(answer, changed(Some("gdb.exe")));
    }

    // A process that does not open is unreadable with its pid
    #[test]
    fn a_process_that_cannot_be_opened_is_unreadable_with_its_pid() {
        let answer = peer_of(ScriptedCalls {
            unopenable: vec![(PID, 5)],
            ..matched()
        });
        assert_eq!(answer, unreadable(None, 5));
    }

    // A token that does not read is unreadable with the program
    #[test]
    fn a_process_whose_token_cannot_be_read_is_unreadable() {
        let answer = peer_of(ScriptedCalls {
            users: vec![(PID, Err(5))],
            ..matched()
        });
        assert_eq!(answer, unreadable(Some("gdb.exe"), 5));
    }

    // A process ended at the alive check is a change
    #[test]
    fn a_process_ended_at_the_alive_check_is_changed() {
        let answer = peer_of(ScriptedCalls {
            ended: vec![(PID, Ok(true))],
            ..matched()
        });
        assert_eq!(answer, changed(Some("gdb.exe")));
    }

    // No row or a row of pid zero means no local process
    #[test]
    fn no_matching_row_or_a_row_of_pid_zero_is_no_process() {
        assert_eq!(peer_of(hub_script()), unknown(UnknownReason::NoProcess));
        let (module, calls) = rule(ScriptedCalls {
            v4: reads([Ok(vec![row(PEER, DOOR, 0)])]),
            ..hub_script()
        });
        assert_eq!(module.peer(DOOR, PEER), unknown(UnknownReason::NoProcess));
        assert!(
            !asked(&calls).contains(&Call::Open(0)),
            "{:?}",
            asked(&calls)
        );
    }

    // The hub user reads same and another user other with its pid
    #[test]
    fn the_hub_user_reads_same_and_another_user_reads_other_with_its_pid() {
        assert_eq!(peer_of(matched()), Peer::Same);
        let answer = peer_of(ScriptedCalls {
            users: vec![(PID, Ok("PC\\other"))],
            ..matched()
        });
        assert_eq!(
            answer,
            Peer::Other {
                account: "PC\\other".into(),
                pid: Some(PID),
            }
        );
    }

    // The hub accepted row and a row with another remote end are skipped
    #[test]
    fn the_hubs_own_accepted_row_is_never_the_peers_row() {
        let answer = peer_of(ScriptedCalls {
            v4: reads([Ok(vec![row(DOOR, PEER, HUB_PID)])]),
            users: vec![(HUB_PID, Ok("PC\\hub"))],
            ..hub_script()
        });
        assert_eq!(answer, unknown(UnknownReason::NoProcess));
        let side = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444);
        let table = vec![
            row(DOOR, PEER, HUB_PID),
            row(PEER, side, OTHER_PID),
            row(PEER, DOOR, PID),
        ];
        let answer = peer_of(ScriptedCalls {
            v4: reads([Ok(table.clone()), Ok(table)]),
            users: vec![
                (HUB_PID, Ok("PC\\hub")),
                (PID, Ok("PC\\other")),
                (OTHER_PID, Ok("PC\\third")),
            ],
            ..hub_script()
        });
        assert_eq!(
            answer,
            Peer::Other {
                account: "PC\\other".into(),
                pid: Some(PID),
            }
        );
    }

    // A peer only in the IPv6 table with v4-mapped ends is matched there
    #[test]
    fn a_peer_found_only_in_the_ipv6_table_with_v4_mapped_ends_is_matched() {
        let v6_row = row(mapped(PEER), mapped(DOOR), PID);
        let (module, calls) = rule(ScriptedCalls {
            v6: reads([Ok(vec![v6_row]), Ok(vec![v6_row])]),
            ..hub_script()
        });
        assert_eq!(module.peer(DOOR, PEER), Peer::Same);
        assert_eq!(
            asked(&calls),
            [
                Call::Own,
                Call::Name,
                Call::Rows(Family::V4),
                Call::Rows(Family::V6),
                Call::Open(PID),
                Call::Rows(Family::V6),
                Call::Ended(PID),
                Call::Token(PID),
            ]
        );
    }

    // The listener answer follows its listening rows
    #[test]
    fn the_listener_reads_same_other_or_unknown_by_its_listening_rows() {
        let hub = listening(DOOR, PID);
        let table = vec![hub, row(DOOR, PEER, OTHER_PID)];
        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(table.clone()), Ok(table)]),
            users: vec![(PID, Ok("PC\\hub")), (OTHER_PID, Ok("PC\\other"))],
            ..hub_script()
        });
        assert_eq!(module.listener(DOOR.port()), peer::Holder::Same);

        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![hub]), Ok(vec![hub])]),
            users: vec![(PID, Ok("PC\\other"))],
            ..hub_script()
        });
        assert_eq!(
            module.listener(DOOR.port()),
            peer::Holder::Other {
                account: "PC\\other".into()
            }
        );

        assert_eq!(
            rule(hub_script()).0.listener(DOOR.port()),
            peer::Holder::Unknown(None)
        );

        let side = listening(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4444), PID);
        let other = listening(DOOR, OTHER_PID);
        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![side, other]), Ok(vec![side, other])]),
            users: vec![(PID, Ok("PC\\hub")), (OTHER_PID, Ok("PC\\other"))],
            ..hub_script()
        });
        assert_eq!(module.listener(4444), peer::Holder::Same);

        let v6_hub = listening(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), DOOR.port()),
            PID,
        );
        let (module, calls) = rule(ScriptedCalls {
            v6: reads([Ok(vec![v6_hub]), Ok(vec![v6_hub])]),
            ..hub_script()
        });
        assert_eq!(module.listener(DOOR.port()), peer::Holder::Same);
        assert_eq!(
            asked(&calls),
            [
                Call::Own,
                Call::Name,
                Call::Rows(Family::V4),
                Call::Rows(Family::V6),
                Call::Open(PID),
                Call::Rows(Family::V6),
                Call::Ended(PID),
                Call::Token(PID),
            ]
        );
    }

    // The rule reads, opens, reads again, checks alive, then the token
    #[test]
    fn the_rule_asks_rows_open_rows_alive_and_token_in_that_order() {
        let (module, calls) = rule(matched());
        assert_eq!(module.peer(DOOR, PEER), Peer::Same);
        assert_eq!(
            asked(&calls),
            [
                Call::Own,
                Call::Name,
                Call::Rows(Family::V4),
                Call::Open(PID),
                Call::Rows(Family::V4),
                Call::Ended(PID),
                Call::Token(PID),
            ]
        );
    }

    // Unread opi-hub user makes a peer unreadable and the listener unknown
    #[test]
    fn with_the_hub_user_unread_a_matched_peer_is_unreadable_and_the_listener_unknown() {
        let (module, calls) = rule(ScriptedCalls {
            own: Err(5),
            ..matched()
        });
        assert_eq!(module.peer(DOOR, PEER), unreadable(None, 5));
        assert!(
            !asked(&calls).contains(&Call::Open(PID)),
            "{:?}",
            asked(&calls)
        );
        assert_eq!(
            module.listener(DOOR.port()),
            peer::Holder::Unknown(Some(Unreadable::Win32(5)))
        );
        assert_eq!(module.own_account(), "opi-hub's OS account");
        let answer = peer_of(ScriptedCalls {
            own: Err(5),
            ..hub_script()
        });
        assert_eq!(answer, unknown(UnknownReason::NoProcess));
    }

    // Wildcard end of a port (no listener is bound here)
    fn wildcard(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    }

    // Another address is ignored and another account ranks first
    #[test]
    fn the_listener_ignores_other_addresses_and_ranks_another_account_first() {
        let elsewhere = listening(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), DOOR.port()),
            OTHER_PID,
        );
        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![elsewhere]), Ok(vec![elsewhere])]),
            users: vec![(OTHER_PID, Ok("PC\\other"))],
            ..hub_script()
        });
        assert_eq!(module.listener(DOOR.port()), peer::Holder::Unknown(None));

        let hub = listening(DOOR, PID);
        let v6_door = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), DOOR.port());
        let other = listening(v6_door, OTHER_PID);
        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![hub]), Ok(vec![hub])]),
            v6: reads([Ok(vec![other]), Ok(vec![other])]),
            users: vec![(PID, Ok("PC\\hub")), (OTHER_PID, Ok("PC\\other"))],
            ..hub_script()
        });
        assert_eq!(
            module.listener(DOOR.port()),
            peer::Holder::Other {
                account: "PC\\other".into()
            }
        );

        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![hub]), Ok(vec![hub])]),
            v6: reads([Ok(vec![other])]),
            unopenable: vec![(OTHER_PID, 5)],
            ..hub_script()
        });
        assert_eq!(
            module.listener(DOOR.port()),
            peer::Holder::Unknown(Some(Unreadable::Win32(5)))
        );

        let blocked = listening(DOOR, PID);
        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![blocked])]),
            v6: reads([Ok(vec![other]), Ok(vec![other])]),
            unopenable: vec![(PID, 5)],
            users: vec![(OTHER_PID, Ok("PC\\other"))],
            ..hub_script()
        });
        assert_eq!(
            module.listener(DOOR.port()),
            peer::Holder::Other {
                account: "PC\\other".into()
            }
        );

        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![hub]), Ok(vec![hub])]),
            v6: reads([
                Ok(vec![listening(v6_door, HUB_PID)]),
                Ok(vec![listening(v6_door, OTHER_PID)]),
            ]),
            ..hub_script()
        });
        assert_eq!(module.listener(DOOR.port()), peer::Holder::Unknown(None));

        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![hub])]),
            v6: reads([Err(5)]),
            ..hub_script()
        });
        assert_eq!(
            module.listener(DOOR.port()),
            peer::Holder::Unknown(Some(Unreadable::Win32(5)))
        );

        let any = listening(wildcard(DOOR.port()), PID);
        let (module, _) = rule(ScriptedCalls {
            v4: reads([Ok(vec![any]), Ok(vec![any])]),
            ..hub_script()
        });
        assert_eq!(module.listener(DOOR.port()), peer::Holder::Same);
    }

    // An error from any call, or a table that never fits, is unknown
    #[test]
    fn an_error_from_each_call_or_a_table_that_never_fits_is_unknown() {
        let answer = peer_of(ScriptedCalls {
            v4: reads([Err(122)]),
            ..hub_script()
        });
        assert_eq!(
            answer,
            unknown(UnknownReason::Unparsed(Unreadable::Win32(122)))
        );
        let answer = peer_of(ScriptedCalls {
            unopenable: vec![(PID, 5)],
            ..matched()
        });
        assert_eq!(answer, unreadable(None, 5));
        let answer = peer_of(ScriptedCalls {
            v4: reads([Ok(vec![row(PEER, DOOR, PID)]), Err(6)]),
            ..hub_script()
        });
        assert_eq!(answer, unreadable(Some("gdb.exe"), 6));
        let answer = peer_of(ScriptedCalls {
            ended: vec![(PID, Err(6))],
            ..matched()
        });
        assert_eq!(answer, unreadable(Some("gdb.exe"), 6));
        let answer = peer_of(ScriptedCalls {
            users: vec![(PID, Err(5))],
            ..matched()
        });
        assert_eq!(answer, unreadable(Some("gdb.exe"), 5));
        let answer = peer_of(ScriptedCalls {
            ended: vec![(PID, Ok(true))],
            program: Err(5),
            ..matched()
        });
        assert_eq!(answer, changed(None));
    }

    // Two rows on one connection are a change and nothing is opened
    #[test]
    fn two_rows_matching_one_connection_are_changed() {
        let (module, calls) = rule(ScriptedCalls {
            v4: reads([Ok(vec![row(PEER, DOOR, PID), row(PEER, DOOR, OTHER_PID)])]),
            ..hub_script()
        });
        assert_eq!(
            module.peer(DOOR, PEER),
            unknown(UnknownReason::Changed {
                pid: None,
                program: None
            })
        );
        assert!(
            !asked(&calls)
                .iter()
                .any(|call| matches!(call, Call::Open(_))),
            "{:?}",
            asked(&calls)
        );
    }

    #[test]
    fn the_hub_user_unread_line_names_its_cause() {
        assert_eq!(
            own_unread_line(Unreadable::Win32(5)),
            "gdb: opi-hub's own OS account could not be read (win32 error 5), so every door \
             connection is refused"
        );
    }

    #[test]
    fn a_cause_without_an_os_code_reads_as_no_os_error_code() {
        let error = io::Error::new(io::ErrorKind::InvalidData, "x");
        assert_eq!(cause(&error), Unreadable::Decode("no OS error code"));
        assert_eq!(
            cause(&io::Error::from_raw_os_error(5)),
            Unreadable::Win32(5)
        );
    }

    // The unreadable text names the pid and program, or the pid alone
    #[test]
    fn the_unreadable_text_names_the_pid_and_program_or_the_pid_alone() {
        assert_eq!(
            refusal_text(&unreadable(Some("gdb.exe"), 5), "PC\\hub").unwrap(),
            "opi-hub: process 4242 (gdb.exe) connected, but its OS account could not be read, \
             so the door refuses it. Run the debugger without elevation, or as PC\\hub."
        );
        assert_eq!(
            refusal_text(&unreadable(None, 5), "PC\\hub").unwrap(),
            "opi-hub: process 4242 connected, but its OS account could not be read, so the \
             door refuses it. Run the debugger without elevation, or as PC\\hub."
        );
        let any_process = "opi-hub: a process connected, but its OS account could not be read, \
                           so the door refuses it. Run the debugger without elevation, or as \
                           PC\\hub.";
        for reason in [
            UnknownReason::Changed {
                pid: None,
                program: None,
            },
            UnknownReason::Unparsed(Unreadable::Win32(5)),
        ] {
            assert_eq!(
                refusal_text(&unknown(reason), "PC\\hub").unwrap(),
                any_process
            );
        }
    }

    #[test]
    fn no_process_gives_the_design_text_and_no_row_keeps_its_linux_text() {
        assert_eq!(
            refusal_text(&unknown(UnknownReason::NoProcess), "PC\\hub").unwrap(),
            "opi-hub: this connection comes from outside this PC's processes (WSL or a VM), so \
             the door refuses it. Run the debugger on Windows."
        );
        assert_eq!(
            refusal_text(&unknown(UnknownReason::NoRow), "PC\\hub").unwrap(),
            "opi-hub: this connection's socket was not found on this PC, so the door refuses \
             it. Connect the debugger again from this PC."
        );
    }

    // Windows log lines name the pid, Linux lines say pid unknown
    #[test]
    fn a_windows_refusal_log_line_names_the_pid_and_linux_lines_say_pid_unknown() {
        let line = |peer: Peer| refusal_log_line(3333, &peer, "PC\\hub").unwrap();
        assert_eq!(
            line(Peer::Other {
                account: "PC\\other".into(),
                pid: Some(PID),
            }),
            "gdb: door 3333: refused a connection of OS account PC\\other (opi-hub account PC\\hub), \
             pid 4242"
        );
        assert_eq!(
            line(unreadable(Some("gdb.exe"), 5)),
            "gdb: door 3333: refused a connection whose OS account could not be read (win32 error \
             5), pid 4242"
        );
        assert_eq!(
            line(changed(None)),
            "gdb: door 3333: refused a connection whose row or process changed during the check, \
             pid 4242"
        );
        assert_eq!(
            line(unknown(UnknownReason::Changed {
                pid: None,
                program: None
            })),
            "gdb: door 3333: refused a connection whose row or process changed during the check, \
             pid unknown"
        );
        assert_eq!(
            line(unknown(UnknownReason::NoProcess)),
            "gdb: door 3333: refused a connection with no local process, pid unknown"
        );
        for peer in [
            unknown(UnknownReason::NoRow),
            unknown(UnknownReason::Unparsed(Unreadable::Errno(13))),
            unknown(UnknownReason::Unsupported),
            Peer::Other {
                account: "other-user".into(),
                pid: None,
            },
        ] {
            let text = line(peer);
            assert!(text.ends_with(", pid unknown"), "{text}");
        }
    }

    #[test]
    fn the_selector_gives_the_windows_module_only_on_a_windows_build() {
        let module = format!("{:?}", select(HostOs::Windows));
        if cfg!(windows) {
            assert!(module.starts_with("Windows"), "{module}");
        } else {
            assert_eq!(module, "Unsupported");
        }
    }
}

// Windows peer rule over the real OS calls (Windows only)
#[cfg(windows)]
mod windows_calls {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

    use opi_os_security::{
        TcpFamily, TcpRow, has_ended, open_process, program_name, tcp_rows, token_user, user_sid,
    };
    use opi_protocol::HostOs;
    use opi_spawn::rerun_test;
    use socket2::{Domain, Protocol, Socket, Type};

    use super::super::peer::windows::{OsCalls, WindowsCalls};
    use super::super::peer::{self, Peer, select};

    // A test name no test has, so the rerun child exits at once
    const NO_SUCH_TEST: &str = "no_test_has_this_name";

    // A loopback connection of this process reads same
    #[test]
    fn a_loopback_connection_of_this_process_reads_same_and_its_peer_row_names_this_pid() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let door = listener.local_addr().unwrap();
        let client = TcpStream::connect(door).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let end = client.local_addr().unwrap();
        assert_eq!(select(HostOs::Windows).peer(door, end), Peer::Same);
        let rows = tcp_rows(TcpFamily::V4).unwrap();
        let own = TcpRow {
            local: end,
            remote: door,
            listening: false,
            pid: std::process::id(),
        };
        assert!(rows.contains(&own), "{rows:?}");
    }

    // A dual-stack IPv6 client of an IPv4 listener reads same
    #[test]
    fn a_dual_stack_ipv6_client_of_an_ipv4_listener_reads_same() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let door = listener.local_addr().unwrap();
        let client = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).unwrap();
        client.set_only_v6(false).unwrap();
        let mapped_door = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), door.port()));
        client.connect(&mapped_door.into()).unwrap();
        let (_accepted, seen) = listener.accept().unwrap();
        assert_eq!(select(HostOs::Windows).peer(door, seen), Peer::Same);
        // Windows lists the client in its IPv4 table, by unmapped addresses
        let end = client.local_addr().unwrap().as_socket().unwrap();
        let unmapped_end = SocketAddr::from((Ipv4Addr::LOCALHOST, end.port()));
        let rows = tcp_rows(TcpFamily::V4).unwrap();
        assert!(
            rows.iter().any(|row| {
                (row.local.ip(), row.local.port()) == (unmapped_end.ip(), unmapped_end.port())
                    && (row.remote.ip(), row.remote.port()) == (door.ip(), door.port())
                    && row.pid == std::process::id()
            }),
            "{rows:?}"
        );
    }

    // Listener of this process reads same and a free port unknown
    #[test]
    fn the_listener_of_this_process_reads_same_and_a_free_port_unknown() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let module = select(HostOs::Windows);
        assert_eq!(module.listener(port), peer::Holder::Same);
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert_eq!(module.listener(free), peer::Holder::Unknown(None));
    }

    // Token user and program name of this process read back
    #[test]
    fn the_token_user_and_program_name_of_this_process_read_back() {
        let process = open_process(std::process::id()).unwrap();
        assert_eq!(token_user(&process).unwrap(), user_sid().unwrap());
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap();
        assert_eq!(program_name(&process).unwrap(), name);
        let opened = OsCalls.open(std::process::id()).unwrap();
        assert_eq!(
            WindowsCalls::program_name(&OsCalls, &opened).unwrap(),
            name.to_string_lossy()
        );
    }

    // This process has not ended and an exited child has
    #[test]
    fn this_process_has_not_ended_and_an_exited_child_has() {
        assert!(!has_ended(&open_process(std::process::id()).unwrap()).unwrap());
        let mut child = rerun_test(NO_SUCH_TEST, &[]).unwrap();
        let process = open_process(child.id()).unwrap();
        let opened = OsCalls.open(child.id()).unwrap();
        child.wait().unwrap();
        assert!(has_ended(&process).unwrap());
        assert!(WindowsCalls::has_ended(&OsCalls, &opened).unwrap());
    }
}
