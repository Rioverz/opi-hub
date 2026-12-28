use opi_protocol::{MAX_RTT_READ_BYTES, RamRegion, RttFrom, RttFromWord, RttRange, RttScan};

use std::time::{Duration, Instant};

use opi_protocol::{HubBounds, RTT_SCAN_STEP_BYTES};

use crate::test_rtt::up_channel;

use super::{
    ConnectionCredential, RTT_DRAIN_BYTES_PER_TICK, RTT_LOG_SUMMARY_INTERVAL,
    RTT_REATTACH_INTERVAL, RTT_RING_BYTES, RttDrainPlan, RttDrained, RttFeed, RttLogLine,
    RttNextAttach, RttPass, RttRing, RttSession, RttSubscribe, SessionError, WorkerError,
    incomplete_tail,
};

// Read one window: bytes, start, lost count and epoch
fn read_run(ring: &RttRing, from: u64) -> (Vec<u8>, u64, u64, u64) {
    let window = ring.window(from, RTT_RING_BYTES);
    (window.bytes, window.start, window.lost, window.epoch)
}

// More than the cap unread: lost is exactly what the ring dropped
#[test]
fn a_ring_past_its_cap_reports_exactly_the_dropped_bytes_as_lost() {
    const OVER: usize = 100;
    const CHUNK: usize = 1000;
    let mut ring = RttRing::default();
    let total = RTT_RING_BYTES + OVER;
    let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(total).collect();
    let mut dropped = 0;
    for chunk in bytes.chunks(CHUNK) {
        dropped += ring.push(1, 0, chunk);
    }
    assert_eq!(dropped, OVER as u64);
    assert_eq!(ring.start(), OVER as u64);
    assert_eq!(ring.end(), total as u64);
    let window = ring.window(0, RTT_RING_BYTES);
    assert_eq!(window.lost, OVER as u64);
    assert_eq!(window.start, OVER as u64);
    assert_eq!(window.bytes, bytes[OVER..]);
    // From inside the dropped part only the rest is lost
    assert_eq!(ring.window(40, 1).lost, (OVER - 40) as u64);
    assert_eq!(ring.window(OVER as u64, 1).lost, 0);
}

// A window stops at an epoch start, offsets run on across epochs
#[test]
fn a_window_never_spans_an_epoch_start_and_offsets_never_reset() {
    let mut ring = RttRing::default();
    ring.push(1, 0, b"abc");
    ring.push(2, 0, b"def");
    let first = ring.window(0, 100);
    assert_eq!(
        (first.bytes.as_slice(), first.epoch, first.run_ends),
        (&b"abc"[..], 1, true)
    );
    let second = ring.window(3, 100);
    assert_eq!(
        (second.bytes.as_slice(), second.start, second.epoch),
        (&b"def"[..], 3, 2)
    );
    assert!(!second.run_ends);
    assert_eq!(ring.end(), 6);
    // Same epoch twice is one run
    ring.push(2, 0, b"gh");
    assert_eq!(read_run(&ring, 3), (b"defgh".to_vec(), 3, 0, 2));
}

// A gap ends a run and is lost to a reader who starts in it
#[test]
fn a_gap_ends_the_window_before_it_and_counts_as_lost_after_it() {
    const GAP: u64 = 5;
    let mut ring = RttRing::default();
    ring.push(1, 0, b"ab");
    ring.push(1, GAP, b"cd");
    assert_eq!(ring.end(), 2 + GAP + 2);
    let before = ring.window(0, 100);
    assert_eq!(before.bytes, b"ab");
    assert!(before.run_ends);
    assert_eq!(read_run(&ring, 2), (b"cd".to_vec(), 2 + GAP, GAP, 1));
    assert_eq!(read_run(&ring, 4), (b"cd".to_vec(), 2 + GAP, GAP - 2, 1));
    // Gap on an empty ring
    let mut empty = RttRing::default();
    empty.push(1, 3, b"x");
    assert_eq!(read_run(&empty, 0), (b"x".to_vec(), 3, 3, 1));
}

// Max bytes caps a window, past the newest byte gives nothing
#[test]
fn a_window_holds_at_most_max_bytes_and_nothing_at_the_end() {
    let mut ring = RttRing::default();
    ring.push(1, 0, b"abcdef");
    let window = ring.window(1, 3);
    assert_eq!((window.bytes.as_slice(), window.start), (&b"bcd"[..], 1));
    assert!(!window.run_ends);
    let end = ring.window(6, 3);
    assert!(end.bytes.is_empty());
    assert_eq!(end.lost, 0);
}

// An old epoch run whose bytes all dropped leaves no trace
#[test]
fn an_epoch_older_than_the_oldest_kept_byte_is_dropped() {
    let mut ring = RttRing::default();
    ring.push(1, 0, b"old");
    let new = vec![b'n'; RTT_RING_BYTES];
    assert_eq!(ring.push(2, 0, &new), 3);
    let window = ring.window(0, RTT_RING_BYTES);
    assert_eq!((window.lost, window.start, window.epoch), (3, 3, 2));
    assert_eq!(window.bytes.len(), RTT_RING_BYTES);
    assert!(!window.run_ends);
}

// Oldest is the first kept byte, latest the end
#[test]
fn the_read_words_name_the_oldest_kept_byte_and_the_end() {
    let mut ring = RttRing::default();
    assert_eq!(ring.offset(RttFrom::Word(RttFromWord::Oldest)), 0);
    assert_eq!(ring.offset(RttFrom::Word(RttFromWord::Latest)), 0);
    ring.push(1, 0, &vec![0; RTT_RING_BYTES + 7]);
    assert_eq!(ring.offset(RttFrom::Word(RttFromWord::Oldest)), 7);
    assert_eq!(
        ring.offset(RttFrom::Word(RttFromWord::Latest)),
        (RTT_RING_BYTES + 7) as u64
    );
    assert_eq!(ring.offset(RttFrom::Offset(12)), 12);
}

// Only an unfinished sequence at the very end is held back
#[test]
fn an_unfinished_utf8_sequence_at_the_end_is_counted_and_nothing_else() {
    let euro = "\u{20ac}".as_bytes();
    let face = "\u{1f600}".as_bytes();
    let cases: [(&[u8], usize); 10] = [
        (b"", 0),
        (b"abc", 0),
        (euro, 0),
        (&"\u{e9}".as_bytes()[..1], 1),
        (&euro[..1], 1),
        (&euro[..2], 2),
        (&face[..3], 3),
        (face, 0),
        (&[b'a', euro[0], euro[1]], 2),
        // A broken byte is not held back
        (&[0xff], 0),
    ];
    for (bytes, tail) in cases {
        assert_eq!(incomplete_tail(bytes), tail, "{bytes:?}");
    }
}

// A push wakes waiters, the end wakes them and stays seen
#[test]
fn a_feed_push_and_its_end_each_wake_a_waiting_reader() {
    let feed = RttFeed::new();
    let mut woken = feed.woken();
    assert!(!woken.has_changed().unwrap());
    assert_eq!(feed.push(1, 0, b"x"), 0);
    assert!(woken.has_changed().unwrap());
    woken.borrow_and_update();
    assert_eq!(feed.with_ring(RttRing::end), 1);
    assert!(!feed.has_ended());
    feed.end();
    assert!(feed.has_ended());
    assert!(woken.has_changed().unwrap_or(true));
}

// Past the cap, each later push drops exactly what it adds
#[test]
fn a_full_ring_drops_exactly_what_each_later_push_adds() {
    const OVER: usize = 100;
    const MORE: usize = 1000;
    let mut ring = RttRing::default();
    assert_eq!(
        ring.push(1, 0, &vec![b'x'; RTT_RING_BYTES + OVER]),
        OVER as u64
    );
    assert_eq!(ring.push(1, 0, &[b'y'; MORE]), MORE as u64);
    assert_eq!(ring.start(), (OVER + MORE) as u64);
}

// A full read keeps the overshoot of the push that fills it
#[test]
fn a_full_read_keeps_the_overshoot_of_the_push_that_fills_it() {
    const SHORT: usize = 200;
    let mut ring = RttRing::default();
    ring.push(1, 0, &vec![b'r'; MAX_RTT_READ_BYTES]);
    let from = ring.end();
    ring.push(1, 0, &vec![b'x'; MAX_RTT_READ_BYTES - SHORT]);
    ring.push(1, 0, &[b'y'; RTT_DRAIN_BYTES_PER_TICK]);
    let window = ring.window(from, MAX_RTT_READ_BYTES);
    assert_eq!(window.lost, 0);
    assert_eq!(window.start, from);
    assert_eq!(window.bytes.len(), MAX_RTT_READ_BYTES);
}

// A summary is due 1 s after the subscribe, and only with counts
#[test]
fn a_summary_line_comes_after_its_interval_only_when_bytes_were_drained_or_dropped() {
    let cases = [
        ((0, 0), None),
        (
            (5, 0),
            Some(RttLogLine::Summary {
                drained: 5,
                dropped: 0,
            }),
        ),
        (
            (0, 3),
            Some(RttLogLine::Summary {
                drained: 0,
                dropped: 3,
            }),
        ),
    ];
    for ((drained, dropped), line) in cases {
        let mut session = RttSession::default();
        session.add_subscriber(0, ConnectionCredential::issue().connection_id());
        let due = Instant::now() + RTT_LOG_SUMMARY_INTERVAL;
        let polled = RttDrained::Polled {
            drained,
            dropped,
            error: None,
        };
        assert_eq!(
            session.applied(1, &polled, due, RAM),
            line,
            "{drained} {dropped}"
        );
    }
}

// Subscriber gone before its attach answers: ring dropped, feed ended
// Late refusal changes nothing
#[test]
fn a_subscriber_leaving_before_its_attach_answers_drops_the_ring_it_made() {
    let mut session = RttSession::default();
    let connection = run_leader(&mut session, 0);
    let feed = session.feed(0).expect("subscribe made no ring");
    let (removed, _) = session.unsubscribe(connection, 0);
    assert!(!removed);
    assert!(session.feed(0).is_none());
    assert!(feed.has_ended());
    let _ = session.attached_for(1, connection, 0, Err(WorkerError::Crashed));
    assert!(session.feed(0).is_none());
    assert!(!session.subscribed());
}

// Abandoned attach drops the ring it made and ends a held feed
#[test]
fn an_abandoned_attach_ends_the_feed_a_reader_holds() {
    let mut session = RttSession::default();
    let connection = ConnectionCredential::issue().connection_id();
    session.subscribe(1, connection, 0, RttScan::Ram).unwrap();
    let feed = session.feed(0).expect("subscribe made no ring");
    assert!(!feed.has_ended());
    session.abandon(connection, 0);
    assert!(session.feed(0).is_none());
    assert!(feed.has_ended());
}

// Joiner back on the handle its gone leader attached, channel held or
// missing: no longer attaching, and an unheld session takes a new block
#[test]
fn a_joiner_back_after_its_leader_left_keeps_no_attaching_entry() {
    for (channel, missing) in [(0, false), (5, true)] {
        let mut session = RttSession::default();
        let leader = run_leader(&mut session, channel);
        let joiner = ConnectionCredential::issue().connection_id();
        assert!(matches!(
            session.subscribe(1, joiner, channel, RttScan::Ram),
            Ok(RttSubscribe::Join { .. })
        ));
        session.abandon(leader, channel);
        let _ = session.attached_for(1, leader, channel, Ok(up_only(vec![up_channel(0)])));
        let back = session.subscribe(1, joiner, channel, RttScan::Ram);
        assert!(!session.is_attaching(channel, joiner), "{channel}");
        if missing {
            assert!(matches!(back, Err(SessionError::RttChannelMissing)));
        } else {
            assert!(matches!(back, Ok(RttSubscribe::Ready(_))));
            assert!(session.unsubscribe(joiner, channel).0);
        }
        let other = RttScan::Exact {
            address: 0x2000_0400,
        };
        assert!(
            session.subscribe(1, joiner, channel, other).is_ok(),
            "{channel}: block kept after the last subscriber left"
        );
    }
}

// Empty push (lost only) leaves no empty run before the next epoch
#[test]
fn an_empty_push_leaves_no_run_ahead_of_the_next_epoch() {
    let mut ring = RttRing::default();
    ring.push(2, 5, b"");
    ring.push(3, 0, b"abc");
    let window = ring.window(0, 10);
    assert_eq!((window.bytes.as_slice(), window.epoch), (&b"abc"[..], 3));
}

const ELF_BLOCK: u64 = 0x2000_0400;
const NEW_BLOCK: u64 = 0x2400_0800;

fn exact_at(address: u64) -> RttNextAttach {
    RttNextAttach::Send(RttScan::Exact { address })
}

// Subscribe with no block, last flash left an ELF block
fn elf_subscribe(block: Option<u64>) -> RttSession {
    elf_leader(block).0
}

// Session of elf_subscribe and its leader (channel 0)
fn elf_leader(block: Option<u64>) -> (RttSession, super::ConnectionId) {
    let mut session = RttSession::default();
    session.flashed(block);
    let leader = run_leader(&mut session, 0);
    (session, leader)
}

// Subscribe with no block that leads a run on the given channel
fn run_leader(session: &mut RttSession, channel: u32) -> super::ConnectionId {
    scan_leader(session, channel, RttScan::Ram)
}

// Subscribe with the given scan that leads a run on the given channel
fn scan_leader(session: &mut RttSession, channel: u32, scan: RttScan) -> super::ConnectionId {
    let connection = ConnectionCredential::issue().connection_id();
    assert!(matches!(
        session.subscribe(1, connection, channel, scan),
        Ok(RttSubscribe::Attach)
    ));
    connection
}

// Exact sent at the given instant (as opi-hub marks it), then its miss
fn exact_sent_and_missed(session: &mut RttSession, at: Instant) {
    let RttNextAttach::Send(scan) = session.next_attach(at, RAM, Some(run_edge())) else {
        panic!("nothing to send at {at:?}");
    };
    session.attach_sent(scan, at, RAM);
    assert!(session.exact_missed(at), "exact tries ended at {at:?}");
}

// Exact first, again each interval inside the wait, RAM at the edge
// (waits capped at the edge, never RAM before it)
#[test]
fn a_held_elf_block_is_tried_exactly_until_the_wait_then_ram() {
    let wait = HubBounds::rtt_exact_wait();
    let mut session = elf_subscribe(Some(ELF_BLOCK));
    let start = Instant::now();
    assert_eq!(
        session.next_attach(start, RAM, Some(run_edge())),
        exact_at(ELF_BLOCK)
    );
    exact_sent_and_missed(&mut session, start);
    assert_eq!(
        session.next_attach(start, RAM, Some(run_edge())),
        RttNextAttach::Wait(start + RTT_REATTACH_INTERVAL)
    );
    let edge = start + wait;
    let mut at = start + RTT_REATTACH_INTERVAL;
    while at < edge {
        assert_eq!(
            session.next_attach(at, RAM, Some(run_edge())),
            exact_at(ELF_BLOCK),
            "{:?}",
            at - start
        );
        exact_sent_and_missed(&mut session, at);
        at += RTT_REATTACH_INTERVAL;
    }
    // A retry past the edge waits only until the edge
    let late = start + wait.checked_sub(RTT_REATTACH_INTERVAL / 2).unwrap();
    session.attach_sent(RttScan::Exact { address: ELF_BLOCK }, late, RAM);
    assert!(session.exact_missed(late));
    assert_eq!(
        session.next_attach(late, RAM, Some(run_edge())),
        RttNextAttach::Wait(edge)
    );
    assert_eq!(
        session.next_attach(just_before(start + wait), RAM, Some(run_edge())),
        RttNextAttach::Wait(edge)
    );
    assert_eq!(
        session.next_attach(edge, RAM, Some(run_edge())),
        RttNextAttach::Send(first_step())
    );
    assert_eq!(
        session.next_attach(edge + RTT_REATTACH_INTERVAL * 5, RAM, Some(run_edge())),
        RttNextAttach::Send(first_step())
    );
    // A step sent ends the exact tries (the stepped scan from here)
    session.attach_sent(first_step(), edge, RAM);
    assert!(!session.exact_missed(edge));
}

// Never a scan step before the edge, whatever instant a try is asked for
#[test]
fn no_instant_before_the_wait_ends_sends_a_scan_step() {
    let wait = HubBounds::rtt_exact_wait();
    let step = RTT_REATTACH_INTERVAL / 10;
    let mut session = elf_subscribe(Some(ELF_BLOCK));
    let start = Instant::now();
    exact_sent_and_missed(&mut session, start);
    let mut at = start;
    while at < start + wait {
        match session.next_attach(at, RAM, Some(run_edge())) {
            RttNextAttach::Send(RttScan::Exact { address }) => {
                assert_eq!(address, ELF_BLOCK);
                exact_sent_and_missed(&mut session, at);
            }
            RttNextAttach::Wait(until) => assert!(until > at && until <= start + wait),
            other @ (RttNextAttach::Send(_) | RttNextAttach::Answer(_)) => {
                panic!("{other:?} at {:?}", at - start)
            }
        }
        at += step;
    }
    assert_eq!(
        session.next_attach(start + wait, RAM, Some(run_edge())),
        RttNextAttach::Send(first_step())
    );
}

// No ELF block, or a client range: no exact try
#[test]
fn without_an_elf_block_or_with_a_client_range_the_attach_is_todays() {
    let now = Instant::now();
    let session = elf_subscribe(None);
    assert_eq!(
        session.next_attach(now, RAM, Some(run_edge())),
        RttNextAttach::Send(first_step())
    );
    let block = RttScan::Range(opi_protocol::RttRange::new(0x2000_0000, 0x2000_1000).unwrap());
    let mut session = RttSession::default();
    session.flashed(Some(ELF_BLOCK));
    scan_leader(&mut session, 0, block);
    assert_eq!(
        session.next_attach(now, RAM, Some(run_edge())),
        RttNextAttach::Send(block)
    );
    session.attach_sent(block, now, RAM);
    assert!(!session.exact_missed(now), "{block:?}");
}

// A pass exact send with no ELF or client block starts no exact phase
#[test]
fn a_scan_pass_exact_send_with_no_elf_or_client_block_starts_no_exact_phase() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    let results = vec![
        Ok(found(BLOCK)),
        Err(not_found()),
        Err(not_found()),
        Err(not_found()),
    ];
    steps_answered(&mut session, start, edge, results);
    let (scan, _) = next_step_sent(&mut session, start, edge);
    assert_eq!(scan, RttScan::Exact { address: BLOCK });
    assert!(!session.exact_missed(start));
}

// Block a client names exactly (no ELF flashed)
const CLIENT: RttScan = RttScan::Exact { address: BLOCK };

// Client that leads a run on channel 0 at CLIENT
fn client_leader(session: &mut RttSession) -> super::ConnectionId {
    scan_leader(session, 0, CLIENT)
}

// Fresh client leader whose first try is sent at the given instant
fn client_sent_at(at: Instant) -> RttSession {
    let mut session = RttSession::default();
    client_leader(&mut session);
    session.attach_sent(CLIENT, at, RAM);
    session
}

// Client exact miss inside the wait: the same block after an interval
#[test]
fn a_client_exact_miss_inside_the_wait_is_tried_again_after_an_interval() {
    let mut session = RttSession::default();
    client_leader(&mut session);
    let start = Instant::now();
    exact_sent_and_missed(&mut session, start);
    let retry = start + RTT_REATTACH_INTERVAL;
    assert_eq!(
        session.next_attach(start, RAM, Some(run_edge())),
        RttNextAttach::Wait(retry)
    );
    assert_eq!(
        session.next_attach(retry, RAM, Some(run_edge())),
        exact_at(BLOCK)
    );
}

// Client block never found: the same block each interval, answered at
// the first try at or past the wait (never a range or RAM)
#[test]
fn a_client_exact_block_never_found_is_answered_at_the_first_try_past_the_wait() {
    let wait = HubBounds::rtt_exact_wait();
    let mut session = RttSession::default();
    client_leader(&mut session);
    let start = Instant::now();
    let edge = start + wait;
    let mut at = start;
    let mut tries = 0;
    loop {
        assert_eq!(
            session.next_attach(at, RAM, Some(run_edge())),
            exact_at(BLOCK),
            "{:?}",
            at - start
        );
        session.attach_sent(CLIENT, at, RAM);
        tries += 1;
        if !session.exact_missed(at) {
            break;
        }
        assert!(at < edge, "{:?}", at - start);
        at += RTT_REATTACH_INTERVAL;
    }
    assert!(
        at >= edge && at < edge + RTT_REATTACH_INTERVAL / 2,
        "{:?}",
        at - start
    );
    let expected = wait.as_nanos().div_ceil(RTT_REATTACH_INTERVAL.as_nanos()) + 1;
    assert_eq!(tries, expected);
    // The edge itself belongs to the answer
    for (answered_at, again) in [(just_before(edge), true), (edge, false)] {
        assert_eq!(client_sent_at(start).exact_missed(answered_at), again);
    }
}

// The edge counts from the first send: a try inside the wait whose
// miss comes back past the edge ends the tries
#[test]
fn a_client_exact_miss_answered_past_the_wait_ends_the_tries() {
    let wait = HubBounds::rtt_exact_wait();
    let half = RTT_REATTACH_INTERVAL / 2;
    let start = Instant::now();
    let inside = start + wait.checked_sub(half).unwrap();
    for (answered_at, again) in [(start + wait + half, false), (inside, true)] {
        let mut session = client_sent_at(start);
        assert!(session.exact_missed(start));
        session.attach_sent(CLIENT, inside, RAM);
        assert_eq!(session.exact_missed(answered_at), again);
    }
}

// A not-found at the edge leaves the next client subscribe a new wait
// from its own first send (another subscriber held meanwhile)
#[test]
fn a_later_client_subscribe_after_a_not_found_gets_its_own_wait() {
    let mut session = RttSession::default();
    session.add_subscriber(1, ConnectionCredential::issue().connection_id());
    let leader = client_leader(&mut session);
    let start = Instant::now();
    exact_sent_and_missed(&mut session, start);
    let edge = start + HubBounds::rtt_exact_wait();
    session.attach_sent(CLIENT, edge, RAM);
    assert!(!session.exact_missed(edge));
    assert!(
        session
            .attached_for(1, leader, 0, Err(not_found()))
            .is_err()
    );
    client_leader(&mut session);
    exact_sent_and_missed(&mut session, edge + RTT_REATTACH_INTERVAL);
}

// A flash between tries moves the next try and starts the wait anew
#[test]
fn a_new_elf_block_between_tries_gets_its_own_wait() {
    let wait = HubBounds::rtt_exact_wait();
    let mut session = elf_subscribe(Some(ELF_BLOCK));
    let start = Instant::now();
    exact_sent_and_missed(&mut session, start);
    session.flashed(Some(NEW_BLOCK));
    let next = start + RTT_REATTACH_INTERVAL;
    assert_eq!(
        session.next_attach(next, RAM, Some(run_edge())),
        exact_at(NEW_BLOCK)
    );
    exact_sent_and_missed(&mut session, next);
    for (at, expected) in [
        (just_before(next + wait), exact_at(NEW_BLOCK)),
        (next + wait, RttNextAttach::Send(first_step())),
    ] {
        assert_eq!(session.next_attach(at, RAM, Some(run_edge())), expected);
    }
}

// Exact tries used up, then a flash or the last unsubscribe: the next
// attach tries the held ELF block again
#[test]
fn a_subscribe_after_the_last_unsubscribe_gets_the_exact_wait() {
    let wait = HubBounds::rtt_exact_wait();
    let start = Instant::now();
    let later = start + wait;
    let spent = || {
        let mut session = RttSession::default();
        session.flashed(Some(ELF_BLOCK));
        let reader = poll_subscriber(&mut session, 0);
        session.attach_sent(RttScan::Exact { address: ELF_BLOCK }, start, RAM);
        session.attach_sent(first_step(), later, RAM);
        assert_ne!(
            session.first_attach(later, RAM, Some(run_edge())),
            exact_at(ELF_BLOCK)
        );
        (session, reader)
    };
    let (mut left, reader) = spent();
    assert!(left.unsubscribe(reader, 0).0);
    run_leader(&mut left, 0);
    assert_eq!(
        left.first_attach(later, RAM, Some(run_edge())),
        exact_at(ELF_BLOCK)
    );
    let (mut flashed, _) = spent();
    flashed.flashed(Some(NEW_BLOCK));
    assert_eq!(
        flashed.first_attach(later, RAM, Some(run_edge())),
        exact_at(NEW_BLOCK)
    );
}

// Poll re-attach after a lost handle with an ELF block held: exact at
// each retry, RAM once the wait from the first failure has passed
#[test]
fn the_poll_reattach_tries_the_elf_block_until_the_wait_from_its_first_failure() {
    let wait = HubBounds::rtt_exact_wait();
    let mut session = RttSession::default();
    session.add_subscriber(0, ConnectionCredential::issue().connection_id());
    session.flashed(Some(ELF_BLOCK));
    let start = Instant::now();
    let (scan, pass) = poll_attach(&mut session, start).expect("no attach");
    assert_eq!(scan, RttScan::Exact { address: ELF_BLOCK });
    let _ = session.applied(1, &timed_out(scan, pass), start, RAM);
    let mut sent = Vec::new();
    let step = RTT_REATTACH_INTERVAL / 4;
    let mut at = start + step;
    while at < start + wait {
        if let Some((scan, pass)) = poll_attach(&mut session, at) {
            sent.push(scan);
            let _ = session.applied(1, &timed_out(scan, pass), at, RAM);
        }
        at += step;
    }
    assert!(!sent.is_empty());
    assert!(
        sent.iter()
            .all(|scan| *scan == RttScan::Exact { address: ELF_BLOCK }),
        "{sent:?}"
    );
    let (scan, pass) = poll_attach(&mut session, at).expect("no step");
    assert_eq!(scan, first_step());
    let _ = session.applied(1, &timed_out(scan, pass), at, RAM);
    let later = at + RTT_REATTACH_INTERVAL;
    assert_eq!(
        poll_attach(&mut session, later).map(|(scan, _)| scan),
        Some(first_step())
    );
}

// Attach a tick plans (scan and pass), None for anything else
fn poll_attach(session: &mut RttSession, at: Instant) -> Option<(RttScan, u64)> {
    planned_attach(session, at, RAM)
}

// Attach a tick plans over the given regions, None for anything else
fn planned_attach(
    session: &mut RttSession,
    at: Instant,
    regions: &[RamRegion],
) -> Option<(RttScan, u64)> {
    match session.plan(1, at, regions) {
        Some(RttDrainPlan::Attach { scan, pass }) => Some((scan, pass)),
        None => None,
        Some(other) => panic!("not an attach: {other:?}"),
    }
}

// Attach answered with a worker timeout
fn timed_out(scan: RttScan, pass: u64) -> RttDrained {
    RttDrained::Attached {
        scan,
        pass,
        result: Err(WorkerError::Timeout),
    }
}

// Test RAM: one 16 KiB region (one scan step covers it)
const RAM: &[RamRegion] = &[RamRegion {
    start: 0x2000_0000,
    end: 0x2000_4000,
}];

// The one step over RAM
fn first_step() -> RttScan {
    RttScan::Range(RttRange::new(0x2000_0000, 0x2000_4000).unwrap())
}

// Budget edge a subscribe run passes (far past any row instant)
fn run_edge() -> Instant {
    Instant::now() + Duration::from_hours(1)
}

// Two 128 KiB regions: two steps each
const TWO: &[RamRegion] = &[
    RamRegion {
        start: 0x2000_0000,
        end: 0x2002_0000,
    },
    RamRegion {
        start: 0x2400_0000,
        end: 0x2402_0000,
    },
];
const STEP: u64 = 64 * 1024;
const TAIL: u64 = 15;

fn step(start: u64, end: u64) -> RttScan {
    RttScan::Range(RttRange::new(start, end).unwrap())
}

// Four steps over TWO, in order
fn two_steps() -> [RttScan; 4] {
    [
        step(0x2000_0000, 0x2000_0000 + STEP + TAIL),
        step(0x2000_0000 + STEP, 0x2002_0000),
        step(0x2400_0000, 0x2400_0000 + STEP + TAIL),
        step(0x2400_0000 + STEP, 0x2402_0000),
    ]
}

// A step answered outside the list is not counted, a listed one is
#[test]
fn a_step_answered_outside_the_list_is_not_counted() {
    let mut pass = RttPass::default();
    let first = TWO[0];
    let outside = RttRange::new(first.end, first.end + STEP).unwrap();
    pass.answered(outside, 0, Ok((up_only(vec![]), Some(first.end))), TWO)
        .unwrap();
    assert_eq!(pass.found_block(), None);
    let listed = RttRange::new(first.start, first.start + STEP + TAIL).unwrap();
    pass.answered(listed, 0, Ok((up_only(vec![]), Some(first.start))), TWO)
        .unwrap();
    assert_eq!(pass.found_block(), Some(first.start));
}

// Typed refusal a worker answers a step with
fn refusal(code: opi_protocol::WorkerErrorCode, message: &str) -> WorkerError {
    WorkerError::Typed {
        code,
        message: message.into(),
        target_state_uncertain: opi_protocol::TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

fn not_found() -> WorkerError {
    refusal(opi_protocol::WorkerErrorCode::RttNotFound, "none")
}

fn corrupt(message: &str) -> WorkerError {
    refusal(opi_protocol::WorkerErrorCode::RttCorrupted, message)
}

// Advice a scan answer ends with where an old block may be the cause
const OLD_BLOCK_ADVICE: &str = "; this may be an old RTT block left in RAM by earlier firmware; \
                                pass control_block or opi rtt --elf";

// Scan answer for a corrupt step with the given message
fn corrupt_with_advice(message: &str) -> WorkerError {
    corrupt(&format!("{message}{OLD_BLOCK_ADVICE}"))
}

// Step answer with a block at the given address (one channel)
fn found(address: u64) -> (super::RttChannels, Option<u64>) {
    (up_only(vec![up_channel(0)]), Some(address))
}

// Attach answer of a target with no down channel
fn up_only(up: Vec<opi_protocol::RttUpChannel>) -> super::RttChannels {
    super::RttChannels {
        up,
        down: Vec::new(),
    }
}

// Subscribe with no block known (a run that drives the pass)
fn ram_subscribe() -> RttSession {
    elf_subscribe(None)
}

// Send the next step at the given instant (its scan and pass)
fn next_step_sent(session: &mut RttSession, at: Instant, edge: Instant) -> (RttScan, u64) {
    // As the hub: the pass of this generation first, then the step
    let pass = session.pass_for(1);
    let RttNextAttach::Send(scan) = session.next_attach(at, TWO, Some(edge)) else {
        panic!("no step at {at:?}");
    };
    session.attach_sent(scan, at, TWO);
    (scan, pass)
}

// Send the next step at the given instant and answer it
fn step_answered(
    session: &mut RttSession,
    at: Instant,
    edge: Instant,
    result: super::RttAttachResult,
) -> RttScan {
    let (scan, pass) = next_step_sent(session, at, edge);
    assert!(matches!(
        session.attach_answered(scan, pass, result, TWO, at),
        super::RttAnswered::Again
    ));
    scan
}

// Send the next step, answer it and return the error that
// ended the run with it
fn step_ended(
    session: &mut RttSession,
    at: Instant,
    edge: Instant,
    result: super::RttAttachResult,
) -> WorkerError {
    let (scan, pass) = next_step_sent(session, at, edge);
    let super::RttAnswered::Answer(Err(error)) =
        session.attach_answered(scan, pass, result, TWO, at)
    else {
        panic!("the step answer did not end the run");
    };
    error
}

fn code_of(next: &RttNextAttach) -> Option<opi_protocol::WorkerErrorCode> {
    match next {
        RttNextAttach::Answer(Err(WorkerError::Typed { code, .. })) => Some(*code),
        _ => None,
    }
}

// No step starts at or past the budget edge, one just before still steps
// Nothing found: rtt_not_found naming bytes searched and control_block
#[test]
fn no_step_starts_at_the_budget_edge_and_none_found_is_not_found() {
    let mut session = ram_subscribe();
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    assert_eq!(
        step_answered(&mut session, start, edge, Err(not_found())),
        two_steps()[0]
    );
    let before = just_before(edge);
    assert_eq!(
        session.next_attach(before, TWO, Some(edge)),
        RttNextAttach::Send(two_steps()[1])
    );
    for at in [edge, edge + Duration::from_secs(5)] {
        let next = session.next_attach(at, TWO, Some(edge));
        assert_eq!(
            code_of(&next),
            Some(opi_protocol::WorkerErrorCode::RttNotFound)
        );
        let RttNextAttach::Answer(Err(WorkerError::Typed { message, .. })) = next else {
            unreachable!();
        };
        assert!(message.contains("control_block"), "{message}");
        assert!(message.contains(&STEP.to_string()), "{message}");
        assert!(message.contains(&(4 * STEP).to_string()), "{message}");
    }
}

// One block found before the edge: at the edge it is attached
// (held handle answers, a dropped one is tried exactly)
#[test]
fn one_block_found_before_the_edge_is_attached_at_it() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    step_answered(&mut session, start, edge, Ok(found(0x2000_0100)));
    // Region 0 goes on after the find
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        RttNextAttach::Send(two_steps()[1])
    );
    assert_eq!(
        session.next_attach(edge, TWO, Some(edge)),
        RttNextAttach::Answer(Ok(up_only(vec![up_channel(0)])))
    );
    step_answered(&mut session, start, edge, Err(not_found()));
    assert_eq!(
        session.next_attach(edge, TWO, Some(edge)),
        RttNextAttach::Send(RttScan::Exact {
            address: 0x2000_0100
        })
    );
}

// Blocks in two regions before the edge answer rtt_ambiguous
#[test]
fn two_blocks_found_before_the_edge_are_ambiguous() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    step_answered(&mut session, start, edge, Ok(found(0x2000_0100)));
    step_answered(&mut session, start, edge, Err(not_found()));
    ambiguous_message(&step_ended(
        &mut session,
        start,
        edge,
        Ok(found(0x2400_0100)),
    ));
    assert_eq!(
        code_of(&session.next_attach(edge, TWO, Some(edge))),
        Some(opi_protocol::WorkerErrorCode::RttAmbiguous)
    );
}

// Edge cuts a pass with a found block: one log line of bytes left,
// then the pass is done
#[test]
fn the_budget_edge_cuts_a_pass_with_a_block_once_with_the_bytes_left() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    assert_eq!(session.scan_cut(edge, TWO, edge), None);
    step_answered(&mut session, start, edge, Ok(found(0x2000_0100)));
    let before = just_before(edge);
    assert_eq!(session.scan_cut(before, TWO, edge), None);
    assert_eq!(
        session.scan_cut(edge, TWO, edge),
        Some(RttLogLine::ScanCut {
            bytes_left: 3 * STEP
        })
    );
    assert_eq!(session.scan_cut(edge, TWO, edge), None);
    assert_eq!(
        session.next_attach(edge, TWO, Some(edge)),
        RttNextAttach::Answer(Ok(up_only(vec![up_channel(0)])))
    );
}

// Session whose client range is the first region of TWO
fn range_subscribe() -> RttSession {
    let mut session = RttSession::default();
    let range = RttRange::new(TWO[0].start, TWO[0].end).unwrap();
    scan_leader(&mut session, 0, RttScan::Range(range));
    session
}

// Steps answered in order from the start instant (the scans sent)
fn steps_answered(
    session: &mut RttSession,
    start: Instant,
    edge: Instant,
    results: Vec<super::RttAttachResult>,
) -> Vec<RttScan> {
    results
        .into_iter()
        .map(|result| step_answered(session, start, edge, result))
        .collect()
}

fn ambiguous_message(error: &WorkerError) -> &str {
    match error {
        WorkerError::Typed {
            code: opi_protocol::WorkerErrorCode::RttAmbiguous,
            message,
            ..
        } => message,
        other => panic!("not ambiguous: {other:?}"),
    }
}

// A corrupt step goes on and a block in the next region is
// attached at the pass end
#[test]
fn a_corrupt_step_in_one_region_and_a_block_in_the_next_attach_the_block() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    let results = vec![
        Err(corrupt("bad id")),
        Err(not_found()),
        Err(not_found()),
        Ok(found(0x2401_0100)),
    ];
    let sent = steps_answered(&mut session, start, edge, results);
    assert_eq!(sent, two_steps());
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        RttNextAttach::Answer(Ok(up_only(vec![up_channel(0)])))
    );
}

// A corrupt step does not end its region (the block in the
// step after it is found)
#[test]
fn a_corrupt_step_and_a_later_block_in_its_region_attach_the_block() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    let results = vec![
        Err(corrupt("bad id")),
        Ok(found(0x2001_0100)),
        Err(not_found()),
        Err(not_found()),
    ];
    let sent = steps_answered(&mut session, start, edge, results);
    assert_eq!(sent, two_steps());
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        exact_at(0x2001_0100)
    );
}

// With no block the pass answers the first corrupt step
#[test]
fn two_corrupt_steps_and_no_block_answer_the_first_corrupt_step() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    let results = vec![
        Err(corrupt("first")),
        Err(corrupt("second")),
        Err(not_found()),
        Err(not_found()),
    ];
    steps_answered(&mut session, start, edge, results);
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        RttNextAttach::Answer(Err(corrupt_with_advice("first")))
    );
}

// The advice leaves what the corrupt step knew of the target state
#[test]
fn a_corrupt_answer_keeps_the_target_state_its_step_reported() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let uncertain = |message: String| WorkerError::Typed {
        code: opi_protocol::WorkerErrorCode::RttCorrupted,
        message,
        target_state_uncertain: opi_protocol::TargetStateKnowledge::Uncertain,
        flash_unchanged: false,
        verify_effect: None,
    };
    let mut session = ram_subscribe();
    step_answered(&mut session, start, edge, Err(uncertain("bad id".into())));
    assert_eq!(
        session.next_attach(edge, TWO, Some(edge)),
        RttNextAttach::Answer(Err(uncertain(format!("bad id{OLD_BLOCK_ADVICE}"))))
    );
}

// Two blocks: both addresses, then the advice, corrupt step or not
#[test]
fn an_ambiguous_answer_names_both_blocks_and_ends_with_the_advice() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    for first in [corrupt("bad id"), not_found()] {
        let mut session = ram_subscribe();
        let results = vec![Err(first), Ok(found(0x2001_0100))];
        steps_answered(&mut session, start, edge, results);
        let error = step_ended(&mut session, start, edge, Ok(found(0x2400_0100)));
        assert_eq!(
            ambiguous_message(&error),
            format!("RTT control blocks at 0x20010100, 0x24000100{OLD_BLOCK_ADVICE}")
        );
    }
}

// An exact try answers the worker's error as it came (no scan ran)
#[test]
fn an_exact_try_answers_its_error_without_the_advice() {
    let start = Instant::now();
    let wait_over = start + HubBounds::rtt_exact_wait();
    let elf = RttScan::Exact { address: ELF_BLOCK };
    for (mut session, scan, error, at) in [
        (client_sent_at(start), CLIENT, corrupt("bad id"), start),
        (client_sent_at(start), CLIENT, not_found(), wait_over),
        (
            elf_subscribe(Some(ELF_BLOCK)),
            elf,
            corrupt("bad id"),
            start,
        ),
    ] {
        session.attach_sent(scan, start, RAM);
        let pass = session.pass_for(1);
        let answered = session.attach_answered(scan, pass, Err(error.clone()), RAM, at);
        let super::RttAnswered::Answer(answer) = answered else {
            panic!("tried again: {error:?}");
        };
        assert_eq!(answer, Err(error));
    }
}

// A corrupt step and blocks in two regions are ambiguous
#[test]
fn a_corrupt_step_and_blocks_in_two_regions_are_ambiguous() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    let results = vec![Err(corrupt("bad id")), Ok(found(0x2001_0100))];
    steps_answered(&mut session, start, edge, results);
    let error = step_ended(&mut session, start, edge, Ok(found(0x2400_0100)));
    ambiguous_message(&error);
}

// A client range with a corrupt first step attaches the block
// of its last step
#[test]
fn a_client_range_with_a_corrupt_first_step_attaches_its_block_after_its_last_step() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = range_subscribe();
    let results = vec![Err(corrupt("bad id")), Ok(found(0x2001_0100))];
    let sent = steps_answered(&mut session, start, edge, results);
    assert_eq!(sent, two_steps()[..2]);
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        RttNextAttach::Answer(Ok(up_only(vec![up_channel(0)])))
    );
}

// A client range middle block is tried exactly after its last step
#[test]
fn a_client_range_with_a_corrupt_first_step_and_a_middle_block_steps_on_then_tries_it_exactly() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = RttSession::default();
    let range = RttRange::new(0x2000_0000, 0x2003_0000).unwrap();
    scan_leader(&mut session, 0, RttScan::Range(range));
    let results = vec![
        Err(corrupt("bad id")),
        Ok(found(0x2001_0100)),
        Err(not_found()),
    ];
    let sent = steps_answered(&mut session, start, edge, results);
    assert_eq!(
        sent,
        [
            step(0x2000_0000, 0x2000_0000 + STEP + TAIL),
            step(0x2001_0000, 0x2001_0000 + STEP + TAIL),
            step(0x2002_0000, 0x2003_0000),
        ]
    );
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        exact_at(0x2001_0100)
    );
}

// The budget edge with only a corrupt step answers it
#[test]
fn the_budget_edge_with_only_a_corrupt_step_answers_corrupted() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    step_answered(&mut session, start, edge, Err(corrupt("bad id")));
    assert_eq!(
        session.next_attach(edge, TWO, Some(edge)),
        RttNextAttach::Answer(Err(corrupt_with_advice("bad id")))
    );
}

// Nothing found and nothing corrupt is rtt_not_found
#[test]
fn nothing_found_and_nothing_corrupt_answers_not_found() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    steps_answered(&mut session, start, edge, vec![Err(not_found()); 4]);
    let message = format!(
        "no RTT control block in {0} of {0} bytes searched in steps; \
         pass control_block or opi rtt --elf",
        4 * STEP
    );
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        RttNextAttach::Answer(Err(refusal(
            opi_protocol::WorkerErrorCode::RttNotFound,
            &message
        )))
    );
}

// A probe failure still ends the pass with that error
#[test]
fn a_probe_error_step_still_ends_the_pass_with_it() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    let probe = refusal(opi_protocol::WorkerErrorCode::ProbeFailed, "probe gone");
    assert_eq!(
        step_ended(&mut session, start, edge, Err(probe.clone())),
        probe
    );
}

// A second block in the same region ends the pass as
// ambiguous at its step, naming both addresses
#[test]
fn blocks_in_two_steps_of_one_region_are_ambiguous_at_the_second() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    step_answered(&mut session, start, edge, Ok(found(0x2000_0100)));
    assert_eq!(
        session.next_attach(start, TWO, Some(edge)),
        RttNextAttach::Send(two_steps()[1])
    );
    let error = step_ended(&mut session, start, edge, Ok(found(0x2001_0100)));
    let message = ambiguous_message(&error);
    assert!(message.contains("0x20000100"), "{message}");
    assert!(message.contains("0x20010100"), "{message}");
    assert!(!message.contains("more than one RAM region"), "{message}");
}

// A client range with blocks in two steps is ambiguous
#[test]
fn a_client_range_with_blocks_in_two_steps_is_ambiguous() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = range_subscribe();
    step_answered(&mut session, start, edge, Ok(found(0x2000_0100)));
    let error = step_ended(&mut session, start, edge, Ok(found(0x2001_0100)));
    ambiguous_message(&error);
}

// One address answered by two steps is one block, held by
// the second step (its channels answer, no exact try)
#[test]
fn one_address_answered_by_two_steps_is_one_block_attached() {
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    let mut session = ram_subscribe();
    let results = vec![Ok(found(0x2001_0000)), Ok(found(0x2001_0000))];
    steps_answered(&mut session, start, edge, results);
    assert_eq!(
        session.next_attach(edge, TWO, Some(edge)),
        RttNextAttach::Answer(Ok(up_only(vec![up_channel(0)])))
    );
}

// The budget start survives a pass restart (reset or flash) and
// is new on another worker generation
#[test]
fn the_budget_start_survives_a_restart_and_not_a_new_generation() {
    let mut session = ram_subscribe();
    let start = Instant::now();
    let budget = HubBounds::rtt_scan_budget();
    assert_eq!(session.scan_edge(1, start, budget), start + budget);
    session.drop_handle();
    let later = start + Duration::from_secs(10);
    assert_eq!(session.scan_edge(1, later, budget), start + budget);
    assert_eq!(session.scan_edge(2, later, budget), later + budget);
}

// Poll takes one step a plan, a dropped handle or new worker
// generation starts the cursor over
#[test]
fn the_poll_steps_once_a_tick_and_restarts_on_a_drop_or_new_generation() {
    let mut session = RttSession::default();
    session.add_subscriber(0, ConnectionCredential::issue().connection_id());
    let now = Instant::now();
    let tick = |session: &mut RttSession, generation: u64| match session.plan(generation, now, TWO)
    {
        Some(RttDrainPlan::Attach { scan, pass }) => (scan, pass),
        other => panic!("not one attach: {other:?}"),
    };
    let missed = |scan, pass| RttDrained::Attached {
        scan,
        pass,
        result: Err(not_found()),
    };
    let (first, pass) = tick(&mut session, 1);
    assert_eq!(first, two_steps()[0]);
    let _ = session.applied(1, &missed(first, pass), now, TWO);
    let (second, pass) = tick(&mut session, 1);
    assert_eq!(second, two_steps()[1]);
    let _ = session.applied(1, &missed(second, pass), now, TWO);
    session.drop_handle();
    assert_eq!(tick(&mut session, 1).0, two_steps()[0]);
    let (_, pass) = tick(&mut session, 1);
    let _ = session.applied(1, &missed(two_steps()[1], pass), now, TWO);
    assert_eq!(tick(&mut session, 2).0, two_steps()[0]);
}

// A poll pass skips a corrupt first step and holds a later block
#[test]
fn a_poll_pass_skips_a_corrupt_first_step_and_holds_the_block_of_its_last_step() {
    let mut session = RttSession::default();
    poll_subscriber(&mut session, 0);
    let now = Instant::now();
    let results = [
        Err(corrupt("bad id")),
        Err(not_found()),
        Err(not_found()),
        Ok(found(0x2401_0100)),
    ];
    let mut sent = Vec::new();
    // Every tick at one instant, inside the retry interval
    for result in results {
        let (scan, pass) = planned_attach(&mut session, now, TWO).expect("no attach");
        sent.push(scan);
        let drained = RttDrained::Attached { scan, pass, result };
        let _ = session.applied(1, &drained, now, TWO);
    }
    assert_eq!(sent, two_steps());
    assert_eq!(planned_poll(&mut session, now, TWO), [0]);
}

// No poll step while a subscribe run holds the pass
#[test]
fn no_poll_step_while_a_subscribe_run_holds_the_pass() {
    let mut session = RttSession::default();
    let polling = ConnectionCredential::issue().connection_id();
    session.add_subscriber(0, polling);
    run_leader(&mut session, 1);
    let now = Instant::now();
    assert!(session.plan(1, now, TWO).is_none());
    assert!(
        session
            .plan(1, now + RTT_REATTACH_INTERVAL * 3, TWO)
            .is_none()
    );
}

// A flash naming a new block inside the exact wait is tried exactly,
// after the wait the pass steps to its end and never tries it
#[test]
fn a_new_block_inside_the_exact_wait_is_tried_and_never_after_it() {
    let wait = HubBounds::rtt_exact_wait();
    let mut session = elf_subscribe(Some(ELF_BLOCK));
    let start = Instant::now();
    let edge = start + HubBounds::rtt_scan_budget();
    exact_sent_and_missed(&mut session, start);
    session.flashed(Some(NEW_BLOCK));
    let next = start + RTT_REATTACH_INTERVAL;
    assert_eq!(
        session.next_attach(next, TWO, Some(edge)),
        exact_at(NEW_BLOCK)
    );
    exact_sent_and_missed(&mut session, next);
    let after = next + wait;
    for expected in two_steps() {
        assert_eq!(
            step_answered(&mut session, after, edge, Err(not_found())),
            expected
        );
    }
    assert_eq!(
        code_of(&session.next_attach(after, TWO, Some(edge))),
        Some(opi_protocol::WorkerErrorCode::RttNotFound)
    );
}

// Block a pass finds (not the ELF block, not a moved block)
const BLOCK: u64 = 0x2000_0800;

// Poll subscriber with its ring, as a subscribe leaves it
fn poll_subscriber(session: &mut RttSession, channel: u32) -> super::ConnectionId {
    let connection = ConnectionCredential::issue().connection_id();
    session.add_subscriber(channel, connection);
    session
        .feeds
        .entry(channel)
        .or_insert_with(|| std::sync::Arc::new(RttFeed::new()));
    connection
}

// Attach answer with a block at the given address and channels
fn answered(scan: RttScan, pass: u64, address: u64, channels: &[u32]) -> RttDrained {
    RttDrained::Attached {
        scan,
        pass,
        result: Ok((
            up_only(channels.iter().copied().map(up_channel).collect()),
            Some(address),
        )),
    }
}

// Channels a tick polls (panics on anything but a poll)
fn polled_channels(session: &mut RttSession, at: Instant) -> Vec<u32> {
    planned_poll(session, at, RAM)
}

// Channels a tick polls over the given regions (panics on any other)
fn planned_poll(session: &mut RttSession, at: Instant, regions: &[RamRegion]) -> Vec<u32> {
    match session.plan(1, at, regions) {
        Some(RttDrainPlan::Poll { feeds, .. }) => {
            feeds.iter().map(|(channel, _)| *channel).collect()
        }
        other => panic!("not a poll: {other:?}"),
    }
}

// Poll subscribers, then a pass answer at BLOCK with listed channels
fn held_at_block(subscribed: &[u32], listed: &[u32], at: Instant) -> RttSession {
    let mut session = RttSession::default();
    for channel in subscribed {
        poll_subscriber(&mut session, *channel);
    }
    let (scan, pass) = poll_attach(&mut session, at).expect("no attach");
    let _ = session.applied(1, &answered(scan, pass, BLOCK, listed), at, RAM);
    session
}

// Exact retry a tick plans at the given address, returns its pass
fn retry_at(session: &mut RttSession, at: Instant, address: u64) -> u64 {
    let (scan, pass) = poll_attach(session, at).expect("no retry");
    assert_eq!(scan, RttScan::Exact { address });
    pass
}

// Exact retry at BLOCK at the given instant, answered with listed
fn retry_answered(session: &mut RttSession, at: Instant, listed: &[u32]) {
    let pass = retry_at(session, at, BLOCK);
    let exact = RttScan::Exact { address: BLOCK };
    let _ = session.applied(1, &answered(exact, pass, BLOCK, listed), at, RAM);
}

// 1 ns before the given instant
fn just_before(at: Instant) -> Instant {
    at.checked_sub(Duration::from_nanos(1)).unwrap()
}

// Block address of the held handle
fn handle_block(session: &RttSession) -> Option<u64> {
    session.handle.as_ref().and_then(|handle| handle.block)
}

// An answer listing no subscribed channel is tried after the interval
#[test]
fn an_answer_missing_every_subscribed_channel_is_tried_again_after_the_interval() {
    let start = Instant::now();
    let mut session = held_at_block(&[1], &[0], start);
    assert!(
        !session.attached(1),
        "a handle listing no subscribed channel was kept"
    );
    let before = just_before(start + RTT_REATTACH_INTERVAL);
    assert!(poll_attach(&mut session, before).is_none());
    let later = start + RTT_REATTACH_INTERVAL;
    let (scan, pass) = poll_attach(&mut session, later).expect("no attach after the interval");
    let _ = session.applied(1, &answered(scan, pass, BLOCK, &[0, 1]), later, RAM);
    assert_eq!(polled_channels(&mut session, later), [1]);
}

// Listed channel drains, the missing one is retried at the block
#[test]
fn an_answer_missing_one_subscribed_channel_drains_the_rest_and_is_tried_again() {
    let start = Instant::now();
    let mut session = held_at_block(&[0, 1], &[0], start);
    let epoch = session.epoch;
    let before = just_before(start + RTT_REATTACH_INTERVAL);
    assert_eq!(
        polled_channels(&mut session, start + RTT_REATTACH_INTERVAL / 2),
        [0]
    );
    assert_eq!(polled_channels(&mut session, before), [0]);
    let later = start + RTT_REATTACH_INTERVAL;
    retry_answered(&mut session, later, &[0, 1]);
    assert_eq!(polled_channels(&mut session, later), [1, 0]);
    assert_eq!(session.epoch, epoch);
    for (intervals, polled) in [(1, [0, 1]), (2, [1, 0]), (3, [0, 1])] {
        let at = later + RTT_REATTACH_INTERVAL * intervals;
        assert_eq!(polled_channels(&mut session, at), polled, "{intervals}");
    }
    // A subscriber of the missing channel that leaves stops the retry
    let mut session = held_at_block(&[0, 1], &[0], start);
    let leaver = *session.subscribers[&1].iter().next().unwrap();
    assert!(session.unsubscribe(leaver, 1).0);
    assert_eq!(polled_channels(&mut session, later), [0]);
}

// Exact drain answer missing a channel is retried at its block
#[test]
fn an_exact_answer_on_the_drain_path_missing_a_channel_is_tried_at_its_block() {
    let mut session = RttSession::default();
    session.flashed(Some(ELF_BLOCK));
    poll_subscriber(&mut session, 0);
    poll_subscriber(&mut session, 1);
    let start = Instant::now();
    let pass = retry_at(&mut session, start, ELF_BLOCK);
    let exact = RttScan::Exact { address: ELF_BLOCK };
    let _ = session.applied(1, &answered(exact, pass, ELF_BLOCK, &[0]), start, RAM);
    let before = just_before(start + RTT_REATTACH_INTERVAL);
    assert_eq!(polled_channels(&mut session, before), [0]);
    retry_at(&mut session, start + RTT_REATTACH_INTERVAL, ELF_BLOCK);
}

// Retry answer listing fewer channels is a new handle
#[test]
fn a_retry_answer_listing_fewer_channels_is_a_new_handle() {
    let start = Instant::now();
    let mut session = held_at_block(&[0, 2], &[0, 1], start);
    let epoch = session.epoch;
    retry_answered(&mut session, start + RTT_REATTACH_INTERVAL, &[0]);
    assert_eq!(session.epoch, epoch + 1);
}

// Failed retry drops the handle and waits the interval
#[test]
fn a_failed_retry_drops_the_handle_and_waits_the_interval() {
    let start = Instant::now();
    let mut session = held_at_block(&[0, 1], &[0], start);
    let later = start + RTT_REATTACH_INTERVAL;
    let pass = retry_at(&mut session, later, BLOCK);
    let exact = RttScan::Exact { address: BLOCK };
    let _ = session.applied(1, &timed_out(exact, pass), later, RAM);
    assert!(!session.attached(1));
    let next = later + RTT_REATTACH_INTERVAL;
    assert!(poll_attach(&mut session, just_before(next)).is_none());
    assert!(poll_attach(&mut session, next).is_some());
}

// Retry that still misses the channel waits the interval again
#[test]
fn a_retry_that_still_misses_the_channel_is_sent_again_after_the_interval() {
    let start = Instant::now();
    let mut session = held_at_block(&[0, 1], &[0], start);
    let mut at = start;
    for _ in 0..2 {
        at += RTT_REATTACH_INTERVAL;
        retry_answered(&mut session, at, &[0]);
    }
    let next = at + RTT_REATTACH_INTERVAL;
    assert_eq!(polled_channels(&mut session, just_before(next)), [0]);
    retry_at(&mut session, next, BLOCK);
}

// Stepped subscribe run keeps the address of the block it found
#[test]
fn a_stepped_subscribe_run_keeps_the_found_blocks_address() {
    let (mut session, leader) = elf_leader(None);
    let start = Instant::now();
    step_answered(&mut session, start, run_edge(), Ok(found(BLOCK)));
    assert!(
        session
            .attached_for(1, leader, 0, Ok(up_only(vec![up_channel(0)])))
            .is_ok()
    );
    assert_eq!(handle_block(&session), Some(BLOCK));
}

// Exact subscribe run at the ELF block keeps its address
#[test]
fn an_exact_subscribe_run_at_the_elf_block_keeps_its_address() {
    let (mut session, leader) = elf_leader(Some(ELF_BLOCK));
    let start = Instant::now();
    let pass = session.pass_for(1);
    let next = session.first_attach(start, RAM, Some(run_edge()));
    assert_eq!(next, exact_at(ELF_BLOCK));
    let scan = RttScan::Exact { address: ELF_BLOCK };
    session.attach_sent(scan, start, RAM);
    let super::RttAnswered::Answer(answer) =
        session.attach_answered(scan, pass, Ok(found(ELF_BLOCK)), RAM, start)
    else {
        panic!("the exact answer did not end the run");
    };
    assert!(session.attached_for(1, leader, 0, answer).is_ok());
    assert_eq!(handle_block(&session), Some(ELF_BLOCK));
}

// Subscribe run past its ELF exact tries keeps the found block address
#[test]
fn a_subscribe_run_past_its_elf_tries_keeps_the_found_blocks_address() {
    let (mut session, leader) = elf_leader(Some(ELF_BLOCK));
    let start = Instant::now();
    assert_eq!(
        session.next_attach(start, TWO, Some(run_edge())),
        exact_at(ELF_BLOCK)
    );
    session.attach_sent(RttScan::Exact { address: ELF_BLOCK }, start, TWO);
    assert!(session.exact_missed(start));
    // First scan step at the wait end ends the exact tries
    let edge = start + HubBounds::rtt_exact_wait();
    step_answered(&mut session, edge, run_edge(), Ok(found(BLOCK)));
    assert!(
        session
            .attached_for(1, leader, 0, Ok(up_only(vec![up_channel(0)])))
            .is_ok()
    );
    assert_eq!(handle_block(&session), Some(BLOCK));
}

// Retry answer adds the missing channel by its number
#[test]
fn a_retry_answer_adds_a_channel_by_number() {
    let start = Instant::now();
    let mut session = held_at_block(&[0, 2], &[0, 1], start);
    let later = start + RTT_REATTACH_INTERVAL;
    retry_answered(&mut session, later, &[0, 1, 2]);
    assert_eq!(polled_channels(&mut session, later), [0, 2]);
}

// Handle a subscribe run kept short is retried after the interval
#[test]
fn a_handle_the_subscribe_run_kept_short_is_tried_again_after_the_interval() {
    for client_exact in [false, true] {
        let mut session = RttSession::default();
        poll_subscriber(&mut session, 0);
        let start = Instant::now();
        let leader = if client_exact {
            scan_leader(&mut session, 1, RttScan::Exact { address: BLOCK })
        } else {
            let leader = run_leader(&mut session, 1);
            let listed = (up_only(vec![up_channel(1)]), Some(BLOCK));
            step_answered(&mut session, start, run_edge(), Ok(listed));
            leader
        };
        assert!(
            session
                .attached_for(1, leader, 1, Ok(up_only(vec![up_channel(1)])))
                .is_ok()
        );
        assert_eq!(polled_channels(&mut session, start), [1]);
        let before = just_before(start + RTT_REATTACH_INTERVAL);
        assert_eq!(polled_channels(&mut session, before), [1], "{client_exact}");
        retry_at(&mut session, start + RTT_REATTACH_INTERVAL, BLOCK);
    }
}

// An answer from a rebuilt worker or at another block is a new handle
#[test]
fn an_answer_from_another_worker_or_block_is_a_new_handle() {
    let start = Instant::now();
    let exact = RttScan::Exact { address: BLOCK };
    for (generation, address) in [(2, BLOCK), (1, NEW_BLOCK)] {
        let mut session = held_at_block(&[0, 1], &[0], start);
        let epoch = session.epoch;
        let answer = answered(exact, 0, address, &[0, 1]);
        let _ = session.applied(generation, &answer, start, RAM);
        assert_eq!(session.epoch, epoch + 1, "{generation} {address:#x}");
    }
}

// A short handle ended by a reset, flash or rebuild attaches at once
#[test]
fn a_short_handle_dropped_before_its_retry_attaches_again_at_once() {
    let start = Instant::now();
    let half = start + RTT_REATTACH_INTERVAL / 2;
    let mut session = held_at_block(&[0, 1], &[0], start);
    session.drop_handle();
    assert!(poll_attach(&mut session, half).is_some());
    let mut session = held_at_block(&[0, 1], &[0], start);
    let rebuilt = session.plan(2, half, RAM);
    assert!(
        matches!(rebuilt, Some(RttDrainPlan::Attach { .. })),
        "a rebuilt worker waited the old handle's retry: {rebuilt:?}"
    );
}

// A due retry in a back-to-back run ends the run as a poll answer does
#[test]
fn a_due_retry_in_a_back_to_back_run_ends_the_run() {
    let start = Instant::now();
    let mut session = held_at_block(&[0, 1], &[0], start);
    let later = start + RTT_REATTACH_INTERVAL;
    let full = RttDrained::Polled {
        drained: RTT_DRAIN_BYTES_PER_TICK as u64,
        dropped: 0,
        error: None,
    };
    let _ = session.applied(1, &full, later, RAM);
    assert!(session.in_run());
    retry_answered(&mut session, later, &[0, 1]);
    assert!(!session.in_run());
    assert_eq!(polled_channels(&mut session, later), [0, 1]);
}

// Scan at a reported clock ends at its scaled edge (16 steps, 10 kHz)
#[test]
fn a_scan_at_a_reported_clock_ends_at_its_scaled_budget_edge() {
    const SCAN_BYTES: u64 = 16 * RTT_SCAN_STEP_BYTES;
    const SCAN_KHZ: u32 = 10;
    let mut session = ram_subscribe();
    let start = Instant::now();
    let budget = HubBounds::rtt_scan_budget_at(Some(SCAN_KHZ), SCAN_BYTES);
    assert!(budget > HubBounds::rtt_scan_budget(), "{budget:?}");
    assert_eq!(session.scan_edge(1, start, budget), start + budget);
}
