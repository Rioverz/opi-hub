//! RTT drain state per session (handle, subscribers, drains)
//
// Ring lock is never held with opi-hub lock or across worker I/O

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::Instant;

use opi_protocol::{
    HubBounds, MAX_RTT_READ_BYTES, RamRegion, RttDownChannel, RttRange, RttScan, RttUpChannel,
};

use super::*;

mod lead;
mod ring;
mod scan;
pub(crate) use lead::subscribe_rtt;
pub(crate) use ring::{RttFeed, RttRing, RttWindow, incomplete_tail};
use scan::{RttPass, scan_list};

/// Bytes one tick drains across channels
///
/// One tick drains within 20 ms on a slow CMSIS-DAP probe
/// 5 KB/s per session at 100 ms tick, full drain reruns at once
/// Faster writer loses bytes, or stalls in block mode
pub const RTT_DRAIN_BYTES_PER_TICK: usize = 512;
/// Bytes one channel ring keeps (twice the largest read)
///
/// A full read is answered with one more read of room left
/// So the push that fills a read evicts none of its bytes
/// This holds while less than one read lands between two wait checks
pub(crate) const RTT_RING_BYTES: usize = 2 * MAX_RTT_READ_BYTES;
/// Wait after failed attach (or short handle) before next try
pub(crate) const RTT_REATTACH_INTERVAL: Duration = Duration::from_secs(1);
/// Shortest time between two summary log lines of one session
pub(crate) const RTT_LOG_SUMMARY_INTERVAL: Duration = Duration::from_secs(1);

/// What a drain sends (built under opi-hub lock, run outside it)
#[derive(Debug)]
pub(crate) enum RttDrainPlan {
    /// Attach (a scan step answers to its pass id)
    Attach { scan: RttScan, pass: u64 },
    /// Tick drain (each subscribed channel once, the first one moves on)
    Poll {
        epoch: u64,
        feeds: Vec<(u32, Arc<RttFeed>)>,
    },
    /// Catch-up drain (one poll per command)
    One {
        epoch: u64,
        channel: u32,
        feed: Arc<RttFeed>,
    },
}

/// Drain outcome (applied under opi-hub lock)
#[derive(Debug)]
pub(crate) enum RttDrained {
    Attached {
        scan: RttScan,
        pass: u64,
        result: RttAttachResult,
    },
    Polled {
        drained: u64,
        dropped: u64,
        error: Option<WorkerError>,
    },
}

/// Session RTT log line (never target bytes)
///
/// `ScanCut`: the scan budget ended a pass that found a block
/// Halted line: no block address is left to try while halted
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RttLogLine {
    Subscribed { connection: u64, channel: u32 },
    Unsubscribed { connection: u64, channel: u32 },
    Summary { drained: u64, dropped: u64 },
    ScanCut { bytes_left: u64 },
    HaltedNoBlock { tried: Vec<u64>, hint: &'static str },
}

// Halted line hint (the line lists the addresses tried)
const HALTED_NO_BLOCK: &str = "RTT waits until the core runs: reset or flash through the hub";

/// Halted tries, off while an old header may stay or after a lost try
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum HaltedTries {
    #[default]
    On,
    Off,
}

/// Channels one attach found
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RttChannels {
    pub(crate) up: Vec<RttUpChannel>,
    pub(crate) down: Vec<RttDownChannel>,
}

/// Answer of a subscribe attach run (sent to each joined subscriber)
pub(crate) type RttRunAnswer = Result<RttChannels, WorkerError>;

/// Worker answer to one attach (channels and the block address)
pub(crate) type RttAttachResult = Result<(RttChannels, Option<u64>), WorkerError>;

/// Subscribe outcome (handle lists channel, attach first, or join)
#[derive(Debug)]
pub(crate) enum RttSubscribe {
    Ready(opi_protocol::RttSubscribed),
    Attach,
    /// Another subscriber runs the first attach (its answer comes here)
    Join {
        generation: u64,
        answer: mpsc::Receiver<RttRunAnswer>,
    },
}

/// Exact tries in one attach run
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RttExact {
    #[default]
    Unstarted,
    Trying {
        since: Instant,
    },
    Done,
}

/// Subscribe attach run (its leader tries, later subscribers join)
#[derive(Debug)]
struct RttAttachRun {
    leader: (u32, ConnectionId),
    /// Joined subscribers, each sent the run answer once
    joined: Vec<mpsc::Sender<RttRunAnswer>>,
    /// Final attach past the scan edge takes the next slot turn
    final_turn: bool,
    /// End of the final turn wait (one longest exchange from its start)
    final_by: Option<Instant>,
}

/// Attach to send now, wait until an instant, or answer with none
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RttNextAttach {
    Send(RttScan),
    Wait(Instant),
    /// Scan pass ended (block found, none, more than one or an error)
    Answer(RttRunAnswer),
}

/// Next try of a subscribe run, its scan pass and worker generation
#[derive(Debug)]
pub(crate) struct RttTry {
    pub(crate) next: RttNextAttach,
    pub(crate) pass: u64,
    pub(crate) generation: u64,
    /// Before the scan budget edge (a busy slot is waited out)
    pub(crate) before_edge: bool,
}

/// What a subscribe run does after an attach answer
#[derive(Debug)]
pub(crate) enum RttAnswered {
    Again,
    Answer(RttRunAnswer),
}

#[derive(Debug)]
struct RttHandle {
    generation: u64,
    channels: RttChannels,
    /// Control block address (None when unknown)
    block: Option<u64>,
}

#[derive(Debug, Default)]
struct RttLogCounts {
    drained: u64,
    dropped: u64,
    last: Option<Instant>,
}

/// Whether the text written before a halt was all read
#[derive(Debug, Default)]
struct HaltText {
    /// Event of the halt the core stands at (None once it may have run)
    halt: Option<u64>,
    /// All text on the subscribed channels was read since that halt
    read: bool,
    /// Last planned tick drain polls every channel subscribed now
    drain_covers: bool,
}

/// RTT state of one session (opi-hub lock)
#[derive(Debug, Default)]
pub(crate) struct RttSession {
    /// Block of first subscriber (kept while anyone subscribes)
    block: Option<RttScan>,
    handle: Option<RttHandle>,
    epoch: u64,
    retry_at: Option<Instant>,
    pub(super) drain_due: bool,
    /// Generation whose waited halt skipped catch-up (lost if handle ends)
    pub(super) catch_up_owed: Option<u64>,
    /// Drain run on, from a full drain or a halt (next runs at once)
    run: bool,
    /// Tick or back-to-back drain ran since the last tick
    pub(super) drain_finished: bool,
    /// First channel of the last tick drain (next one starts after it)
    last_first: Option<u32>,
    /// Channel of last one-poll drain (next one rotates)
    last_one: Option<u32>,
    subscribers: BTreeMap<u32, HashSet<ConnectionId>>,
    /// First attach not answered yet (true when it made the ring)
    attaching: HashMap<(u32, ConnectionId), bool>,
    feeds: BTreeMap<u32, Arc<RttFeed>>,
    log: RttLogCounts,
    /// RTT block of the last ELF flashed (kept across rebuilds)
    elf_block: Option<u64>,
    exact: RttExact,
    attach_run: Option<RttAttachRun>,
    /// Stepped scan of the RAM regions or a client range
    pass: RttPass,
    /// Scan budget start of a subscribe run and its generation
    scan_since: Option<(u64, Instant)>,
    /// Block address of the last handle (kept over reset and flash)
    last_block: Option<u64>,
    /// Halted tries sent since the core last ran (kept over a rebuild)
    halt_tries: usize,
    /// Address of a halted try not yet answered (a loss keeps it)
    halted_try: Option<u64>,
    /// Handle epoch of the last halted no-block log line
    no_block_epoch: Option<u64>,
    /// Off until a finished program, a hub reset or a find
    halted_gate: HaltedTries,
    halt_text: HaltText,
}

impl RttSession {
    fn channels(&self, generation: u64) -> Option<&RttChannels> {
        self.handle
            .as_ref()
            .filter(|handle| handle.generation == generation)
            .map(|handle| &handle.channels)
    }

    // Block address this generation's handle found (None: none yet)
    fn found_block(&self, generation: u64) -> Option<u64> {
        self.handle
            .as_ref()
            .filter(|handle| handle.generation == generation)
            .and_then(|handle| handle.block)
    }

    fn lists(&self, generation: u64, channel: u32) -> bool {
        self.channels(generation)
            .is_some_and(|channels| has_channel(&channels.up, channel))
    }

    pub(super) fn attached(&self, generation: u64) -> bool {
        self.channels(generation).is_some()
    }

    /// Halt that waited on this generation still owes its catch-up
    pub(super) fn owes_catch_up(&self, generation: u64) -> bool {
        self.catch_up_owed == Some(generation)
    }

    pub(super) fn subscribed(&self) -> bool {
        !self.subscribers.is_empty()
    }

    /// Subscriptions held (one per channel and connection)
    pub(super) fn subscriptions(&self) -> usize {
        self.subscribers.values().map(HashSet::len).sum()
    }

    /// Drain run on, from a full drain or a halt (more may wait)
    pub(super) fn in_run(&self) -> bool {
        self.run
    }

    /// Next drain runs at once (a halted core keeps its backlog)
    pub(super) fn start_run(&mut self) {
        self.run = true;
    }

    /// Next drain waits for the tick
    pub(super) fn end_run(&mut self) {
        self.run = false;
    }

    /// Core ran (a halted core may hold a block and new text again)
    pub(super) fn core_ran(&mut self) {
        self.halt_tries = 0;
        self.forget_halt();
    }

    /// Core halted: a drain run reads the text written before
    ///
    ///   event: number of the event that told clients of the halt
    pub(super) fn halted(&mut self, event: u64) {
        self.halt_tries = 0;
        self.record_halt(event);
    }

    /// Another event told of the halt the core stands at
    ///
    /// A halt with no event before it (an attach, a step) is recorded now
    pub(super) fn halt_told_again(&mut self, event: u64) {
        if self.halt_text.halt.is_some() {
            self.halt_text.halt = Some(event);
        } else {
            self.record_halt(event);
        }
    }

    // Drains before this event do not count for the halt
    fn record_halt(&mut self, event: u64) {
        self.forget_halt();
        self.halt_text.halt = Some(event);
        self.start_run();
    }

    /// No halt known (its text counts as not read)
    pub(super) fn forget_halt(&mut self) {
        self.halt_text.halt = None;
        self.halt_text.read = false;
    }

    /// Halt whose text on the subscribed channels was all read
    pub(super) fn read_halt(&self) -> Option<u64> {
        self.halt_text.halt.filter(|_| self.halt_text.read)
    }

    /// Tick or back-to-back drain ended on the halted core
    ///
    /// Bytes left in the budget prove that every channel it polled was empty
    pub(super) fn drained_at_halt(&mut self, drained: &RttDrained) {
        let emptied = matches!(
            drained,
            RttDrained::Polled { drained, error: None, .. }
                if *drained < RTT_DRAIN_BYTES_PER_TICK as u64
        );
        if emptied && self.halt_text.drain_covers {
            self.halt_text.read = true;
        }
    }

    // Channels or handle changed: the drains so far do not cover them
    fn uncover(&mut self) {
        self.halt_text.read = false;
        self.halt_text.drain_covers = false;
    }

    /// New worker: old header may stay, a halted try may have lost it
    pub(super) fn rebuilt(&mut self) {
        self.last_block = None;
        if self.halted_try.take().is_some() {
            self.halted_gate = HaltedTries::Off;
        }
    }

    /// Flash ended: only a finished program cleared the old header
    pub(super) fn flash_header(&mut self, cleared: bool) {
        self.halted_gate = if cleared {
            HaltedTries::On
        } else {
            HaltedTries::Off
        };
    }

    /// Halted tick still has a try or the log line to send
    pub(super) fn halted_due(&self) -> bool {
        self.halt_tries <= self.halted_blocks().len() || self.no_block_epoch != Some(self.epoch)
    }

    /// Halted tries can run (subscriber, no attach run, no handle)
    pub(super) fn halted_tries_open(&self, generation: u64) -> bool {
        self.halted_tries_free() && !self.attached(generation)
    }

    // Someone subscribes and no attach run holds the block
    fn halted_tries_free(&self) -> bool {
        self.subscribed() && self.attach_run.is_none()
    }

    /// No halted try sent since this halt and a block known
    pub(super) fn first_halted_try_owed(&self) -> bool {
        self.halt_tries == 0 && !self.halted_blocks().is_empty()
    }

    // Client exact alone, else the ELF block then last found
    fn halted_blocks(&self) -> Vec<u64> {
        let found = self.last_block.filter(|last| self.elf_block != Some(*last));
        match (self.halted_gate, self.block) {
            (HaltedTries::Off, _) => Vec::new(),
            (_, Some(RttScan::Exact { address })) => vec![address],
            (_, Some(RttScan::Range(_))) => self.last_block.into_iter().collect(),
            _ => [self.elf_block, found].into_iter().flatten().collect(),
        }
    }

    /// Next halted try, once per known block until a run, then a log line
    pub(super) fn plan_halted(
        &mut self,
        generation: u64,
    ) -> (Option<RttDrainPlan>, Option<RttLogLine>) {
        if !self.halted_tries_free() {
            return (None, None);
        }
        let known = self.halted_blocks();
        let tries = self.halt_tries;
        self.halt_tries = tries.saturating_add(1);
        let Some(&address) = known.get(tries) else {
            let first = self.no_block_epoch.replace(self.epoch) != Some(self.epoch);
            let line = first.then_some(RttLogLine::HaltedNoBlock {
                tried: known,
                hint: HALTED_NO_BLOCK,
            });
            return (None, line);
        };
        self.halted_try = Some(address);
        let scan = RttScan::Exact { address };
        let pass = self.pass_for(generation);
        (Some(RttDrainPlan::Attach { scan, pass }), None)
    }

    pub(super) fn is_subscriber(&self, channel: u32, connection: ConnectionId) -> bool {
        self.subscribers
            .get(&channel)
            .is_some_and(|connections| connections.contains(&connection))
    }

    pub(super) fn feed(&self, channel: u32) -> Option<Arc<RttFeed>> {
        self.feeds.get(&channel).cloned()
    }

    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Drop a subscription whose attach never answered
    ///
    /// Leader leaving drops its run (joiners lead on)
    /// Exact tries keep their start
    pub(super) fn abandon(&mut self, connection: ConnectionId, channel: u32) {
        // Disconnect may have removed it already (block still set)
        let made_ring = self.attaching.remove(&(channel, connection));
        if self.leads(channel, connection) {
            // A joiner leads on inside the same scan budget
            if self
                .attach_run
                .as_ref()
                .is_some_and(|run| run.joined.is_empty())
            {
                self.scan_since = None;
            }
            self.attach_run = None;
        }
        self.forget(channel, made_ring == Some(true));
    }

    /// Hold or free the next slot turn for the final attach of a run
    ///
    /// First hold sets its end `by`, later holds keep it
    pub(super) fn set_final_turn(&mut self, held: bool, by: Instant) {
        if let Some(run) = &mut self.attach_run {
            run.final_turn = held;
            if held {
                run.final_by.get_or_insert(by);
            }
        }
    }

    pub(super) fn final_turn(&self, now: Instant) -> bool {
        self.attach_run
            .as_ref()
            .is_some_and(|run| run.final_turn && run.final_by.is_some_and(|by| now < by))
    }

    pub(super) fn is_attaching(&self, channel: u32, connection: ConnectionId) -> bool {
        self.attaching.contains_key(&(channel, connection))
    }

    fn leads(&self, channel: u32, connection: ConnectionId) -> bool {
        self.attach_run
            .as_ref()
            .is_some_and(|run| run.leader == (channel, connection))
    }

    /// Hold the ELF RTT block a flash command left (none clears it)
    pub(super) fn flashed(&mut self, block: Option<u64>) {
        self.elf_block = block;
        self.exact = RttExact::Unstarted;
    }

    /// Next attach of this session (pure, nothing changes)
    ///
    /// Held ELF block alone: exact tries until exact wait, then RAM scan
    /// Client exact block tried until exact wait, client range stepped
    /// No step starts at or past `edge` (the subscribe scan budget)
    pub(crate) fn next_attach(
        &self,
        now: Instant,
        regions: &[RamRegion],
        edge: Option<Instant>,
    ) -> RttNextAttach {
        self.next_attach_after(now, self.retry_at.filter(|at| now < *at), regions, edge)
    }

    /// First try of a subscribe run (sent at once, no retry wait)
    pub(crate) fn first_attach(
        &self,
        now: Instant,
        regions: &[RamRegion],
        edge: Option<Instant>,
    ) -> RttNextAttach {
        self.next_attach_after(now, None, regions, edge)
    }

    // Next attach once a retry wait (if any) has passed
    fn next_attach_after(
        &self,
        now: Instant,
        retry: Option<Instant>,
        regions: &[RamRegion],
        edge: Option<Instant>,
    ) -> RttNextAttach {
        if let Some(RttScan::Exact { address }) = self.block {
            return retry.map_or(
                RttNextAttach::Send(RttScan::Exact { address }),
                RttNextAttach::Wait,
            );
        }
        // ELF address is a first try and a miss falls back to the scan
        let elf = self.elf_block.filter(|_| self.elf_try());
        if let (Some(elf), RttExact::Unstarted | RttExact::Trying { .. }) = (elf, self.exact) {
            let exact = RttNextAttach::Send(RttScan::Exact { address: elf });
            let RttExact::Trying { since } = self.exact else {
                return retry.map_or(exact, RttNextAttach::Wait);
            };
            let exact_edge = since + HubBounds::rtt_exact_wait();
            if now < exact_edge {
                return retry.map_or(exact, |at| RttNextAttach::Wait(at.min(exact_edge)));
            }
        }
        // A subscribe sends its steps back to back, the poll waits a retry
        if edge.is_none()
            && let Some(at) = retry
        {
            return RttNextAttach::Wait(at);
        }
        self.pass.next(&scan_list(self.block, regions), now, edge)
    }

    /// Mark the attach about to be sent (exact tries, scan cursor)
    pub(super) fn attach_sent(&mut self, scan: RttScan, now: Instant, regions: &[RamRegion]) {
        match (scan, self.exact) {
            (RttScan::Exact { .. }, RttExact::Unstarted)
                if self.elf_try() || self.client_exact() =>
            {
                self.exact = RttExact::Trying { since: now };
            }
            (RttScan::Ram | RttScan::Range(_), RttExact::Trying { .. }) => {
                self.exact = RttExact::Done;
            }
            // Client range, a later exact try, or no exact phase
            (
                RttScan::Exact { .. },
                RttExact::Unstarted | RttExact::Trying { .. } | RttExact::Done,
            )
            | (RttScan::Ram | RttScan::Range(_), RttExact::Unstarted | RttExact::Done) => {}
        }
        if let RttScan::Range(step) = scan {
            self.pass.sent(&scan_list(self.block, regions), step);
        }
    }

    /// Undo `attach_sent` for a step that was never sent
    pub(super) fn step_unsent(&mut self, scan: RttScan, pass: u64) {
        if let RttScan::Range(step) = scan
            && pass == self.pass.id
        {
            self.pass.unsent(step);
        }
    }

    /// Budget edge of the subscribe scan (its start set at the first ask)
    ///
    /// Kept across a pass restart, new on another worker generation
    pub(super) fn scan_edge(&mut self, generation: u64, now: Instant, budget: Duration) -> Instant {
        let since = match self.scan_since {
            Some((at_generation, since)) if at_generation == generation => since,
            Some(_) | None => {
                self.scan_since = Some((generation, now));
                now
            }
        };
        since + budget
    }

    /// Cut the scan pass at the budget edge once a block is found
    ///
    /// The rest counts as RAM with no block (logged once, pass done)
    pub(super) fn scan_cut(
        &mut self,
        now: Instant,
        regions: &[RamRegion],
        edge: Instant,
    ) -> Option<RttLogLine> {
        self.pass
            .cut(&scan_list(self.block, regions), now, edge)
            .map(|bytes_left| RttLogLine::ScanCut { bytes_left })
    }

    /// Scan pass of this generation (another generation starts over)
    ///
    ///   return: pass id a step answer names
    pub(super) fn pass_for(&mut self, generation: u64) -> u64 {
        self.pass.sync(generation);
        self.pass.id
    }

    // One scan step answer, the same for a run and a poll
    fn step_answered(
        &mut self,
        step: RttRange,
        pass: u64,
        attached: RttAttachResult,
        regions: &[RamRegion],
    ) -> Result<(), WorkerError> {
        let list = scan_list(self.block, regions);
        self.pass.answered(step, pass, attached, &list)
    }

    /// Apply an attach answer of a subscribe run
    ///
    /// Exact misses in the wait and steps go on (the rest answers)
    pub(super) fn attach_answered(
        &mut self,
        scan: RttScan,
        pass: u64,
        attached: RttAttachResult,
        regions: &[RamRegion],
        now: Instant,
    ) -> RttAnswered {
        match scan {
            RttScan::Range(step) => match self.step_answered(step, pass, attached, regions) {
                Ok(()) => RttAnswered::Again,
                Err(error) => RttAnswered::Answer(Err(error)),
            },
            RttScan::Exact { .. } if is_not_found(&attached) && self.exact_missed(now) => {
                RttAnswered::Again
            }
            RttScan::Exact { .. } | RttScan::Ram => {
                RttAnswered::Answer(attached.map(|(channels, _)| channels))
            }
        }
    }

    /// Exact try missed
    ///
    /// A client block stops at the exact wait (its next run starts over)
    ///
    ///   return: true to try again after the interval
    pub(super) fn exact_missed(&mut self, now: Instant) -> bool {
        let RttExact::Trying { since } = self.exact else {
            return false;
        };
        if self.client_exact() && now >= since + HubBounds::rtt_exact_wait() {
            self.exact = RttExact::Unstarted;
            return false;
        }
        self.retry_at = Some(now + RTT_REATTACH_INTERVAL);
        true
    }

    /// The client named an exact block
    fn client_exact(&self) -> bool {
        matches!(self.block, Some(RttScan::Exact { .. }))
    }

    // No client block and an ELF block held
    fn elf_try(&self) -> bool {
        self.block.is_none_or(|block| block == RttScan::Ram) && self.elf_block.is_some()
    }

    /// Command ended the handle (a reset clears the last block header)
    pub(super) fn handle_ended(&mut self, command: &WorkerCommand) {
        self.drop_handle();
        if resets_core(command) {
            self.halted_gate = HaltedTries::On;
        }
    }

    /// A verify ran the flash algorithm, the handle ends
    ///
    /// It overwrote RAM without clearing the block header, so halted
    /// tries stay off until a fresh header
    pub(super) fn verify_ran(&mut self) {
        self.drop_handle();
        self.halted_gate = HaltedTries::Off;
    }

    /// Drop the handle (a scan pass starts over, nothing found kept)
    pub(super) fn drop_handle(&mut self) {
        if self.handle.take().is_some() {
            self.retry_at = None;
        }
        self.uncover();
        self.catch_up_owed = None;
        self.pass.clear();
    }

    /// End every feed (wakes waiting reads)
    pub(super) fn end(&self) {
        for feed in self.feeds.values() {
            feed.end();
        }
    }

    /// Record subscription and make ring (block refused when it differs)
    ///
    /// An exact joiner at the block the session's scan found joins; the
    /// session keeps its recorded scan
    pub(super) fn subscribe(
        &mut self,
        generation: u64,
        connection: ConnectionId,
        channel: u32,
        scan: RttScan,
    ) -> Result<RttSubscribe, SessionError> {
        match self.block {
            None => self.block = Some(scan),
            Some(held) if held == scan => {}
            Some(held) => {
                let found = self.found_block(generation);
                let at_found = matches!(scan, RttScan::Exact { address } if found == Some(address));
                if !at_found {
                    return Err(SessionError::RttBlockMismatch(RttBlockRefusal {
                        asked: scan,
                        held,
                        found,
                    }));
                }
            }
        }
        let made_ring = !self.feeds.contains_key(&channel);
        self.feeds
            .entry(channel)
            .or_insert_with(|| Arc::new(RttFeed::new()));
        if self.is_subscriber(channel, connection) {
            return Ok(RttSubscribe::Ready(
                self.subscribed_reply(generation, channel),
            ));
        }
        if !self.attached(generation) {
            // A joiner leading on is already here (ring flag kept)
            self.attaching
                .entry((channel, connection))
                .or_insert(made_ring);
            if let Some(run) = &mut self.attach_run {
                let (sender, answer) = mpsc::channel();
                run.joined.push(sender);
                return Ok(RttSubscribe::Join { generation, answer });
            }
            self.attach_run = Some(RttAttachRun {
                leader: (channel, connection),
                joined: Vec::new(),
                final_turn: false,
                final_by: None,
            });
            // The run owns the scan pass (a poll step answer is ignored)
            self.pass.clear();
            return Ok(RttSubscribe::Attach);
        }
        // A joiner back after its leader left drops its stale attaching key
        let made_ring = self
            .attaching
            .remove(&(channel, connection))
            .is_some_and(|made| made)
            || made_ring;
        if !self.lists(generation, channel) {
            self.forget(channel, made_ring);
            return Err(SessionError::RttChannelMissing);
        }
        self.add_subscriber(channel, connection);
        Ok(RttSubscribe::Ready(
            self.subscribed_reply(generation, channel),
        ))
    }

    // Subscribe reply (channels of handle, empty without one)
    fn subscribed_reply(&self, generation: u64, channel: u32) -> opi_protocol::RttSubscribed {
        let RttChannels { up, down } = self.channels(generation).cloned().unwrap_or_default();
        opi_protocol::RttSubscribed {
            channel,
            channels: up,
            down_channels: Some(down),
            epoch: self.epoch,
        }
    }

    fn add_subscriber(&mut self, channel: u32, connection: ConnectionId) {
        if self.subscribers.is_empty() {
            self.log.last = Some(Instant::now());
        }
        if !self.subscribers.contains_key(&channel) {
            self.uncover();
        }
        self.subscribers
            .entry(channel)
            .or_default()
            .insert(connection);
    }

    /// Apply first attach of a subscription
    ///
    /// Refusal or missing channel removes subscription and its new ring
    pub(super) fn attached_for(
        &mut self,
        generation: u64,
        connection: ConnectionId,
        channel: u32,
        result: RttRunAnswer,
    ) -> Result<opi_protocol::RttSubscribed, SessionError> {
        // Withdrawn on disconnect while attaching (dropped after reply)
        let made_ring = self.attaching.remove(&(channel, connection));
        let block = self.run_block();
        let waiting = made_ring.is_some();
        let made_ring = made_ring == Some(true);
        if self.leads(channel, connection)
            && let Some(run) = self.attach_run.take()
        {
            for joined in run.joined {
                let _ = joined.send(result.clone());
            }
            self.scan_since = None;
            self.pass.clear();
        }
        match result {
            // A joined subscriber finds the handle set (epoch rises once)
            Ok(channels) if !self.attached(generation) => {
                self.new_handle(generation, channels, block);
                self.retry_at = None;
                self.exact = RttExact::Unstarted;
            }
            Ok(_) => {}
            Err(error) => {
                self.forget(channel, made_ring);
                return Err(error.into());
            }
        }
        if !self.lists(generation, channel) {
            self.forget(channel, made_ring);
            return Err(SessionError::RttChannelMissing);
        }
        if waiting {
            self.add_subscriber(channel, connection);
        }
        let subscribed = self.subscribed_reply(generation, channel);
        if !waiting {
            self.forget(channel, false);
        }
        Ok(subscribed)
    }

    // Block address a subscribe run answered for (before its pass clears)
    fn run_block(&self) -> Option<u64> {
        match self.block {
            Some(RttScan::Exact { address }) => Some(address),
            None | Some(RttScan::Ram | RttScan::Range(_))
                if self.elf_try() && matches!(self.exact, RttExact::Trying { .. }) =>
            {
                self.elf_block
            }
            None | Some(RttScan::Ram | RttScan::Range(_)) => self.pass.found_block(),
        }
    }

    // Drop ring this subscribe made if unused and block nobody needs
    fn forget(&mut self, channel: u32, made_ring: bool) {
        let used = self.subscribers.contains_key(&channel)
            || self.attaching.keys().any(|(other, _)| *other == channel);
        if made_ring
            && !used
            && let Some(feed) = self.feeds.remove(&channel)
        {
            feed.end();
        }
        if self.subscribers.is_empty() && self.attaching.is_empty() {
            self.block = None;
            self.drop_handle();
            self.exact = RttExact::Unstarted;
            self.attach_run = None;
            self.scan_since = None;
        }
    }

    /// Remove one subscription
    ///
    ///   return: removed, and summary when it was the last subscriber
    pub(super) fn unsubscribe(
        &mut self,
        connection: ConnectionId,
        channel: u32,
    ) -> (bool, Option<RttLogLine>) {
        let removed = self
            .subscribers
            .get_mut(&channel)
            .is_some_and(|connections| connections.remove(&connection));
        if self
            .subscribers
            .get(&channel)
            .is_some_and(HashSet::is_empty)
        {
            self.subscribers.remove(&channel);
        }
        if !removed {
            // Attaching subscription drops the ring it made
            self.abandon(connection, channel);
            return (false, None);
        }
        self.attaching.remove(&(channel, connection));
        let last = self.subscribers.is_empty();
        if last {
            // No subscriber left ends the run
            self.run = false;
        }
        if last && self.attaching.is_empty() {
            self.block = None;
            self.drop_handle();
            self.exact = RttExact::Unstarted;
        }
        (removed, last.then(|| self.summary_now(Instant::now())))
    }

    /// Channels a connection subscribes to (and attaching ones)
    pub(super) fn channels_of(&self, connection: ConnectionId) -> Vec<u32> {
        let mut channels: Vec<u32> = self
            .subscribers
            .iter()
            .filter(|(_, connections)| connections.contains(&connection))
            .map(|(channel, _)| *channel)
            .chain(
                self.attaching
                    .keys()
                    .filter(|(_, other)| *other == connection)
                    .map(|(channel, _)| *channel),
            )
            .collect();
        channels.sort_unstable();
        channels.dedup();
        channels
    }

    /// Tick drain (None without subscriber or before retry)
    ///
    /// One scan step a tick, none while a subscribe run owns the pass
    /// A pass answer with a held handle attaches with no command
    pub(super) fn plan(
        &mut self,
        generation: u64,
        now: Instant,
        regions: &[RamRegion],
    ) -> Option<RttDrainPlan> {
        if self.subscribers.is_empty() {
            return None;
        }
        if !self.attached(generation) {
            if self.attach_run.is_some() {
                return None;
            }
            // Handle of an older worker ends here, with its retry wait
            if self.handle.is_some() {
                self.drop_handle();
            }
            let pass = self.pass_for(generation);
            match self.next_attach(now, regions, None) {
                RttNextAttach::Send(scan) => {
                    // Poll path starts exact tries at the first miss (applied)
                    if !matches!(scan, RttScan::Exact { .. }) {
                        self.attach_sent(scan, now, regions);
                    }
                    return Some(RttDrainPlan::Attach { scan, pass });
                }
                RttNextAttach::Wait(_) => return None,
                RttNextAttach::Answer(answer) => {
                    let found = answer.is_ok();
                    self.pass_answer(generation, now, answer);
                    if !found {
                        return None;
                    }
                }
            }
        }
        // Handle a subscribe run kept short waits one interval
        if self.retry_at.is_none() && self.misses_subscribed(generation) {
            self.retry_at = Some(now + RTT_REATTACH_INTERVAL);
        }
        // Attach again at the block while a subscribed channel is missing
        if let Some(address) = self.retry_block(generation, now) {
            return Some(RttDrainPlan::Attach {
                scan: RttScan::Exact { address },
                pass: self.pass.id,
            });
        }
        // A busy channel spends the budget, so each drain starts at the next
        let polled = self.polled_after(generation, self.last_first);
        self.last_first = polled.first().copied();
        let feeds: Vec<(u32, Arc<RttFeed>)> = polled
            .into_iter()
            .filter_map(|channel| Some((channel, self.feed(channel)?)))
            .collect();
        self.halt_text.drain_covers = !self.misses_subscribed(generation);
        (!feeds.is_empty()).then_some(RttDrainPlan::Poll {
            epoch: self.epoch,
            feeds,
        })
    }

    /// Catch-up drain of one channel after the last one (None without handle)
    pub(super) fn plan_one(&mut self, generation: u64) -> Option<RttDrainPlan> {
        if !self.attached(generation) {
            return None;
        }
        let channel = *self.polled_after(generation, self.last_one).first()?;
        self.last_one = Some(channel);
        Some(RttDrainPlan::One {
            epoch: self.epoch,
            channel,
            feed: self.feed(channel)?,
        })
    }

    // A subscribed channel the handle of this generation does not list
    fn misses_subscribed(&self, generation: u64) -> bool {
        self.subscribers
            .keys()
            .any(|channel| !self.lists(generation, *channel))
    }

    // Held block once the retry is due and a subscribed channel is missing
    fn retry_block(&self, generation: u64, now: Instant) -> Option<u64> {
        let due = self.retry_at.is_some_and(|at| now >= at);
        if !due || !self.misses_subscribed(generation) {
            return None;
        }
        self.handle.as_ref()?.block
    }

    // Subscribed channels the handle lists, the one after last first
    // Then in order and round (lowest first without last)
    fn polled_after(&self, generation: u64, last: Option<u32>) -> Vec<u32> {
        let mut polled: Vec<u32> = self
            .subscribers
            .keys()
            .copied()
            .filter(|channel| self.lists(generation, *channel))
            .collect();
        let next = polled
            .iter()
            .position(|channel| last.is_some_and(|last| *channel > last));
        polled.rotate_left(next.unwrap_or(0));
        polled
    }

    /// Apply a drain outcome
    ///
    ///   return: summary line when due
    pub(super) fn applied(
        &mut self,
        generation: u64,
        drained: &RttDrained,
        now: Instant,
        regions: &[RamRegion],
    ) -> Option<RttLogLine> {
        // A halted try answered (a loss keeps it for the rebuild)
        let halted = self.halted_try.is_some();
        if let RttDrained::Attached { result, .. } = drained
            && result.as_ref().err().and_then(command_loss).is_none()
        {
            self.halted_try = None;
        }
        match drained {
            RttDrained::Attached {
                scan: RttScan::Range(step),
                pass,
                result,
            } => {
                if self
                    .step_answered(*step, *pass, result.clone(), regions)
                    .is_err()
                {
                    self.retry_later(now);
                } else if self.attach_run.is_none() {
                    self.pass_ended(generation, now, regions);
                }
                self.run = false;
            }
            RttDrained::Attached {
                result: Ok((channels, block)),
                ..
            } => self.set_handle(generation, channels.clone(), *block, now),
            // A halted miss keeps the running scan and sets no wait
            RttDrained::Attached { result: Err(_), .. } if halted => {}
            RttDrained::Attached { result: Err(_), .. } => self.attach_missed(now),
            RttDrained::Polled {
                drained,
                dropped,
                error,
            } => {
                self.run = error.is_none() && *drained == RTT_DRAIN_BYTES_PER_TICK as u64;
                self.log.drained += drained;
                self.log.dropped += dropped;
                if let Some(error) = error {
                    self.refused(error);
                }
            }
        }
        let due = self
            .log
            .last
            .is_none_or(|last| now.duration_since(last) >= RTT_LOG_SUMMARY_INTERVAL);
        let counted = self.log.drained > 0 || self.log.dropped > 0;
        (self.subscribed() && due && counted).then(|| self.summary_now(now))
    }

    // A pass the last step ended answers in the same tick
    // One block held is the handle, none or more waits the retry
    fn pass_ended(&mut self, generation: u64, now: Instant, regions: &[RamRegion]) {
        match self.next_attach(now, regions, None) {
            RttNextAttach::Answer(answer) => self.pass_answer(generation, now, answer),
            RttNextAttach::Send(_) | RttNextAttach::Wait(_) => {}
        }
    }

    // Poll pass answer: a block is the handle, an error waits the retry
    fn pass_answer(&mut self, generation: u64, now: Instant, answer: RttRunAnswer) {
        match answer {
            Ok(channels) => {
                let block = self.pass.found_block();
                self.set_handle(generation, channels, block, now);
            }
            Err(_) => self.retry_later(now),
        }
    }

    // Poll attach waits the reattach interval with a fresh pass
    fn retry_later(&mut self, now: Instant) {
        self.retry_at = Some(now + RTT_REATTACH_INTERVAL);
        self.pass.clear();
    }

    // Attach answer sets the handle (none if no subscribed channel listed)
    fn set_handle(
        &mut self,
        generation: u64,
        channels: RttChannels,
        block: Option<u64>,
        now: Instant,
    ) {
        let listed = |channel: &u32| has_channel(&channels.up, *channel);
        if self.subscribed() && !self.subscribers.keys().any(listed) {
            self.attach_missed(now);
            return;
        }
        if self.keeps_handle(generation, &channels.up, block)
            && let Some(handle) = &mut self.handle
        {
            handle.channels = channels;
        } else {
            self.new_handle(generation, channels, block);
        }
        self.run = false;
        self.exact = RttExact::Unstarted;
        self.pass.clear();
        self.retry_at = self
            .misses_subscribed(generation)
            .then(|| now + RTT_REATTACH_INTERVAL);
    }

    // Handle in a new epoch
    fn new_handle(&mut self, generation: u64, channels: RttChannels, block: Option<u64>) {
        self.uncover();
        self.handle = Some(RttHandle {
            generation,
            channels,
            block,
        });
        if block.is_some() {
            self.last_block = block;
            self.halted_gate = HaltedTries::On;
        }
        self.epoch += 1;
    }

    // Same worker and block, and every channel the handle lists kept
    fn keeps_handle(&self, generation: u64, channels: &[RttUpChannel], block: Option<u64>) -> bool {
        let Some(handle) = &self.handle else {
            return false;
        };
        handle.generation == generation
            && handle.block == block
            && handle
                .channels
                .up
                .iter()
                .all(|held| has_channel(channels, held.number))
    }

    // Failed attach drops the handle, next try after the interval
    fn attach_missed(&mut self, now: Instant) {
        self.drop_handle();
        self.retry_later(now);
        self.run = false;
        if self.exact == RttExact::Unstarted && self.elf_try() {
            self.exact = RttExact::Trying { since: now };
        }
    }

    /// Drop handle on a refusal saying block is gone or garbage
    pub(super) fn refused(&mut self, error: &WorkerError) {
        if ends_handle(error) {
            self.drop_handle();
        }
    }

    // Summary of counts since last one (counts reset)
    fn summary_now(&mut self, now: Instant) -> RttLogLine {
        let line = RttLogLine::Summary {
            drained: self.log.drained,
            dropped: self.log.dropped,
        };
        self.log = RttLogCounts {
            last: Some(now),
            ..RttLogCounts::default()
        };
        line
    }
}

/// RAM regions of the attach facts (none before an attach)
pub(crate) fn ram_regions(facts: Option<&SessionFacts>) -> &[RamRegion] {
    facts.map_or(&[], |facts| facts.ram_regions.as_slice())
}

// Channel list holds this channel number
fn has_channel(channels: &[RttUpChannel], number: u32) -> bool {
    channels.iter().any(|up| up.number == number)
}

// Poll refusal after which handle is gone or garbage
fn ends_handle(error: &WorkerError) -> bool {
    matches!(error, WorkerError::Typed { code, .. } if ends_rtt_handle(*code))
}

#[cfg(test)]
mod tests;

/// Worker reply to one attach as channels and the block address
pub(crate) fn rtt_attach_reply(reply: Result<WorkerReply, WorkerError>) -> RttAttachResult {
    match reply {
        Ok(WorkerReply::RttAttached {
            up_channels,
            down_channels,
            control_block,
        }) => {
            let channels = RttChannels {
                up: up_channels,
                down: down_channels,
            };
            Ok((channels, control_block))
        }
        Ok(other) => Err(WorkerError::Malformed(format!(
            "rtt_attach: unexpected reply {other:?}"
        ))),
        Err(error) => Err(error),
    }
}

// Attach refused because no block was found there
fn is_not_found(attached: &RttAttachResult) -> bool {
    matches!(
        attached,
        Err(WorkerError::Typed {
            code: opi_protocol::WorkerErrorCode::RttNotFound,
            ..
        })
    )
}
