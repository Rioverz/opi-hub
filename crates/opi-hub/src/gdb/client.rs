//! One GDB client (enter, halt and describe core, answer until it ends)

use std::time::Duration;

use opi_protocol::{OwnerKind, RpcError};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinError;

use super::errno::EINVAL;
use super::is_open;
use super::packet::{Framer, Malformed, Packet, Received, error_text_packet};
use super::stub::{After, Answer, Stub, StubError, console_packet, error_packet, resumes};
use super::target::{HubTarget, Link};
use crate::sessions::{ControlHolder, GdbEntry};
use crate::{ConnectionCredential, CoreExecution, RpcState, SessionId};

const READ_CHUNK_BYTES: usize = 1024;
const ACK: &[u8] = b"+";
const NAK: &[u8] = b"-";
// Packet body bytes named in a log line
const LOGGED_BODY_BYTES: usize = 16;
// Stop cause text in the GDB stop notice (after its prefix)
const STOP_NOTICE_TEXT_BYTES: usize = 200;
// Console text once a locked up core is halted
const LOCKED_UP_NOTICE: &str = "core locked up; halted\n";

// Bounded reply write result
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Written {
    /// Every byte taken
    Sent,
    /// Client closed or write failed
    Gone,
    /// Client took no byte for whole stall bound
    Stalled,
}

// Write with stall bound per write call, any byte taken restarts it
// Timed-out write wrote nothing (tokio write is cancellation safe)
pub(super) async fn write_bounded<W: AsyncWrite + Unpin>(
    stream: &mut W,
    mut bytes: &[u8],
    stall: Duration,
) -> Written {
    while !bytes.is_empty() {
        match tokio::time::timeout(stall, stream.write(bytes)).await {
            Ok(Ok(0) | Err(_)) => return Written::Gone,
            Ok(Ok(taken)) => bytes = &bytes[taken..],
            Err(_) => return Written::Stalled,
        }
    }
    Written::Sent
}

// Client wait wake reason
enum Wait {
    Received(Received),
    Event,
    /// Bad unit dropped from the framer (`-` owed when nak)
    Dropped {
        nak: bool,
        bytes: usize,
    },
}

// What the client does with a unit the framer refused
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OnMalformed {
    /// Drop it and answer `-` (the client resends)
    Nak,
    /// Drop it with no reply
    Drop,
    /// End the client
    Close,
}

// Before entry any bad unit closes, to keep non-GDB clients out
pub(super) fn on_malformed(entered: bool, found: Malformed) -> OnMalformed {
    if !entered {
        return OnMalformed::Close;
    }
    match found {
        Malformed::BadChecksum => OnMalformed::Nak,
        Malformed::NotAPacket => OnMalformed::Drop,
        Malformed::TooLong => OnMalformed::Close,
    }
}

// What the client holds while one packet is answered
pub(super) struct Owed {
    /// Packet being answered
    pub(super) packet: Packet,
    /// False once client sent another packet (gave up on this reply)
    pub(super) wanted: bool,
    /// Next packet to answer (already acked)
    pub(super) queued: Option<Packet>,
    /// Ctrl-C came while answering
    pub(super) interrupted: bool,
    /// Packet resumes the core (client waits for stop reply with no limit)
    pub(super) resume: bool,
    /// Packets owed an error reply after the stop reply
    pub(super) while_running: usize,
}

// What a unit heard while a packet is answered means
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Heard {
    /// Same bytes as latest owed packet (not run again)
    Resend,
    /// New packet waits its turn (an older queued one is not run)
    Queued {
        dropped: Option<Packet>,
    },
    /// New packet during a resume (error reply after stop reply)
    WhileRunning,
    Interrupt,
}

impl Owed {
    pub(super) fn new(packet: Packet) -> Self {
        let resume = resumes(packet.body());
        Self {
            packet,
            wanted: true,
            queued: None,
            interrupted: false,
            resume,
            while_running: 0,
        }
    }

    // Client sends another packet only after giving up on owed reply
    // Resume has no reply limit, so any other packet is while running
    pub(super) fn hear(&mut self, received: Received) -> Heard {
        let heard = match received {
            Received::Packet(heard) => heard,
            Received::Interrupt => {
                self.interrupted = true;
                return Heard::Interrupt;
            }
        };
        if self.resume {
            if heard == self.packet {
                return Heard::Resend;
            }
            self.while_running += 1;
            return Heard::WhileRunning;
        }
        if self.queued.as_ref() == Some(&heard) {
            return Heard::Resend;
        }
        if heard == self.packet {
            if self.queued.is_none() {
                return Heard::Resend;
            }
            // Gave up on queued packet and repeated the first
            self.wanted = true;
            return Heard::Queued {
                dropped: self.queued.take(),
            };
        }
        self.wanted = false;
        Heard::Queued {
            dropped: self.queued.replace(heard),
        }
    }
}

// How client session time ended
enum End {
    /// Clean `D` (core resumed)
    Detached,
    /// Anything else (core left as is)
    Gone,
}

pub(super) async fn serve(state: RpcState, session: SessionId, door: u64, stream: TcpStream) {
    let closed = state.event_signal();
    let mut client = Client {
        state,
        session,
        door,
        credential: ConnectionCredential::issue(),
        stream,
        framer: Framer::default(),
        closed,
        entered: false,
    };
    // Close without lease change before first valid packet
    // Junk, bad checksum, bare Ctrl-C or silence past first-packet bound
    let bound = client.state.gdb.first_packet;
    let first = match tokio::time::timeout(bound, client.next()).await {
        Ok(Some(Received::Packet(first))) => first,
        Ok(Some(Received::Interrupt) | None) => return,
        Err(_) => {
            client.log(&format!(
                "no packet came within {} ms; the connection is closed",
                bound.as_millis()
            ));
            return;
        }
    };
    // opi-hub lock covers entry decision only (refusal written after)
    let entry = client
        .state
        .with_hub(|hub| hub.enter_for_gdb(client.session, client.door, &client.credential));
    match entry {
        Ok(GdbEntry::Entered) => client.entered = true,
        Ok(GdbEntry::Held(holder)) => {
            client.refuse(&holder).await;
            return;
        }
        Err(error) => {
            client.log(&format!("the entry was refused: {error}"));
            return;
        }
    }
    // First packet acked once entry is granted (before halt and describe)
    let end = if client.send(ACK).await {
        client.attend(first).await
    } else {
        End::Gone
    };
    match end {
        End::Detached => client.resume().await,
        End::Gone => {}
    }
    let Client {
        state,
        credential,
        stream,
        ..
    } = client;
    drop(stream);
    // Release as WebSocket disconnect does, lease too if still held
    // Emits control_changed and target_recovered events
    let connection = credential.connection_id();
    // No job of its own is left (its answer task was awaited)
    let disconnected = state.with_hub(|hub| {
        let disconnected = hub.disconnect(connection);
        hub.connection_done(connection);
        disconnected
    });
    if let Err(error) = disconnected {
        crate::lifecycle::hub_log(&format!(
            "gdb: connection {}: a session missed its disconnect events: {error}",
            connection.value()
        ));
    }
}

struct Client {
    state: RpcState,
    session: SessionId,
    door: u64,
    credential: ConnectionCredential,
    stream: TcpStream,
    framer: Framer,
    // Wakes on every hub event (check client may go on)
    closed: watch::Receiver<u64>,
    // Client took session control
    // Before entry waits while door open, after while it holds control
    entered: bool,
}

impl Client {
    // Halt running core, get worker description, answer packets in order
    async fn attend(&mut self, first: Packet) -> End {
        let halted = matches!(self.execution(), Some(CoreExecution::Halted { .. }));
        if !halted && !self.halt().await {
            return End::Gone;
        }
        let link = Link {
            state: self.state.clone(),
            credential: self.credential.clone(),
            session: self.session,
        };
        // GDB knows none of the session's watchpoints, so all go first
        let removal = {
            let link = link.clone();
            tokio::task::spawn_blocking(move || link.remove_watchpoints()).await
        };
        match removal {
            Ok((removed, kept)) => {
                for (address, error) in kept {
                    self.log(&format!(
                        "could not remove the watchpoint at {address:#010x}: {}",
                        error.message
                    ));
                }
                if removed > 0 {
                    self.log(&format!(
                        "a new GDB connection removed {removed} watchpoints"
                    ));
                }
            }
            Err(error) => self.log(&format!("the watchpoint removal did not finish: {error}")),
        }
        let described = {
            let link = link.clone();
            tokio::task::spawn_blocking(move || link.describe()).await
        };
        // Client stays without description (packets needing it get an error)
        let description = match described {
            Ok(Ok(description)) => Some(description),
            Ok(Err(error)) => {
                self.log(&format!(
                    "the describe failed: {} {}",
                    error.code, error.message
                ));
                None
            }
            Err(error) => {
                self.log(&format!("the describe did not finish: {error}"));
                None
            }
        };
        let mut stub = match Stub::new(HubTarget::new(link, description)) {
            Ok(stub) => stub,
            Err(error) => {
                self.log(&error.to_string());
                return End::Gone;
            }
        };
        let mut owed = Owed::new(first);
        loop {
            let (returned, answer) = match self.answer_in_step(stub, &mut owed).await {
                Ok(answered) => answered,
                Err(end) => return end,
            };
            stub = returned;
            let queued = match self.after_answer(&mut stub, owed, answer).await {
                Ok(queued) => queued,
                Err(end) => return end,
            };
            let packet = match queued {
                Some(packet) => packet,
                None => loop {
                    match self.receive().await {
                        Some(Received::Packet(packet)) => break packet,
                        // Core halted (nothing to interrupt)
                        Some(Received::Interrupt) => {}
                        None => return End::Gone,
                    }
                },
            };
            owed = Owed::new(packet);
        }
    }

    // Answer owed packet off async threads, reading client meanwhile
    // Gone client not read again, answer still awaited (none in flight)
    async fn answer_in_step(
        &mut self,
        mut stub: Stub,
        owed: &mut Owed,
    ) -> Result<(Stub, Answer), End> {
        let packet = owed.packet.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            let answered = stub.answer(&packet);
            (stub, answered)
        });
        let mut listening = true;
        let joined = loop {
            tokio::select! {
                joined = &mut task => break joined,
                // wait is cancel safe (frames stay in framer until taken)
                waited = self.wait(), if listening => match waited {
                    Some(Wait::Received(received)) => listening = self.take(owed, received).await,
                    Some(Wait::Event) => {}
                    Some(Wait::Dropped { nak, bytes }) => listening = self.dropped(nak, bytes).await,
                    None => listening = false,
                },
            }
        };
        // Cut-off resume waits on a stop reply, so send any hub stop notice
        // Other packets wait on their own reply and see only the close
        if owed.resume && (!listening || !matches!(joined, Ok((_, Ok(_))))) {
            self.stop_notice().await;
        }
        match joined {
            Ok((returned, Ok(answer))) if listening => Ok((returned, answer)),
            Ok((_, Ok(_))) => Err(End::Gone),
            Ok((_, Err(error))) => {
                self.log(&error.to_string());
                Err(End::Gone)
            }
            Err(error) => {
                self.log(&format!("a packet did not finish: {error}"));
                Err(End::Gone)
            }
        }
    }

    // Ack and hear one unit while a packet is answered (logged)
    //   return: false once client gone
    async fn take(&mut self, owed: &mut Owed, received: Received) -> bool {
        if matches!(received, Received::Packet(_)) && !self.send(ACK).await {
            return false;
        }
        let head = match &received {
            Received::Packet(packet) => logged(packet),
            Received::Interrupt => String::new(),
        };
        match owed.hear(received) {
            Heard::Resend => self.log(&format!(
                "a resent {head} was acknowledged and not run again"
            )),
            Heard::Queued {
                dropped: Some(dropped),
            } => self.log(&format!(
                "{} was not run; the client sent {head} after it",
                logged(&dropped)
            )),
            Heard::WhileRunning => self.running_packet(&head),
            Heard::Queued { dropped: None } | Heard::Interrupt => {}
        }
        true
    }

    // Send owed reply unless client gave up, then stop, detach or end
    //   return: queued packet, Err with end of client
    async fn after_answer(
        &mut self,
        stub: &mut Stub,
        owed: Owed,
        answer: Answer,
    ) -> Result<Option<Packet>, End> {
        let Answer { bytes, after } = answer;
        let later = owed.queued.as_ref().map(logged).unwrap_or_default();
        if !owed.wanted {
            self.log(&format!(
                "the reply to {} was not sent; the client sent {later} after it; the work was done",
                logged(&owed.packet)
            ));
        } else if !self.send(&bytes).await {
            return Err(End::Gone);
        }
        match after {
            // Resume answered without running (refused form)
            After::Stopped => {
                if !self.answer_late(owed.while_running).await {
                    return Err(End::Gone);
                }
            }
            After::Detached => return Err(End::Detached),
            // As any other end (lease goes, core not resumed)
            After::Killed => return Err(End::Gone),
            After::Resumed => {
                if owed.interrupted {
                    self.halt().await;
                }
                match self.stop(stub, &owed.packet, owed.while_running).await {
                    Ok(true) => {}
                    Ok(false) => return Err(End::Gone),
                    Err(error) => {
                        self.log(&error.to_string());
                        return Err(End::Gone);
                    }
                }
            }
        }
        Ok(owed.queued)
    }

    // Wait for halted core, send stop reply, then E16 per other packet
    // A core that locks up never halts itself, so it is halted here
    //   return: false once client gone or may not go on
    async fn stop(
        &mut self,
        stub: &mut Stub,
        resume: &Packet,
        mut owed_errors: usize,
    ) -> Result<bool, StubError> {
        let mut was_locked_up = false;
        loop {
            // Halt caused by hub stop is not the client stop reply
            if self.state.stop_notice().is_some() {
                self.stop_notice().await;
                return Ok(false);
            }
            // Halt seen here is a later status read (run ack marks running)
            let execution = self.execution();
            if let Some(CoreExecution::Halted { stop_reason }) = execution {
                let bytes = stub.report_stop(stop_reason)?;
                return Ok(self.send(&bytes).await && self.answer_late(owed_errors).await);
            }
            // One halt per lockup, Ctrl-C tries again after a failed one
            let locked_up = execution == Some(CoreExecution::LockedUp);
            let first = locked_up && !was_locked_up;
            was_locked_up = locked_up;
            if first && self.halt().await {
                if !self.send(&console_packet(LOCKED_UP_NOTICE)).await {
                    return Ok(false);
                }
                continue;
            }
            match self.wait().await {
                // Ctrl-C halts as debug.halt does
                Some(Wait::Received(Received::Interrupt)) => {
                    self.halt().await;
                }
                Some(Wait::Received(Received::Packet(packet))) => {
                    if !self.send(ACK).await {
                        return Ok(false);
                    }
                    if packet == *resume {
                        self.log(&format!(
                            "a resent {} was acknowledged and not run again",
                            logged(&packet)
                        ));
                    } else {
                        self.running_packet(&logged(&packet));
                        owed_errors += 1;
                    }
                }
                Some(Wait::Event) => {}
                Some(Wait::Dropped { nak, bytes }) => {
                    if !self.dropped(nak, bytes).await {
                        return Ok(false);
                    }
                }
                None => {
                    self.stop_notice().await;
                    return Ok(false);
                }
            }
        }
    }

    // Send opi-hub stop cause as console text before session ends
    // No W or X reply, the target did not exit
    async fn stop_notice(&mut self) {
        let Some(notice) = self.state.stop_notice() else {
            return;
        };
        let mut cause = notice.stop.to_string();
        cause.truncate(cause.floor_char_boundary(STOP_NOTICE_TEXT_BYTES));
        self.send(&console_packet(&format!("opi-hub stopping: {cause}\n")))
            .await;
    }

    fn running_packet(&self, head: &str) {
        self.log(&format!(
            "{head} came while the core runs; it is answered E16 after the stop reply"
        ));
    }

    // One E16 reply per packet that came while the core ran
    //   return: false once client gone
    async fn answer_late(&mut self, count: usize) -> bool {
        let reply = error_packet(EINVAL);
        for _ in 0..count {
            if !self.send(&reply).await {
                return false;
            }
        }
        true
    }

    // Tell refused client the holder, read its ack within bound, drop it
    // Nothing marked, nothing to release
    async fn refuse(&mut self, holder: &ControlHolder) {
        let text = refusal_text(holder, crate::unix_time_ms());
        if let Some(line) = refuse_on(&mut self.stream, &self.state.gdb, &text).await {
            self.log(&line);
        }
    }

    // Write one reply
    //   return: false once client gone or stalled (stall logged)
    async fn send(&mut self, bytes: &[u8]) -> bool {
        let stall = self.state.gdb.write_stall;
        match send_on(&mut self.stream, bytes, stall).await {
            Ok(()) => true,
            Err(stalled) => {
                if let Some(line) = stalled {
                    self.log(&line);
                }
                false
            }
        }
    }

    // Log a dropped unit then NAK when owed, outside the cancellable wait
    //   return: false once client gone or stalled
    async fn dropped(&mut self, nak: bool, bytes: usize) -> bool {
        if nak {
            self.log(&format!(
                "a packet with a bad checksum was dropped ({bytes} bytes) and answered -"
            ));
            self.send(NAK).await
        } else {
            self.log(&format!("{bytes} bytes outside a packet were dropped"));
            true
        }
    }

    // Next client unit, each packet acked
    //   return: None as for next
    async fn receive(&mut self) -> Option<Received> {
        let received = self.next().await?;
        if matches!(received, Received::Packet(_)) && !self.send(ACK).await {
            return None;
        }
        Some(received)
    }

    // Next client unit (a dropped bad unit answered and read past)
    //   return: None once gone, a unit that closes, or go_on false
    async fn next(&mut self) -> Option<Received> {
        loop {
            match self.wait().await? {
                Wait::Received(received) => return Some(received),
                Wait::Event => {}
                Wait::Dropped { nak, bytes } => {
                    if !self.dropped(nak, bytes).await {
                        return None;
                    }
                }
            }
        }
    }

    // Next client unit or any hub event (such as polled halt)
    //   return: None as for next
    async fn wait(&mut self) -> Option<Wait> {
        let mut chunk = [0u8; READ_CHUNK_BYTES];
        loop {
            match self.framer.next() {
                Ok(Some(received)) => return Some(Wait::Received(received)),
                Ok(None) => {}
                Err(found) => {
                    let nak = match on_malformed(self.entered, found) {
                        OnMalformed::Close => return None,
                        OnMalformed::Nak => true,
                        OnMalformed::Drop => false,
                    };
                    let bytes = self.framer.drop_unit(found);
                    return Some(Wait::Dropped { nak, bytes });
                }
            }
            tokio::select! {
                read = self.stream.read(&mut chunk) => match read {
                    Ok(0) | Err(_) => return None,
                    Ok(count) => self.framer.extend(&chunk[..count]),
                },
                changed = self.closed.changed() => {
                    if changed.is_err() || !self.go_on() {
                        return None;
                    }
                    return Some(Wait::Event);
                }
            }
        }
    }

    // Go on while door open before entry, while holding control after
    // Seize or loss ends entered client, door stays open if worker kept
    fn go_on(&self) -> bool {
        if !self.entered {
            return is_open(&self.state, self.session, self.door);
        }
        let connection = self.credential.connection_id();
        self.state
            .with_hub(|hub| hub.controls(self.session, connection))
    }

    // Core state of the session, none once it is gone
    fn execution(&self) -> Option<CoreExecution> {
        self.state.with_hub(|hub| {
            hub.snapshots()
                .iter()
                .find(|snapshot| snapshot.session_id == self.session)
                .map(|snapshot| snapshot.execution)
        })
    }

    // Halt core as debug.halt does (false and logged on failure)
    async fn halt(&self) -> bool {
        let (state, credential, session) =
            (self.state.clone(), self.credential.clone(), self.session);
        let halted =
            tokio::task::spawn_blocking(move || state.halt_for(&credential, session)).await;
        self.outcome("the halt", halted)
    }

    // Resume core as debug.run does (failure logged, next status shows core)
    async fn resume(&self) {
        let (state, credential, session) =
            (self.state.clone(), self.credential.clone(), self.session);
        let resumed =
            tokio::task::spawn_blocking(move || state.run_for(&credential, session)).await;
        self.outcome("the resume on detach", resumed);
    }

    // Client command succeeded (failure logged with code)
    fn outcome(&self, what: &str, done: Result<Result<(), RpcError>, JoinError>) -> bool {
        match done {
            Ok(Ok(())) => true,
            Ok(Err(error)) => {
                self.log(&format!("{what} failed: {} {}", error.code, error.message));
                false
            }
            Err(error) => {
                self.log(&format!("{what} did not finish: {error}"));
                false
            }
        }
    }

    fn log(&self, message: &str) {
        crate::lifecycle::hub_log(&format!(
            "gdb: session {} connection {}: {message}",
            self.session,
            self.credential.connection_id().value()
        ));
    }
}

// Write one reply within stall bound
//   return: Err with stall line to log, Err(None) once client gone
async fn send_on(
    stream: &mut TcpStream,
    bytes: &[u8],
    stall: Duration,
) -> Result<(), Option<String>> {
    match write_bounded(stream, bytes, stall).await {
        Written::Sent => Ok(()),
        Written::Gone => Err(None),
        Written::Stalled => Err(Some(format!(
            "a reply took no byte for {} ms; the client is ended",
            stall.as_millis()
        ))),
    }
}

// Ack and error packet then one bounded read for its ack
//   return: line to log (stall or no ack), None otherwise
pub(super) async fn refuse_on(
    stream: &mut TcpStream,
    limits: &super::Limits,
    text: &str,
) -> Option<String> {
    let mut reply = vec![b'+'];
    reply.extend(error_text_packet(text));
    if let Err(stalled) = send_on(stream, &reply, limits.write_stall).await {
        return stalled;
    }
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let bound = limits.refusal_ack;
    if tokio::time::timeout(bound, stream.read(&mut chunk))
        .await
        .is_err()
    {
        return Some(format!(
            "the refusal was not acknowledged within {} ms",
            bound.as_millis()
        ));
    }
    None
}

// Packet named in a log line (first body bytes, escaped)
fn logged(packet: &Packet) -> String {
    let body = packet.body();
    body[..body.len().min(LOGGED_BODY_BYTES)]
        .escape_ascii()
        .to_string()
}

// Refusal text (holder and hold time, or busy during one-shot write)
fn refusal_text(holder: &ControlHolder, now_ms: u64) -> String {
    let owner = &holder.owner;
    let name = owner
        .client_id
        .clone()
        .unwrap_or_else(|| format!("connection {}", owner.connection_id));
    if let Some(kind) = holder.one_shot {
        return format!("busy: {} by {name}, try again", kind.name());
    }
    let kind = match owner.kind {
        OwnerKind::Rpc => "rpc",
        OwnerKind::Gdb => "gdb",
    };
    let held = Duration::from_millis(now_ms.saturating_sub(holder.since_ms));
    format!("held by {name} ({kind}) for {} s", held.as_secs())
}
