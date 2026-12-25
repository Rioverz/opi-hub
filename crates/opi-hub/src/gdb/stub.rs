//! gdbstub behind opi-hub packet filter (packet matrix, record section 7)

use std::borrow::Cow;
use std::convert::Infallible;
use std::fmt::Write as _;

use gdbstub::conn::Connection;
use gdbstub::stub::state_machine::GdbStubStateMachine;
use gdbstub::stub::{DisconnectReason, GdbStubBuilder, GdbStubBuilderError, GdbStubError};
use opi_protocol::StopReason;
use thiserror::Error;

use super::errno::EINVAL;
use super::packet::{MAX_PACKET_BYTES, Packet, body_checksum};
use super::target::{HubTarget, MonitorCommand};

const MONITOR_PREFIX: &[u8] = b"qRcmd,";
const VCONT_ACTIONS: &[u8] = b"vCont;";
// Bare qSupported (no feature list), which gdbstub cannot parse
const BARE_SUPPORTED: &[u8] = b"qSupported";
// Same request with the empty list spelt out (multiprocess off)
const NO_FEATURES: &[u8] = b"qSupported:multiprocess-";
// Line printed before error for unknown monitor command
const MONITOR_HELP: &str = "Supported monitor commands: reset, reset halt, halt, accept-user-file [check], load-warnings\n";

// Packet matrix by prefix, k and vKill end client uncleanly
// D covers pid D (multiprocess+), vCont covers vCont? and filtered
const SERVED: [&[u8]; 26] = [
    b"?",
    b"D",
    b"qSupported",
    b"qXfer:features:read:",
    // GDB load (memory map tells GDB to use flash packets)
    b"qXfer:memory-map:read:",
    b"vFlash",
    b"g",
    b"G",
    b"p",
    b"P",
    b"m",
    b"M",
    b"X",
    b"c",
    b"s",
    b"vCont",
    b"Z",
    b"z",
    // Thread alive (else GDB thinks thread gone, refuses info registers)
    b"T",
    b"H",
    b"qAttached",
    b"qfThreadInfo",
    b"qsThreadInfo",
    b"k",
    b"vKill",
    MONITOR_PREFIX,
];

/// Why stub cannot answer (each ends the client)
#[derive(Debug, Error)]
pub(super) enum StubError {
    #[error("gdbstub was not built: {0}")]
    Build(GdbStubBuilderError),
    #[error("gdbstub failed: {0}")]
    Gdbstub(GdbStubError<Infallible, Infallible>),
    /// State machine not in state the call needs
    #[error("gdbstub is in the wrong state")]
    WrongState,
}

/// gdbstub reply buffer until opi-hub sends it
#[derive(Debug, Default)]
struct Outbox(Vec<u8>);

impl Connection for Outbox {
    type Error = Infallible;

    fn write(&mut self, byte: u8) -> Result<(), Self::Error> {
        self.0.push(byte);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Client state after a packet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum After {
    /// Waiting for next packet
    Stopped,
    /// Core told to run or step (stop reply owed)
    Resumed,
    /// Packet was `D` (clean detach)
    Detached,
    /// Packet was `k` or `vKill` (unclean end, nothing resumed)
    Killed,
}

/// Answer to one packet
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Answer {
    pub(super) bytes: Vec<u8>,
    pub(super) after: After,
}

pub(super) struct Stub {
    target: HubTarget,
    // None only while feeding a packet or after failure
    machine: Option<GdbStubStateMachine<'static, HubTarget, Outbox>>,
    // False until the entering packet is answered
    answered: bool,
}

impl Stub {
    pub(super) fn new(mut target: HubTarget) -> Result<Self, StubError> {
        // Buffer size as opi-hub framing (qSupported offers enforced size)
        let machine = GdbStubBuilder::new(Outbox::default())
            .packet_buffer_size(MAX_PACKET_BYTES)
            .build()
            .map_err(StubError::Build)?
            .run_state_machine(&mut target)
            .map_err(StubError::Gdbstub)?;
        Ok(Self {
            target,
            machine: Some(machine),
            answered: false,
        })
    }

    /// Answer `packet`
    ///
    /// May block on session worker (run off async threads)
    pub(super) fn answer(&mut self, packet: &Packet) -> Result<Answer, StubError> {
        let entering = !std::mem::replace(&mut self.answered, true);
        if let Some(bytes) = filtered(packet.body()) {
            return Ok(Answer {
                bytes,
                after: After::Stopped,
            });
        }
        let mut machine = self.machine.take().ok_or(StubError::WrongState)?;
        for byte in for_gdbstub(packet, entering).iter() {
            machine = match machine {
                GdbStubStateMachine::Idle(idle) => idle
                    .incoming_data(&mut self.target, *byte)
                    .map_err(StubError::Gdbstub)?,
                GdbStubStateMachine::Running(_)
                | GdbStubStateMachine::CtrlCInterrupt(_)
                | GdbStubStateMachine::Disconnected(_) => return Err(StubError::WrongState),
            };
        }
        let (bytes, after) = match &mut machine {
            GdbStubStateMachine::Idle(idle) => {
                (std::mem::take(&mut idle.borrow_conn().0), After::Stopped)
            }
            GdbStubStateMachine::Running(running) => {
                (std::mem::take(&mut running.borrow_conn().0), After::Resumed)
            }
            GdbStubStateMachine::Disconnected(ended) => {
                // opi-hub target never exits (if it did, unclean end is safe)
                let after = match ended.get_reason() {
                    DisconnectReason::Disconnect => After::Detached,
                    DisconnectReason::Kill
                    | DisconnectReason::TargetExited(_)
                    | DisconnectReason::TargetTerminated(_) => After::Killed,
                };
                (std::mem::take(&mut ended.borrow_conn().0), after)
            }
            GdbStubStateMachine::CtrlCInterrupt(_) => return Err(StubError::WrongState),
        };
        self.machine = Some(machine);
        Ok(Answer {
            bytes: without_ack(bytes),
            after,
        })
    }

    /// Stop reply owed after resume for core halted with `reason`
    pub(super) fn report_stop(&mut self, reason: StopReason) -> Result<Vec<u8>, StubError> {
        let reply = self.target.stop_reply(reason);
        let machine = match self.machine.take().ok_or(StubError::WrongState)? {
            GdbStubStateMachine::Running(running) => running
                .report_stop(&mut self.target, reply)
                .map_err(StubError::Gdbstub)?,
            GdbStubStateMachine::Idle(_)
            | GdbStubStateMachine::CtrlCInterrupt(_)
            | GdbStubStateMachine::Disconnected(_) => return Err(StubError::WrongState),
        };
        let mut machine = machine;
        let bytes = match &mut machine {
            GdbStubStateMachine::Idle(idle) => std::mem::take(&mut idle.borrow_conn().0),
            GdbStubStateMachine::Disconnected(ended) => std::mem::take(&mut ended.borrow_conn().0),
            GdbStubStateMachine::Running(_) | GdbStubStateMachine::CtrlCInterrupt(_) => {
                return Err(StubError::WrongState);
            }
        };
        self.machine = Some(machine);
        Ok(bytes)
    }
}

// Packet bytes gdbstub reads (a bare entering qSupported gets its empty list)
// Later in the session gdbstub refuses it as before, which ends the client
fn for_gdbstub(packet: &Packet, entering: bool) -> Cow<'_, [u8]> {
    if entering && packet.body() == BARE_SUPPORTED {
        Cow::Owned(framed(&[NO_FEATURES]))
    } else {
        Cow::Borrowed(&packet.raw)
    }
}

// opi-hub answer for packet kept from gdbstub, None if gdbstub answers
// Empty reply outside matrix, error for bad vCont or unknown monitor
fn filtered(body: &[u8]) -> Option<Vec<u8>> {
    let refused = || error_packet(EINVAL);
    if let Some(command) = body.strip_prefix(MONITOR_PREFIX) {
        let known = from_hex(command).and_then(|text| MonitorCommand::parse(&text));
        let help = [b"O".as_slice(), to_hex(MONITOR_HELP.as_bytes()).as_bytes()].concat();
        return known
            .is_none()
            .then(|| framed(&[&help, &error_reply(EINVAL)]));
    }
    if let Some(actions) = body.strip_prefix(VCONT_ACTIONS) {
        return (!single_thread_actions(actions)).then(refused);
    }
    (!SERVED.iter().any(|prefix| body.starts_with(prefix))).then(|| framed(&[b""]))
}

/// Packet resumes the core (c, C, s, S or vCont with an action)
pub(super) fn resumes(body: &[u8]) -> bool {
    matches!(body.first(), Some(b'c' | b'C' | b's' | b'S')) || body.starts_with(VCONT_ACTIONS)
}

/// Error reply packet `$Exx#cs` (no ack, client acks on receipt)
pub(super) fn error_packet(errno: u8) -> Vec<u8> {
    framed(&[&error_reply(errno)])
}

// Drop gdbstub leading ack (client acked packet on receipt)
fn without_ack(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.first() == Some(&b'+') {
        bytes.remove(0);
    }
    bytes
}

// Served vCont form, c or s with optional thread, then at most one c
// GDB steps s:tid then c, C and S signal forms undeliverable by hub
fn single_thread_actions(actions: &[u8]) -> bool {
    let kind = |action: &[u8]| {
        action
            .split(|byte| *byte == b':')
            .next()
            .unwrap_or_default()
            .to_vec()
    };
    let kinds: Vec<Vec<u8>> = actions.split(|byte| *byte == b';').map(kind).collect();
    let first = kinds
        .first()
        .is_some_and(|first| first.as_slice() == b"c" || first.as_slice() == b"s");
    first && kinds.len() <= 2 && kinds.get(1).is_none_or(|second| second.as_slice() == b"c")
}

// Each body as packet
fn framed(bodies: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for body in bodies {
        bytes.push(b'$');
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(format!("#{:02x}", body_checksum(body)).as_bytes());
    }
    bytes
}

// Console output packet (`O` + hex text), shown by GDB as it comes
pub(super) fn console_packet(text: &str) -> Vec<u8> {
    framed(&[format!("O{}", to_hex(text.as_bytes())).as_bytes()])
}

fn error_reply(errno: u8) -> Vec<u8> {
    format!("E{errno:02x}").into_bytes()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

// qRcmd command from hex pairs
fn from_hex(hex: &[u8]) -> Option<Vec<u8>> {
    hex.chunks(2)
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .filter(|pair| pair.len() == 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}
