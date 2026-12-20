//! GDB client stream framing and hub-framed refusal error packet

/// Longest accepted packet (stub buffer size, `qSupported` `PacketSize`)
pub(super) const MAX_PACKET_BYTES: usize = 4096;

const INTERRUPT: u8 = 0x03;

/// One packet with valid checksum
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Packet {
    /// Packet as received (`$` to checksum)
    pub(super) raw: Vec<u8>,
}

impl Packet {
    pub(super) fn body(&self) -> &[u8] {
        &self.raw[1..self.raw.len() - 3]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Received {
    Packet(Packet),
    Interrupt,
}

/// Input that is not a packet (the client rule decides what follows)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Malformed {
    NotAPacket,
    BadChecksum,
    TooLong,
}

#[derive(Debug, Default)]
pub(super) struct Framer {
    pending: Vec<u8>,
}

impl Framer {
    pub(super) fn extend(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
    }

    /// Next whole unit, or None until one arrives
    ///
    /// Packet is `$<body>#<checksum>`, `+` and `-` acks skipped
    /// Bare `0x03` (Ctrl-C) is an interrupt
    pub(super) fn next(&mut self) -> Result<Option<Received>, Malformed> {
        let start = self
            .pending
            .iter()
            .position(|byte| !matches!(byte, b'+' | b'-'))
            .unwrap_or(self.pending.len());
        self.pending.drain(..start);
        match self.pending.first() {
            None => return Ok(None),
            Some(&INTERRUPT) => {
                self.pending.remove(0);
                return Ok(Some(Received::Interrupt));
            }
            Some(b'$') => {}
            Some(_) => return Err(Malformed::NotAPacket),
        }
        let Some(hash) = self.pending.iter().position(|byte| *byte == b'#') else {
            return if self.pending.len() > MAX_PACKET_BYTES {
                Err(Malformed::TooLong)
            } else {
                Ok(None)
            };
        };
        let Some(checksum) = self.pending.get(hash + 1..hash + 3) else {
            return Ok(None);
        };
        let sum = body_checksum(&self.pending[1..hash]);
        let sent = std::str::from_utf8(checksum)
            .ok()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if sent != Some(sum) {
            return Err(Malformed::BadChecksum);
        }
        let raw = self.pending.drain(..hash + 3).collect();
        Ok(Some(Received::Packet(Packet { raw })))
    }

    /// Drop the unit next just refused as found, return its byte count
    ///
    /// Call right after next returned the error, nothing extended between
    /// Bad checksum drops from its `$` through both checksum characters
    /// Not a packet drops to next `$`, `+`, `-` or `0x03`, too long all
    pub(super) fn drop_unit(&mut self, found: Malformed) -> usize {
        let end = match found {
            Malformed::BadChecksum => self
                .pending
                .iter()
                .position(|byte| *byte == b'#')
                .map_or(self.pending.len(), |hash| hash + 3),
            Malformed::NotAPacket => self
                .pending
                .iter()
                .skip(1)
                .position(|byte| matches!(*byte, b'$' | b'+' | b'-' | INTERRUPT))
                .map_or(self.pending.len(), |next| next + 1),
            Malformed::TooLong => self.pending.len(),
        };
        self.pending.drain(..end);
        end
    }
}

/// Error packet `$E.<text>#<checksum>` with printable `text`
///
/// `$`, `#`, `}`, `*`, bytes below 0x20 and 0x7f become `?`
/// Keeps frame valid and GDB output on one line
/// No escaping (GDB does not undo `}` escapes in error replies)
pub(super) fn error_text_packet(text: &str) -> Vec<u8> {
    let mut body = b"E.".to_vec();
    body.extend(text.bytes().map(|byte| {
        if matches!(byte, b'$' | b'#' | b'}' | b'*') || byte.is_ascii_control() {
            b'?'
        } else {
            byte
        }
    }));
    let mut packet = Vec::with_capacity(body.len() + 4);
    packet.push(b'$');
    packet.extend_from_slice(&body);
    packet.extend_from_slice(format!("#{:02x}", body_checksum(&body)).as_bytes());
    packet
}

/// Packet body checksum (byte sum modulo 256)
pub(super) fn body_checksum(body: &[u8]) -> u8 {
    body.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
}
