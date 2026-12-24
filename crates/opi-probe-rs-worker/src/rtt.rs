//! RTT handle and its commands (control block, up and down channels)
use opi_protocol::TargetStateKnowledge::{Known, Uncertain};
use opi_protocol::{
    RttChannelMode, RttDownChannel, RttReadBytes, RttScan, RttUpChannel, RttWriteData,
    WorkerErrorCode, WorkerReply,
};
use probe_rs::rtt::{ChannelMode, Error as RttError, Rtt, RttTarget, ScanRegion};
use probe_rs::{Core, MemoryInterface, Session};

use crate::core_state::{with_core, with_core_read};
use crate::failure::{CoreCall, chain_message, error_text};

// RTT header bytes (16-byte ID, two u32 counts)
#[cfg(any(test, feature = "fuzz"))]
pub(crate) const RTT_HEADER_BYTES: u64 = (Rtt::RTT_ID.len() + 2 * size_of::<u32>()) as u64;

/// Find control block and keep its handle (none kept on failure)
pub(crate) fn attach(session: &mut Session, rtt: &mut Option<Rtt>, scan: &RttScan) -> WorkerReply {
    *rtt = None;
    let region = scan_region(scan);
    let mut found = None;
    let reply = with_core_read(session, |mut core| {
        let target = RttTarget::from(&core);
        let attached = Rtt::attach_region(&mut core, &target, &region).and_then(|mut handle| {
            let reply = attached_reply(&mut core, &mut handle)?;
            found = Some(handle);
            Ok(reply)
        });
        attached.or_else(|failure| rtt_outcome(failure, CoreCall::Read))
    });
    *rtt = found;
    reply
}

/// One consuming read of up channel (host mode loses nothing)
pub(crate) fn poll(
    session: &mut Session,
    rtt: &mut Option<Rtt>,
    channel: u32,
    max_bytes: RttReadBytes,
) -> WorkerReply {
    let Some(handle) = rtt.as_mut() else {
        return not_attached();
    };
    let block = handle.ptr();
    let Some(up) = handle
        .up_channels()
        .iter_mut()
        .find(|up| u32::try_from(up.number()) == Ok(channel))
    else {
        return channel_missing(channel);
    };
    with_core(session, |mut core| {
        let data = vec![0; max_bytes.get()];
        read_after_id(&mut core, block, channel, data, |core, data| {
            up.read(core, data)
        })
    })
}

// Read channel only while control block still starts with RTT id
pub(crate) fn read_after_id<M: MemoryInterface>(
    memory: &mut M,
    block: u64,
    channel: u32,
    mut data: Vec<u8>,
    read: impl FnOnce(&mut M, &mut [u8]) -> Result<usize, RttError>,
) -> Result<WorkerReply, probe_rs::Error> {
    // Target may have reset and moved or wiped block since attach
    if !check_id(memory, block)? {
        return id_gone(block);
    }
    match read(memory, &mut data) {
        Ok(read) => {
            data.truncate(read);
            Ok(WorkerReply::RttData {
                channel,
                data,
                lost: 0,
            })
        }
        Err(failure) => rtt_outcome(failure, CoreCall::Mutation),
    }
}

// Check control block still starts with RTT id (as probe-rs attach)
pub(crate) fn check_id(
    memory: &mut impl MemoryInterface,
    block: u64,
) -> Result<bool, probe_rs::Error> {
    let mut id = [0; Rtt::RTT_ID.len()];
    memory.read(block, &mut id)?;
    Ok(id == Rtt::RTT_ID)
}

/// Zero the control block header at block while it starts with the RTT id
///
/// Run with the core halted (no cache write-back)
pub(crate) fn clear_block(
    memory: &mut impl MemoryInterface,
    target: &RttTarget,
    block: u64,
) -> Result<(), probe_rs::Error> {
    if !check_id(memory, block)? {
        return Ok(());
    }
    Rtt::clear_control_block(memory, target, &ScanRegion::Exact(block)).map_err(|failure| {
        match failure {
            RttError::Probe(probe) => probe,
            other => probe_rs::Error::Other(chain_message(&other)),
        }
    })
}

/// One non-blocking write to down channel (takes what fits)
///
/// Refused with no write once block lost its RTT id
pub(crate) fn write(
    session: &mut Session,
    rtt: &mut Option<Rtt>,
    channel: u32,
    data: &RttWriteData,
) -> WorkerReply {
    let Some(handle) = rtt.as_mut() else {
        return not_attached();
    };
    let block = handle.ptr();
    let Some(down) = handle
        .down_channels()
        .iter_mut()
        .find(|down| u32::try_from(down.number()) == Ok(channel))
    else {
        return channel_missing(channel);
    };
    with_core(session, |mut core| {
        write_after_id(&mut core, block, channel, |core| {
            down.write(core, data.as_slice())
        })
    })
}

// Write down channel only while block still starts with RTT id
fn write_after_id<M: MemoryInterface>(
    memory: &mut M,
    block: u64,
    channel: u32,
    write: impl FnOnce(&mut M) -> Result<usize, RttError>,
) -> Result<WorkerReply, probe_rs::Error> {
    if !check_id(memory, block)? {
        return id_gone(block);
    }
    match write(memory).and_then(wire_u32) {
        Ok(bytes_written) => Ok(WorkerReply::RttWritten {
            channel,
            bytes_written,
        }),
        Err(failure) => rtt_outcome(failure, CoreCall::Mutation),
    }
}

// Refusal once block no longer starts with RTT id
fn id_gone(block: u64) -> Result<WorkerReply, probe_rs::Error> {
    let moved = format!("no RTT id at {block:#010x} any more");
    rtt_outcome(RttError::ControlBlockCorrupted(moved), CoreCall::Mutation)
}

// OPI's own advice in place of probe-rs's, whose text is for its tools
const RTT_NOT_FOUND_MESSAGE: &str = "RTT control block not found in target memory. Make sure \
     the firmware sets up RTT before it halts or sleeps, and that no breakpoint stops it before \
     that point.";

/// RTT failure as typed reply (probe failure left to classify)
///
/// `call`: [`CoreCall::Read`] for attach, any other when the command
/// writes target RAM (read pointer or down buffer)
fn rtt_outcome(failure: RttError, call: CoreCall) -> Result<WorkerReply, probe_rs::Error> {
    let per_command = match call {
        CoreCall::Read => Known,
        CoreCall::Mutation | CoreCall::CoreWait | CoreCall::ResetHalt | CoreCall::Settle => {
            Uncertain
        }
    };
    let message = match &failure {
        RttError::ControlBlockNotFound => RTT_NOT_FOUND_MESSAGE.to_owned(),
        _ => chain_message(&failure),
    };
    let (code, knowledge) = match failure {
        RttError::Probe(probe) => return Err(probe),
        RttError::NoControlBlockLocation | RttError::ControlBlockNotFound => {
            (WorkerErrorCode::RttNotFound, Known)
        }
        RttError::MultipleControlBlocksFound(_) => (WorkerErrorCode::RttAmbiguous, Known),
        // Found from pointers before any target write, Known on poll or write
        RttError::ControlBlockCorrupted(_)
        | RttError::ReadPointerChanged
        | RttError::BufferNotReachable { .. } => (WorkerErrorCode::RttCorrupted, Known),
        RttError::MissingChannel(_) => (WorkerErrorCode::RttChannelMissing, Known),
        // Worker uses one core so another core is a worker bug
        RttError::IncorrectCoreSpecified(..) => (WorkerErrorCode::InvalidWorkerState, Known),
        // probe-rs RTT code never builds these two, so they keep per_command
        RttError::MemoryRead(_) => (WorkerErrorCode::ReadFailed, per_command),
        RttError::Other(_) => (WorkerErrorCode::TargetOperationFailed, per_command),
    };
    Ok(error_text(code, message, knowledge))
}

fn scan_region(scan: &RttScan) -> ScanRegion {
    match scan {
        RttScan::Ram => ScanRegion::Ram,
        RttScan::Range(range) => ScanRegion::range(range.start()..range.end()),
        RttScan::Exact { address } => ScanRegion::Exact(*address),
    }
}

// Channels as found (up channel modes read from target)
fn attached_reply(core: &mut Core<'_>, rtt: &mut Rtt) -> Result<WorkerReply, RttError> {
    let mut up_channels = Vec::new();
    for up in rtt.up_channels() {
        up_channels.push(RttUpChannel {
            number: wire_u32(up.number())?,
            name: up.name().map(str::to_owned),
            size: wire_u32(up.buffer_size())?,
            mode: wire_mode(up.mode(core)?).into(),
        });
    }
    let mut down_channels = Vec::new();
    for down in rtt.down_channels() {
        down_channels.push(RttDownChannel {
            number: wire_u32(down.number())?,
            name: down.name().map(str::to_owned),
            size: wire_u32(down.buffer_size())?,
        });
    }
    Ok(WorkerReply::RttAttached {
        up_channels,
        down_channels,
        control_block: Some(rtt.ptr()),
    })
}

// Control block value too big for wire (block is garbage)
fn wire_u32(value: usize) -> Result<u32, RttError> {
    u32::try_from(value)
        .map_err(|_| RttError::ControlBlockCorrupted(format!("channel value {value} is over u32")))
}

fn wire_mode(mode: ChannelMode) -> RttChannelMode {
    match mode {
        ChannelMode::NoBlockSkip => RttChannelMode::Skip,
        ChannelMode::NoBlockTrim => RttChannelMode::Trim,
        ChannelMode::BlockIfFull => RttChannelMode::Block,
    }
}

fn not_attached() -> WorkerReply {
    error_text(
        WorkerErrorCode::RttNotAttached,
        "rtt_attach before polling or writing an RTT channel",
        Known,
    )
}

fn channel_missing(channel: u32) -> WorkerReply {
    error_text(
        WorkerErrorCode::RttChannelMissing,
        format!("no RTT channel {channel} in the control block"),
        Known,
    )
}

#[cfg(test)]
mod tests;
