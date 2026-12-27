//! Debug methods (params checked into worker commands)

use opi_protocol::{AccessWidth, DEFAULT_STACK_FRAMES, MAX_STACK_FRAMES};

use super::*;

// Check halt and reset_halt timeout_ms range before session read
fn halt_timeout(id: &RpcId, params: Option<&Value>) -> Result<u64, Box<RpcResponse>> {
    halt_timeout_ms(params).ok_or_else(|| {
        Box::new(invalid_params(
            id.clone(),
            format!(
                "timeout_ms must be an integer from 0 to {}",
                opi_protocol::max_halt_timeout_ms()
            ),
        ))
    })
}

pub(super) fn halt(id: &RpcId, params: Option<&Value>) -> Parsed {
    Ok(WorkerCommand::Halt {
        timeout_ms: halt_timeout(id, params)?,
    })
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "worker_command takes every method's parser in one shape"
)]
pub(super) fn run(_: &RpcId, _: Option<&Value>) -> Parsed {
    Ok(WorkerCommand::Run)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "worker_command takes every method's parser in one shape"
)]
pub(super) fn step(_: &RpcId, _: Option<&Value>) -> Parsed {
    Ok(WorkerCommand::Step)
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "worker_command takes every method's parser in one shape"
)]
pub(super) fn reset(_: &RpcId, _: Option<&Value>) -> Parsed {
    Ok(WorkerCommand::Reset)
}

pub(super) fn reset_halt(id: &RpcId, params: Option<&Value>) -> Parsed {
    Ok(WorkerCommand::ResetHalt {
        timeout_ms: halt_timeout(id, params)?,
    })
}

// Frames to walk: absent is the default, else an integer 1 to the cap
pub(super) fn stack_trace(id: &RpcId, params: Option<&Value>) -> Parsed {
    let max_frames = match params.and_then(|params| params.get("max_frames")) {
        None => Some(DEFAULT_STACK_FRAMES),
        Some(value) => value
            .as_u64()
            .and_then(|frames| u32::try_from(frames).ok())
            .filter(|frames| (1..=MAX_STACK_FRAMES).contains(frames)),
    };
    let max_frames = max_frames.ok_or_else(|| {
        Box::new(invalid_params(
            id.clone(),
            format!("max_frames must be an integer from 1 to {MAX_STACK_FRAMES}"),
        ))
    })?;
    Ok(WorkerCommand::StackTrace { max_frames })
}

// Check read length 1 to MAX_MEMORY_BLOCK_BYTES, refuse larger
// Refuse zero length (still touches a word at unaligned address)
pub(super) fn read_memory(id: &RpcId, params: Option<&Value>) -> Parsed {
    if param_u64(params, "length")
        .and_then(|value| usize::try_from(value).ok())
        .is_none_or(|length| !(1..=MAX_MEMORY_BLOCK_BYTES).contains(&length))
    {
        return Err(Box::new(invalid_params(
            id.clone(),
            format!("length must be between 1 and {MAX_MEMORY_BLOCK_BYTES}"),
        )));
    }
    let address = required_u64(id, params, "address")?;
    let length = param_u64(params, "length")
        .and_then(|value| usize::try_from(value).ok())
        .unwrap_or(0);
    let access_width = access_width(id, params, address, length, "length")?;
    Ok(WorkerCommand::ReadMemory {
        address,
        length,
        access_width,
    })
}

// Write 1 to MAX_MEMORY_BLOCK_BYTES decoded (same cap as reads)
// Refuse larger, never split, and empty before address
pub(super) fn write_memory(id: &RpcId, params: Option<&Value>) -> Parsed {
    match param_bytes(params, "data") {
        Some(data) if data.len() > MAX_MEMORY_BLOCK_BYTES => Err(Box::new(invalid_params(
            id.clone(),
            format!("data must be at most {MAX_MEMORY_BLOCK_BYTES} bytes"),
        ))),
        Some(data) => {
            refuse_empty_data(id, &data)?;
            let address = required_u64(id, params, "address")?;
            let access_width = access_width(id, params, address, data.len(), "data length")?;
            Ok(WorkerCommand::WriteMemory {
                address,
                data,
                access_width,
            })
        }
        None => Err(Box::new(invalid_params(id.clone(), "data must be base64"))),
    }
}

// Check access_width 8, 16 or 32, address and length aligned to it
// Refuse null as a bad width, only absent means no width
fn access_width(
    id: &RpcId,
    params: Option<&Value>,
    address: u64,
    length: usize,
    length_name: &str,
) -> Result<Option<AccessWidth>, Box<RpcResponse>> {
    let Some(value) = params.and_then(|params| params.get("access_width")) else {
        return Ok(None);
    };
    let refuse = |message: String| Box::new(invalid_params(id.clone(), message));
    let width = value
        .as_u64()
        .and_then(|bits| AccessWidth::try_from(bits).ok())
        .ok_or_else(|| refuse("access_width must be 8, 16 or 32".to_owned()))?;
    let aligned = |value: u64| value.is_multiple_of(width.bytes());
    if !aligned(address) || !u64::try_from(length).is_ok_and(aligned) {
        return Err(refuse(format!(
            "address and {length_name} must be multiples of {} bytes for access_width {}",
            width.bytes(),
            width.bits()
        )));
    }
    Ok(Some(width))
}

pub(super) fn read_register(id: &RpcId, params: Option<&Value>) -> Parsed {
    let name = required_str(id, params, "name")?;
    Ok(WorkerCommand::ReadRegister { name })
}

pub(super) fn write_register(id: &RpcId, params: Option<&Value>) -> Parsed {
    let value = required_u64(id, params, "value")?;
    let name = required_str(id, params, "name")?;
    Ok(WorkerCommand::WriteRegister { name, value })
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "worker_command takes every method's parser in one shape"
)]
pub(super) fn list_registers(_: &RpcId, _: Option<&Value>) -> Parsed {
    Ok(WorkerCommand::ListRegisters)
}

pub(super) fn breakpoint_set(id: &RpcId, params: Option<&Value>) -> Parsed {
    // Check kind before capability gate
    let kind = required_enum::<BreakpointKind>(id, params, "kind", "\"hardware\" or \"software\"")?;
    let address = required_u64(id, params, "address")?;
    Ok(WorkerCommand::BreakpointSet { address, kind })
}

pub(super) fn breakpoint_clear(id: &RpcId, params: Option<&Value>) -> Parsed {
    let address = required_u64(id, params, "address")?;
    Ok(WorkerCommand::BreakpointClear { address })
}

pub(super) fn watchpoint_set(id: &RpcId, params: Option<&Value>) -> Parsed {
    let access =
        required_enum::<WatchAccess>(id, params, "access", "\"read\", \"write\" or \"access\"")?;
    let address = required_u64(id, params, "address")?;
    // Length rule checked by the worker, which knows the largest
    let length = match params.and_then(|params| params.get("length")) {
        None => WATCHPOINT_WORD_BYTES,
        Some(value) => value.as_u64().filter(|&length| length > 0).ok_or_else(|| {
            Box::new(invalid_params(
                id.clone(),
                "length must be a positive integer",
            ))
        })?,
    };
    if address.saturating_add(length) > WATCHPOINT_ADDRESS_END {
        return Err(Box::new(invalid_params(
            id.clone(),
            "the watched bytes must end below 2^32",
        )));
    }
    // Only 2^32 at address 0 is left, which the worker refuses
    let length = u32::try_from(length).unwrap_or(u32::MAX);
    Ok(WorkerCommand::WatchpointSet {
        address,
        length,
        access,
    })
}

pub(super) fn watchpoint_clear(id: &RpcId, params: Option<&Value>) -> Parsed {
    let address = required_u64(id, params, "address")?;
    Ok(WorkerCommand::WatchpointClear { address })
}

// Params checked here, ELF staged and command sent in job
pub(super) fn load_debug_info_job(caller: Caller<'_>, request: RpcRequest) -> Dispatched {
    if let Some(refused) = super::operation::start_refusal(caller, &request.id) {
        return refused;
    }
    let (id, params) = (request.id, request.params.as_ref());
    // Method params and the upload first, then session
    let source = match super::upload::image_source(caller, &id, params, "elf") {
        Ok(source) => source,
        Err(refused) => return (*refused).into(),
    };
    super::operation::session_job(caller, id, params, move |call| {
        load_debug_info(call, source)
    })
}

// Check session and control, stage ELF, then send command
// No file written on refusal, loaded file stays with worker
// A loaded upload is used up (it leaves its connection)
fn load_debug_info(
    call: super::operation::JobCall,
    source: super::flash::ImageSource,
) -> RpcResponse {
    let upload = match &source {
        super::flash::ImageSource::Upload(upload, _) => Some(*upload),
        super::flash::ImageSource::Base64(_) | super::flash::ImageSource::Runs(_) => None,
    };
    let command = |elf_path| WorkerCommand::LoadDebugInfo { elf_path };
    let unstaged = command(String::new());
    if let Err(error) = call.state.with_hub(|h| {
        h.check_session_write(call.session, &call.credential, call.method, &unstaged, None)
    }) {
        return session_reply(call.id, &error, call.method);
    }
    let staged = match call
        .state
        .images
        .path()
        .and_then(|dir| super::flash::stage(&dir, source))
    {
        Ok(staged) => staged,
        Err(error) => return session_reply(call.id, &error.into(), call.method),
    };
    let connection = call.credential.connection_id();
    let reply = execute_worker(
        &call.state,
        &call.credential,
        call.method,
        call.id,
        call.session,
        command(staged.path.clone()),
        None,
        call.received,
        call.cutoff,
        None,
        Some(staged),
    );
    // After a refusal the upload stays for a retry or a discard
    if let Some(upload) = upload
        && reply.error.is_none()
    {
        call.state.uploads.used_up(connection, upload);
    }
    reply
}
