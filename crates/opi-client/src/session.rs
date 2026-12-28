//! Session handle (session calls, call with events)

use std::io;
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use opi_protocol::{
    AccessWidth, Ack, BreakpointKind, Call, Capabilities, ControlOwner, DebugAddressParams,
    DebugClearBreakpoint, DebugClearWatchpoint, DebugHalt, DebugHaltParams, DebugListRegisters,
    DebugListRegistersResult, DebugLoadDebugInfo, DebugLoadDebugInfoParams,
    DebugLoadDebugInfoResult, DebugReadMemory, DebugReadMemoryParams, DebugReadRegister,
    DebugReadRegisterParams, DebugReset, DebugResetHalt, DebugRun, DebugSetBreakpoint,
    DebugSetBreakpointParams, DebugSetWatchpoint, DebugSetWatchpointParams, DebugStackTrace,
    DebugStackTraceParams, DebugStackTraceResult, DebugStep, DebugWriteMemory,
    DebugWriteMemoryParams, DebugWriteRegister, DebugWriteRegisterParams, EraseToken, FlashErase,
    FlashEraseParams, FlashProgram, FlashProgramParams, FlashRange, FlashRegion, FlashResult,
    FlashVerify, FlashVerifyParams, ForceApproval, GdbInfo, GdbInfoParams, GdbInfoResult,
    GetSessionStatus, ImageFormat, MemoryBlock, Method, OperationPhase, RegisterValue,
    ResetAfterProgram, RttFrom, RttReadLimit, RttWaitMs, SemihostingRead, SemihostingReadParams,
    SemihostingText, SessionAcquireControl, SessionCapabilities, SessionDetach,
    SessionDetachResult, SessionForceControl, SessionForceControlParams, SessionForceControlResult,
    SessionId, SessionOperationParams, SessionParams, SessionReadParams, SessionReleaseControl,
    SessionReleaseControlResult, SessionStatus, UploadId, UserFileAcceptance, WatchAccess,
};

use crate::Upload;
use crate::client::Bound;
use crate::error::Fault;
use crate::fault_status::{
    BFAR_WORD, CFSR_WORD, FAULT_STATUS_BASE, FAULT_STATUS_LENGTH, FAULT_STATUS_WORD_BYTES,
    HFSR_WORD, MMFAR_WORD,
};
use crate::{Client, ClientError, Event, Events, FaultStatus};

tokio::task_local! {
    // Active call with events (closure task only)
    static WATCH: Watch;
}

// Watch context (client, session, watched mutating call)
struct Watch {
    client: u64,
    session: SessionId,
    method: Arc<OnceLock<Method>>,
}

// Mutating call action under watch mark
enum Mark {
    // No mark or other client (take read guard)
    Free,
    // Watched call (write guard already held)
    Watched,
    // Second call or other session (would self-wait or lose events)
    Refused,
}

impl Watch {
    fn mark(&self, client: &Client, session: SessionId, method: Method) -> Mark {
        if self.client != client.id() {
            Mark::Free
        } else if self.session == session && self.method.set(method).is_ok() {
            Mark::Watched
        } else {
            Mark::Refused
        }
    }
}

// Image bytes in the call, or an upload that holds them
enum Image {
    Bytes(Vec<u8>),
    Upload(UploadId),
}

/// Options of `Session::verify` and `Session::verify_upload`
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// ELF sections to skip (an ELF image only); one that shares a load
    /// segment with a section not named is still compared
    pub skip_sections: Vec<String>,
    /// Failed checks of the target's user file accepted, as for program
    pub accept_failed_checks: Option<UserFileAcceptance>,
}

/// Options of `Session::program_with_options` and its upload form
///
/// None leaves the hub default
#[derive(Debug, Clone, Default)]
pub struct ProgramOptions {
    pub verify: Option<bool>,
    /// Keep the bytes of each erased sector that the image does not write
    ///
    /// They are read with the core running, so halt it first if the
    /// firmware writes flash
    ///
    /// They live only in host memory between the erase and the write,
    /// so a program that fails after its erase starts loses them, and
    /// a retry does not bring them back
    ///
    /// A target whose flash erases only the whole chip refuses it with
    /// -32012 `unsupported_operation`, before anything is erased
    pub restore_unwritten: Option<bool>,
    /// Compare each sector with the image first, and skip those that match
    pub preverify: Option<bool>,
    /// For a program that fails with timeouts
    pub disable_double_buffering: Option<bool>,
    /// ELF sections to leave out (ELF only); one that shares a load
    /// segment with a section not named is still written
    pub skip_sections: Vec<String>,
    /// Run the image or halt at its reset vector after the write
    pub reset: Option<ResetAfterProgram>,
    /// Erase the whole chip first, not only the sectors of the image
    ///
    /// The hub refuses it with `restore_unwritten` or `preverify`
    /// Needs `erase_token`
    pub chip_erase: Option<bool>,
    /// `EraseToken::for_full_erase`, for `chip_erase` only
    pub erase_token: Option<EraseToken>,
    pub accept_failed_checks: Option<UserFileAcceptance>,
}

/// Session on one Client
///
/// Several may share a Client (drop sends nothing)
#[derive(Debug, Clone, Copy)]
pub struct Session<'client> {
    client: &'client Client,
    id: SessionId,
}

impl<'client> Session<'client> {
    pub(crate) fn new(client: &'client Client, id: SessionId) -> Self {
        Self { client, id }
    }

    pub fn id(&self) -> SessionId {
        self.id
    }

    pub async fn detach(&self) -> Result<SessionDetachResult, ClientError> {
        self.mutate::<SessionDetach>(self.params()).await
    }

    pub async fn status(&self) -> Result<SessionStatus, ClientError> {
        self.client
            .call::<GetSessionStatus>(self.read_params())
            .await
    }

    pub async fn capabilities(&self) -> Result<Capabilities, ClientError> {
        self.client
            .call::<SessionCapabilities>(self.read_params())
            .await
    }

    /// GDB server info for this session
    ///
    ///   label: name of next GDB client to connect
    /// Any connection may ask (no key)
    pub async fn gdb_info(&self, label: Option<&str>) -> Result<GdbInfoResult, ClientError> {
        let params = GdbInfoParams {
            session_id: self.id,
            gdb_client_id: label.map(str::to_owned),
            any_port: false,
        };
        self.client.call::<GdbInfo>(params).await
    }

    pub async fn acquire_control(&self) -> Result<ControlOwner, ClientError> {
        let owner = self.mutate::<SessionAcquireControl>(self.params()).await?;
        self.client.learned(owner.connection_id);
        Ok(owner)
    }

    pub async fn release_control(&self) -> Result<SessionReleaseControlResult, ClientError> {
        self.mutate::<SessionReleaseControl>(self.params()).await
    }

    /// Force control
    ///
    ///   reason: shown to every subscriber in control seized event
    pub async fn force_control(
        &self,
        approval: ForceApproval,
        reason: &str,
    ) -> Result<SessionForceControlResult, ClientError> {
        let params = SessionForceControlParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            approval,
            reason: reason.to_owned(),
        };
        let reply = self.mutate::<SessionForceControl>(params).await?;
        self.client.learned(reply.owner.connection_id);
        Ok(reply)
    }

    /// Halt core
    ///
    ///   timeout: sent as given in ms (None for opi-hub default)
    pub async fn halt(&self, timeout_ms: Option<u32>) -> Result<Ack, ClientError> {
        self.mutate::<DebugHalt>(self.halt_params(timeout_ms)).await
    }

    pub async fn run(&self) -> Result<Ack, ClientError> {
        self.mutate::<DebugRun>(self.params()).await
    }

    pub async fn step(&self) -> Result<Ack, ClientError> {
        self.mutate::<DebugStep>(self.params()).await
    }

    pub async fn reset(&self) -> Result<Ack, ClientError> {
        self.mutate::<DebugReset>(self.params()).await
    }

    /// Reset and halt (timeout as in halt)
    pub async fn reset_halt(&self, timeout_ms: Option<u32>) -> Result<Ack, ClientError> {
        self.mutate::<DebugResetHalt>(self.halt_params(timeout_ms))
            .await
    }

    pub async fn list_registers(&self) -> Result<DebugListRegistersResult, ClientError> {
        self.client
            .call::<DebugListRegisters>(self.read_params())
            .await
    }

    pub async fn read_register(&self, name: &str) -> Result<RegisterValue, ClientError> {
        let params = DebugReadRegisterParams {
            session_id: self.id,
            name: name.to_owned(),
        };
        self.client.call::<DebugReadRegister>(params).await
    }

    pub async fn write_register(&self, name: &str, value: u64) -> Result<Ack, ClientError> {
        let params = DebugWriteRegisterParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            name: name.to_owned(),
            value,
        };
        self.mutate::<DebugWriteRegister>(params).await
    }

    /// Read the semihosting console (session attached with the option)
    ///
    /// Text of one stream from `from`, waiting up to `wait_ms` or until
    /// `max_bytes` came
    /// Result `next` is where the next read starts
    /// With `idle_ms` (at most `wait_ms`) it answers once no new byte
    /// came for that long after the last one
    /// A wait with no byte runs the full `wait_ms`
    pub async fn semihosting_read(
        &self,
        from: RttFrom,
        max_bytes: RttReadLimit,
        wait_ms: RttWaitMs,
        idle_ms: Option<NonZeroU32>,
    ) -> Result<SemihostingText, ClientError> {
        let params = SemihostingReadParams {
            session_id: self.id,
            from,
            max_bytes,
            wait_ms,
            idle_ms,
        };
        self.client.call::<SemihostingRead>(params).await
    }

    pub async fn read_memory(
        &self,
        address: u64,
        length: usize,
        access_width: Option<AccessWidth>,
    ) -> Result<MemoryBlock, ClientError> {
        let params = DebugReadMemoryParams {
            session_id: self.id,
            address,
            length,
            access_width,
        };
        self.client.call::<DebugReadMemory>(params).await
    }

    /// Call stack of the halted core, frame 0 its pc (needs debug info)
    ///
    /// `max_frames` none walks the hub's default (a read, no lease needed)
    pub async fn stack_trace(
        &self,
        max_frames: Option<u32>,
    ) -> Result<DebugStackTraceResult, ClientError> {
        let params = DebugStackTraceParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            max_frames,
        };
        self.client.call::<DebugStackTrace>(params).await
    }

    /// Read and decode the Arm fault status (CFSR, HFSR, MMFAR, BFAR) in one read of 32-bit words
    ///
    /// Never halts, runs or writes the target, and reads in any run state; the result does not
    /// depend on why the core stopped. On an Armv6-M or Armv8-M Baseline core the range is
    /// reserved: the hub's error comes back, or the read gives zeros, which look the same as a
    /// core with no fault. A reply of other than 20 bytes is a transport error.
    pub async fn read_fault_status(&self) -> Result<FaultStatus, ClientError> {
        let block = self
            .read_memory(
                FAULT_STATUS_BASE,
                FAULT_STATUS_LENGTH,
                Some(AccessWidth::Bits32),
            )
            .await?;
        let data = block.data;
        if data.len() != FAULT_STATUS_LENGTH {
            return Err(ClientError::transport(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "fault status read gave {} bytes, expected {FAULT_STATUS_LENGTH}",
                    data.len()
                ),
            )));
        }
        let word = |index: usize| {
            let start = index * FAULT_STATUS_WORD_BYTES;
            let mut bytes = [0; FAULT_STATUS_WORD_BYTES];
            bytes.copy_from_slice(&data[start..start + FAULT_STATUS_WORD_BYTES]);
            u32::from_le_bytes(bytes)
        };
        Ok(FaultStatus::from_words(
            word(CFSR_WORD),
            word(HFSR_WORD),
            word(MMFAR_WORD),
            word(BFAR_WORD),
        ))
    }

    pub async fn write_memory(
        &self,
        address: u64,
        data: Vec<u8>,
        access_width: Option<AccessWidth>,
    ) -> Result<Ack, ClientError> {
        let params = DebugWriteMemoryParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            address,
            data,
            access_width,
        };
        self.mutate::<DebugWriteMemory>(params).await
    }

    pub async fn set_breakpoint(
        &self,
        address: u64,
        kind: BreakpointKind,
    ) -> Result<Ack, ClientError> {
        let params = DebugSetBreakpointParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            address,
            kind,
        };
        self.mutate::<DebugSetBreakpoint>(params).await
    }

    pub async fn clear_breakpoint(&self, address: u64) -> Result<Ack, ClientError> {
        self.mutate::<DebugClearBreakpoint>(self.address_params(address))
            .await
    }

    pub async fn set_watchpoint(
        &self,
        address: u64,
        access: WatchAccess,
    ) -> Result<Ack, ClientError> {
        self.set_watchpoint_with_length(address, None, access).await
    }

    /// As `set_watchpoint`, with the bytes to watch
    ///
    /// None leaves `length` out of the call (opi-hub default)
    pub async fn set_watchpoint_with_length(
        &self,
        address: u64,
        length: Option<u32>,
        access: WatchAccess,
    ) -> Result<Ack, ClientError> {
        let params = DebugSetWatchpointParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            address,
            length,
            access,
        };
        self.mutate::<DebugSetWatchpoint>(params).await
    }

    pub async fn clear_watchpoint(&self, address: u64) -> Result<Ack, ClientError> {
        self.mutate::<DebugClearWatchpoint>(self.address_params(address))
            .await
    }

    /// Load debug info of ELF file for this session
    ///
    /// Replaces earlier one (refused ELF keeps it)
    /// Gone after detach or worker restart, load again then
    pub async fn load_debug_info(
        &self,
        elf: &[u8],
    ) -> Result<DebugLoadDebugInfoResult, ClientError> {
        let params = DebugLoadDebugInfoParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            elf: Some(elf.to_vec()),
            upload: None,
        };
        self.mutate::<DebugLoadDebugInfo>(params).await
    }

    /// As `load_debug_info`, the ELF from an upload of this client
    ///
    /// A load uses the upload up. After a refusal the dropped guard
    /// has opi-client discard the upload on its next call
    pub async fn load_debug_info_upload(
        &self,
        upload: Upload<'_>,
    ) -> Result<DebugLoadDebugInfoResult, ClientError> {
        let params = DebugLoadDebugInfoParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            elf: None,
            upload: Some(upload.id()),
        };
        let loaded = self.mutate::<DebugLoadDebugInfo>(params).await?;
        upload.used_up();
        Ok(loaded)
    }

    /// Program flash image
    ///
    /// Base address and verify omitted when None (opi-hub defaults)
    /// Subscribes first so flash progress restarts the call clock
    /// Waits by the session flash step (one status read first)
    /// Overflow (4096 events behind) stops progress, may time out
    pub async fn program(
        &self,
        format: ImageFormat,
        image: Vec<u8>,
        base_address: Option<u64>,
        verify: Option<bool>,
    ) -> Result<FlashResult, ClientError> {
        let options = ProgramOptions {
            verify,
            ..ProgramOptions::default()
        };
        self.program_with_options(format, image, base_address, options)
            .await
    }

    /// As `program`, the image from an upload of this client
    ///
    /// The upload stays open (a resend with acceptance names it again)
    pub async fn program_upload(
        &self,
        format: ImageFormat,
        upload: &Upload<'_>,
        base_address: Option<u64>,
        verify: Option<bool>,
    ) -> Result<FlashResult, ClientError> {
        let options = ProgramOptions {
            verify,
            ..ProgramOptions::default()
        };
        self.program_upload_with_options(format, upload, base_address, options)
            .await
    }

    /// As `program_upload`, accepting the failed checks of the user file
    pub async fn program_upload_accepted(
        &self,
        format: ImageFormat,
        upload: &Upload<'_>,
        base_address: Option<u64>,
        verify: Option<bool>,
        acceptance: UserFileAcceptance,
    ) -> Result<FlashResult, ClientError> {
        let options = ProgramOptions {
            verify,
            accept_failed_checks: Some(acceptance),
            ..ProgramOptions::default()
        };
        self.program_upload_with_options(format, upload, base_address, options)
            .await
    }

    /// As `program`, accepting the failed checks of the target's user file
    pub async fn program_accepted(
        &self,
        format: ImageFormat,
        image: Vec<u8>,
        base_address: Option<u64>,
        verify: Option<bool>,
        acceptance: UserFileAcceptance,
    ) -> Result<FlashResult, ClientError> {
        let options = ProgramOptions {
            verify,
            accept_failed_checks: Some(acceptance),
            ..ProgramOptions::default()
        };
        self.program_with_options(format, image, base_address, options)
            .await
    }

    /// As `program`, with the options of flash.program
    ///
    /// None in an option leaves it out of the call (opi-hub default)
    pub async fn program_with_options(
        &self,
        format: ImageFormat,
        image: Vec<u8>,
        base_address: Option<u64>,
        options: ProgramOptions,
    ) -> Result<FlashResult, ClientError> {
        self.program_options(format, Image::Bytes(image), base_address, options)
            .await
    }

    /// As `program_upload`, with the options of flash.program
    ///
    /// The upload stays open, as in `program_upload`
    pub async fn program_upload_with_options(
        &self,
        format: ImageFormat,
        upload: &Upload<'_>,
        base_address: Option<u64>,
        options: ProgramOptions,
    ) -> Result<FlashResult, ClientError> {
        let image = Image::Upload(upload.id());
        self.program_options(format, image, base_address, options)
            .await
    }

    async fn program_options(
        &self,
        format: ImageFormat,
        image: Image,
        base_address: Option<u64>,
        options: ProgramOptions,
    ) -> Result<FlashResult, ClientError> {
        let ProgramOptions {
            verify,
            restore_unwritten,
            preverify,
            disable_double_buffering,
            skip_sections,
            reset,
            chip_erase,
            erase_token,
            accept_failed_checks,
        } = options;
        let (image, upload) = match image {
            Image::Bytes(bytes) => (Some(bytes), None),
            Image::Upload(upload) => (None, Some(upload)),
        };
        let params = FlashProgramParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            format,
            image,
            upload,
            base_address,
            verify,
            restore_unwritten,
            preverify,
            disable_double_buffering,
            skip_sections,
            reset,
            chip_erase,
            erase_token,
            accept_failed_checks,
        };
        self.client.ensure_subscribed().await?;
        let step = self.flash_step(chip_erase == Some(true)).await?;
        self.mutate_bound::<FlashProgram>(params, Bound::Flash(step))
            .await
    }

    /// Compare flash with the image, nothing erased or written
    ///
    /// Subscribes first, as program
    /// A mismatch is a result (outcome `verify_failed`), not an error
    /// The flash algorithm, when it is loaded, resets and halts the core
    pub async fn verify(
        &self,
        format: ImageFormat,
        image: Vec<u8>,
        base_address: Option<u64>,
        options: VerifyOptions,
    ) -> Result<FlashResult, ClientError> {
        self.verify_image(format, Image::Bytes(image), base_address, options)
            .await
    }

    /// As `verify`, the image from an upload of this client
    ///
    /// The upload stays open, as in `program_upload`
    pub async fn verify_upload(
        &self,
        format: ImageFormat,
        upload: &Upload<'_>,
        base_address: Option<u64>,
        options: VerifyOptions,
    ) -> Result<FlashResult, ClientError> {
        let image = Image::Upload(upload.id());
        self.verify_image(format, image, base_address, options)
            .await
    }

    async fn verify_image(
        &self,
        format: ImageFormat,
        image: Image,
        base_address: Option<u64>,
        options: VerifyOptions,
    ) -> Result<FlashResult, ClientError> {
        let VerifyOptions {
            skip_sections,
            accept_failed_checks,
        } = options;
        let (image, upload) = match image {
            Image::Bytes(bytes) => (Some(bytes), None),
            Image::Upload(upload) => (None, Some(upload)),
        };
        let params = FlashVerifyParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            format,
            image,
            upload,
            base_address,
            skip_sections,
            accept_failed_checks,
        };
        self.client.ensure_subscribed().await?;
        let step = self.flash_step(false).await?;
        self.mutate_bound::<FlashVerify>(params, Bound::Flash(step))
            .await
    }

    /// Erase flash (subscribes first, as program)
    pub async fn erase(
        &self,
        region: FlashRegion,
        erase_token: Option<EraseToken>,
    ) -> Result<FlashResult, ClientError> {
        self.erase_with(region, erase_token, None).await
    }

    /// As `erase`, accepting the failed checks of the target's user file
    pub async fn erase_accepted(
        &self,
        region: FlashRegion,
        erase_token: Option<EraseToken>,
        acceptance: UserFileAcceptance,
    ) -> Result<FlashResult, ClientError> {
        self.erase_with(region, erase_token, Some(acceptance)).await
    }

    async fn erase_with(
        &self,
        region: FlashRegion,
        erase_token: Option<EraseToken>,
        accept_failed_checks: Option<UserFileAcceptance>,
    ) -> Result<FlashResult, ClientError> {
        let params = FlashEraseParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            region,
            start: None,
            end: None,
            restore_unwritten: None,
            erase_all: None,
            erase_token,
            accept_failed_checks,
        };
        self.send_erase(params).await
    }

    /// Erase the main flash sectors that meet `range`
    ///
    /// Bytes of those sectors outside the range are erased too, unless
    /// `restore_unwritten` has them written back
    /// Token from `EraseToken::for_range` with the same range
    pub async fn erase_range(
        &self,
        range: FlashRange,
        restore_unwritten: bool,
        erase_token: Option<EraseToken>,
        accept_failed_checks: Option<UserFileAcceptance>,
    ) -> Result<FlashResult, ClientError> {
        let params = FlashEraseParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            region: FlashRegion::Main,
            start: Some(range.start),
            end: Some(range.end),
            restore_unwritten: restore_unwritten.then_some(true),
            erase_all: None,
            erase_token,
            accept_failed_checks,
        };
        self.send_erase(params).await
    }

    /// Erase every flash region of the target, not only main flash
    ///
    /// Token from `EraseToken::for_full_erase` with the `erase_all_regions`
    /// and `erase_sequence` of the status the user agreed to
    pub async fn erase_all(
        &self,
        erase_token: Option<EraseToken>,
        accept_failed_checks: Option<UserFileAcceptance>,
    ) -> Result<FlashResult, ClientError> {
        let params = FlashEraseParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            region: FlashRegion::Main,
            start: None,
            end: None,
            restore_unwritten: None,
            erase_all: Some(true),
            erase_token,
            accept_failed_checks,
        };
        self.send_erase(params).await
    }

    async fn send_erase(&self, params: FlashEraseParams) -> Result<FlashResult, ClientError> {
        self.client.ensure_subscribed().await?;
        let step = self.flash_step(params.erase_all == Some(true)).await?;
        self.mutate_bound::<FlashErase>(params, Bound::Flash(step))
            .await
    }

    /// Run call and hand its events and an overflow before its result
    ///
    /// One mutating call on this session (second or nested fails unsent)
    /// Awaiting a task spawned by call hangs (it waits for return)
    /// Needs attach and control (else transport error)
    pub async fn call_with_events<T>(
        &self,
        call: impl AsyncFnOnce(Session<'_>) -> Result<T, ClientError>,
        mut on_event: impl FnMut(Event),
    ) -> Result<T, ClientError> {
        if WATCH.try_with(|_| ()).is_ok() {
            return Err(ClientError::transport(Fault::InsideCallWithEvents));
        }
        let Some(connection_id) = self.client.connection_id() else {
            return Err(ClientError::transport(Fault::NoControl));
        };
        let _guard = self.client.mutating().write().await;
        self.client.ensure_subscribed().await?;
        // Flush earlier call events (opi-hub publishes before next request)
        self.status().await.ok();
        let mut tap = self.client.tap()?;
        let watch = Watch {
            client: self.client.id(),
            session: self.id,
            method: Arc::default(),
        };
        let mut filter = Filter::new(self.id, connection_id, Arc::clone(&watch.method));
        let answer = until(WATCH.scope(watch, call(*self)), &mut tap, &mut |event| {
            filter.pass(event, &mut on_event);
        })
        .await;
        // Drain rest (opi-hub records result before reply)
        until(self.status(), &mut tap, &mut |event| {
            filter.pass(event, &mut on_event);
        })
        .await
        .ok();
        while let Some(event) = tap.try_next() {
            filter.pass(event, &mut on_event);
        }
        answer
    }

    // Mutating call (waits for call with events unless watched)
    async fn mutate<C: Call>(&self, params: C::Params) -> Result<C::Result, ClientError> {
        self.mutate_bound::<C>(params, Bound::Method).await
    }

    // Mutating call with the bound it waits by
    async fn mutate_bound<C: Call>(
        &self,
        params: C::Params,
        bound: Bound,
    ) -> Result<C::Result, ClientError> {
        let mark = WATCH
            .try_with(|watch| watch.mark(self.client, self.id, C::METHOD))
            .unwrap_or(Mark::Free);
        match mark {
            Mark::Free => {
                let _guard = self.client.mutating().read().await;
                self.client
                    .call_for::<C>(params, Some(self.id), bound)
                    .await
            }
            Mark::Watched => {
                self.client
                    .call_for::<C>(params, Some(self.id), bound)
                    .await
            }
            Mark::Refused => Err(ClientError::transport(Fault::InsideCallWithEvents)),
        }
    }

    // Flash step of this session (read fresh, never cached)
    //   chip_erase: the longer step of a chip or full erase
    async fn flash_step(&self, chip_erase: bool) -> Result<Option<Duration>, ClientError> {
        let status = self.status().await?;
        let step = if chip_erase {
            status.chip_erase_step_ms
        } else {
            status.flash_step_ms
        };
        Ok(step.map(|ms| Duration::from_millis(u64::from(ms))))
    }

    fn params(&self) -> SessionParams {
        SessionParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
        }
    }

    fn read_params(&self) -> SessionReadParams {
        SessionReadParams {
            session_id: self.id,
        }
    }

    fn halt_params(&self, timeout_ms: Option<u32>) -> DebugHaltParams {
        DebugHaltParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            timeout_ms,
        }
    }

    fn address_params(&self, address: u64) -> DebugAddressParams {
        DebugAddressParams {
            session_id: self.id,
            client_id: Some(self.client.name().to_owned()),
            address,
        }
    }
}

// Await future, passing tap events so the tap never fills
async fn until<F: Future>(future: F, tap: &mut Events, pass: &mut impl FnMut(Event)) -> F::Output {
    tokio::pin!(future);
    let mut open = true;
    loop {
        tokio::select! {
            output = &mut future => return output,
            event = tap.next(), if open => match event {
                Some(event) => pass(event),
                None => open = false,
            },
        }
    }
}

// Watched call event filter
pub(crate) struct Filter {
    session: SessionId,
    connection_id: u64,
    method: Arc<OnceLock<Method>>,
    // Own operation id (once issued seen)
    own: Option<u64>,
    // Result, cancel or overflow seen
    done: bool,
}

impl Filter {
    pub(crate) fn new(
        session: SessionId,
        connection_id: u64,
        method: Arc<OnceLock<Method>>,
    ) -> Self {
        Self {
            session,
            connection_id,
            method,
            own: None,
            done: false,
        }
    }

    pub(crate) fn pass(&mut self, event: Event, on_event: &mut impl FnMut(Event)) {
        if self.done {
            return;
        }
        let handed = match &event {
            Event::Operation(params) => match self.own {
                None if self.is_own_issued(params) => {
                    self.own = params.operation.operation_id;
                    true
                }
                None => false,
                Some(own) => {
                    let mine = params.session_id == self.session
                        && params.operation.operation_id == Some(own);
                    self.done = mine
                        && matches!(
                            params.phase,
                            OperationPhase::Result | OperationPhase::Cancelled
                        );
                    mine
                }
            },
            Event::FlashProgress(params) => {
                params.session_id == self.session && Some(params.operation_id) == self.own
            }
            Event::Overflowed(_) | Event::ClientOverflowed { .. } => {
                self.done = true;
                true
            }
            Event::StateChanged(_)
            | Event::ControlChanged(_)
            | Event::HubStopping(_)
            | Event::TargetRecovered(_)
            | Event::Unknown { .. }
            | Event::Unreadable { .. } => false,
        };
        if handed {
            on_event(event);
        }
    }

    // First own issued (session, connection, method name as kind)
    fn is_own_issued(&self, params: &SessionOperationParams) -> bool {
        params.session_id == self.session
            && params.phase == OperationPhase::Issued
            && params
                .origin
                .as_ref()
                .is_some_and(|origin| origin.connection_id == self.connection_id)
            && self
                .method
                .get()
                .is_some_and(|method| params.operation.kind.known() == Some(method))
    }
}
