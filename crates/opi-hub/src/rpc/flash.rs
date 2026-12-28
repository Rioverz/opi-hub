//! Flash methods (params checked into worker commands)

use std::io::Write as _;

use opi_protocol::{
    FlashRange, ImageRun, ResetAfterProgram, UploadId, UserFileAcceptance, WorkerErrorCode,
};
use tempfile::{NamedTempFile, TempPath};

use super::*;

/// Image bytes a flash job stages before it takes the session
pub(super) enum ImageSource {
    /// `flash.program` image text
    Base64(String),
    /// GDB load runs (address and bytes)
    Runs(Vec<(u64, Vec<u8>)>),
    /// File of an upload on the caller's connection (not copied)
    Upload(UploadId, Arc<super::upload::Upload>),
}

/// One flash write the blocking job stages and sends
#[allow(
    clippy::struct_excessive_bools,
    reason = "options of the worker command, all independent"
)]
pub(super) struct FlashJob {
    pub(super) source: ImageSource,
    pub(super) format: ImageFormat,
    pub(super) base_address: Option<u64>,
    pub(super) verify: bool,
    pub(super) reset: ResetAfterProgram,
    pub(super) skip_erase: bool,
    pub(super) restore_unwritten: bool,
    pub(super) preverify: bool,
    pub(super) disable_double_buffering: bool,
    pub(super) skip_sections: Vec<String>,
    pub(super) chip_erase: bool,
}

/// Image folder of an opi-hub (state folder, or a temporary one it owns)
#[derive(Debug, Default)]
pub(super) struct ImageDir {
    folder: OnceLock<ImageFolder>,
}

#[derive(Debug)]
enum ImageFolder {
    State(PathBuf),
    // opi-hub with no state folder (in-process test Hubs)
    Owned(tempfile::TempDir),
}

impl ImageDir {
    /// `<state_dir>/images` with files left there removed
    pub(super) fn in_state_dir(state_dir: &Path) -> Self {
        let dir = state_dir.join("images");
        crate::lifecycle::sweep_dir(&dir);
        Self {
            folder: OnceLock::from(ImageFolder::State(dir)),
        }
    }

    // Folder path (a hub with no state folder makes its own once)
    pub(super) fn path(&self) -> Result<PathBuf, WorkerError> {
        let folder = if let Some(folder) = self.folder.get() {
            folder
        } else {
            let made = tempfile::Builder::new()
                .prefix("opi-hub-images")
                .tempdir()
                .map_err(|error| staging_error(&error))?;
            // Lost race keeps the first folder and drops this one
            self.folder.get_or_init(|| ImageFolder::Owned(made))
        };
        Ok(match folder {
            ImageFolder::State(dir) => dir.clone(),
            ImageFolder::Owned(dir) => dir.path().to_path_buf(),
        })
    }
}

/// Image file in the hub image folder (deleted on drop, failure logged)
pub(super) struct StagedImage {
    // Taken only by drop
    file: Option<TempPath>,
    pub(super) path: String,
    bytes: u64,
    runs: Vec<ImageRun>,
    // Held so an upload's file outlives the command
    _upload: Option<Arc<super::upload::Upload>>,
}

// TempPath drop ignores a failed delete (the sweep at start clears it)
impl Drop for StagedImage {
    fn drop(&mut self) {
        if let Some(file) = self.file.take()
            && let Err(error) = file.close()
        {
            crate::lifecycle::hub_log(&format!("image file not deleted: {error}"));
        }
    }
}

/// Decode (or join runs) and write a private file in `dir`
///
///   `invalid_image_encoding`: image text is not base64
///   `image_staging_failed`: folder or file cannot be made or written
pub(super) fn stage(dir: &Path, source: ImageSource) -> Result<StagedImage, WorkerError> {
    let (bytes, runs) = match source {
        // Already a file in the folder (read where it is)
        ImageSource::Upload(_, upload) => {
            let (path, bytes) = upload.snapshot();
            return Ok(StagedImage {
                file: None,
                path,
                bytes,
                runs: Vec::new(),
                _upload: Some(upload),
            });
        }
        ImageSource::Base64(text) => match BASE64.decode(text) {
            Ok(bytes) => (bytes, Vec::new()),
            Err(error) => {
                return Err(image_error(
                    WorkerErrorCode::InvalidImageEncoding,
                    format!("image is not base64: {error}"),
                ));
            }
        },
        ImageSource::Runs(runs) => joined(runs),
    };
    crate::lifecycle::create_private_dir(dir).map_err(|error| staging_error(&error))?;
    let mut file = NamedTempFile::new_in(dir).map_err(|error| staging_error(&error))?;
    file.write_all(&bytes)
        .map_err(|error| staging_error(&error))?;
    file.flush().map_err(|error| staging_error(&error))?;
    // Closed here (the worker opens it by path)
    let file = file.into_temp_path();
    Ok(StagedImage {
        path: file.to_string_lossy().into_owned(),
        file: Some(file),
        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        runs,
        _upload: None,
    })
}

// Runs back to back and their places in the file
fn joined(runs: Vec<(u64, Vec<u8>)>) -> (Vec<u8>, Vec<ImageRun>) {
    let mut bytes = Vec::with_capacity(runs.iter().map(|(_, run)| run.len()).sum());
    let mut placed = Vec::with_capacity(runs.len());
    for (address, run) in runs {
        placed.push(ImageRun {
            address,
            length: u64::try_from(run.len()).unwrap_or(u64::MAX),
        });
        bytes.extend_from_slice(&run);
    }
    (bytes, placed)
}

fn staging_error(error: &std::io::Error) -> WorkerError {
    image_error(
        WorkerErrorCode::ImageStagingFailed,
        format!("image file not written: {error}"),
    )
}

// opi-hub refusal in the shape of the worker refusal it replaces
fn image_error(code: WorkerErrorCode, message: String) -> WorkerError {
    WorkerError::Typed {
        code,
        message,
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    }
}

impl FlashJob {
    /// Check session and control, stage the image, then send the command
    ///
    /// Refusals before staging answer as for any command (no file written)
    /// The file goes once the command ended, whatever its outcome
    pub(super) fn run(
        self,
        state: &RpcState,
        credential: &ConnectionCredential,
        method: Method,
        id: RpcId,
        session: SessionId,
        received: std::time::Instant,
    ) -> RpcResponse {
        self.run_with(state, credential, method, id, session, received, None, None)
    }

    /// As `run`, with a mutation grant for the gate (user file acceptance)
    /// and the request start cutoff
    #[allow(
        clippy::too_many_arguments,
        reason = "mutation grant and start cutoff go beside the job"
    )]
    pub(super) fn run_with(
        self,
        state: &RpcState,
        credential: &ConnectionCredential,
        method: Method,
        id: RpcId,
        session: SessionId,
        received: std::time::Instant,
        grant: Option<&MutationGrant>,
        cutoff: Option<std::time::Instant>,
    ) -> RpcResponse {
        let FlashJob {
            source,
            format,
            base_address,
            verify,
            reset,
            skip_erase,
            restore_unwritten,
            preverify,
            disable_double_buffering,
            skip_sections,
            chip_erase,
        } = self;
        let command = |image_path, runs| WorkerCommand::FlashProgram {
            image_path,
            format,
            base_address,
            verify,
            runs,
            reset,
            skip_erase,
            restore_unwritten,
            preverify,
            disable_double_buffering,
            skip_sections: skip_sections.clone(),
            chip_erase,
        };
        let call = StagedCall {
            credential,
            method,
            id,
            session,
            received,
            grant,
            cutoff,
        };
        run_staged(state, call, source, command)
    }
}

/// Request facts a staged flash command is sent with
pub(super) struct StagedCall<'a> {
    pub(super) credential: &'a ConnectionCredential,
    pub(super) method: Method,
    pub(super) id: RpcId,
    pub(super) session: SessionId,
    pub(super) received: std::time::Instant,
    pub(super) grant: Option<&'a MutationGrant>,
    pub(super) cutoff: Option<std::time::Instant>,
}

/// Check session and control, stage the image, then send the command
///
/// `command` builds it from the staged path and runs (empty to check)
fn run_staged(
    state: &RpcState,
    call: StagedCall<'_>,
    source: ImageSource,
    command: impl Fn(String, Vec<ImageRun>) -> WorkerCommand,
) -> RpcResponse {
    let StagedCall {
        credential,
        method,
        id,
        session,
        received,
        grant,
        cutoff,
    } = call;
    let unstaged = command(String::new(), Vec::new());
    if let Err(error) =
        state.with_hub(|h| h.check_session_write(session, credential, method, &unstaged, grant))
    {
        let reply = session_reply(id, &error, method);
        let refused = crate::action_log::Outcome::Refused;
        super::operation::send_flash_line(state, method, session, &reply, refused, false, false);
        return reply;
    }
    let staged = match state.images.path().and_then(|dir| stage(&dir, source)) {
        Ok(staged) => staged,
        Err(error) => return session_reply(id, &error.into(), method),
    };
    let bytes = staged.bytes;
    execute_worker(
        state,
        credential,
        method,
        id,
        session,
        command(staged.path.clone(), staged.runs.clone()),
        grant,
        received,
        cutoff,
        Some(bytes),
        None,
    )
}

/// flash.program: params checked here, staging and command in the job
pub(super) fn program_job(caller: Caller<'_>, request: RpcRequest) -> Dispatched {
    if let Some(refused) = super::operation::start_refusal(caller, &request.id) {
        return refused;
    }
    let (id, params) = (request.id, request.params.as_ref());
    // Check method params first, then session
    let (job, grant) = match program(caller, &id, params)
        .and_then(|job| program_grant(&id, params, job.chip_erase).map(|grant| (job, grant)))
    {
        Ok(parsed) => parsed,
        Err(refused) => return (*refused).into(),
    };
    super::operation::session_job(caller, id, params, move |call| {
        job.run_with(
            &call.state,
            &call.credential,
            call.method,
            call.id,
            call.session,
            call.received,
            grant.as_ref(),
            call.cutoff,
        )
    })
}

/// flash.verify: params checked here, staging and command in the job
pub(super) fn verify_job(caller: Caller<'_>, request: RpcRequest) -> Dispatched {
    if let Some(refused) = super::operation::start_refusal(caller, &request.id) {
        return refused;
    }
    let (id, params) = (request.id, request.params.as_ref());
    // Check method params first, then session
    let parsed = verify_params(caller, &id, params).and_then(|image| {
        let acceptance = accept_failed_checks(&id, params)?;
        let grant = acceptance.map(|acceptance| MutationGrant {
            erase_token: None,
            acceptance: Some(acceptance),
        });
        Ok((image, grant))
    });
    let ((source, format, base_address, skip_sections), grant) = match parsed {
        Ok(parsed) => parsed,
        Err(refused) => return (*refused).into(),
    };
    super::operation::session_job(caller, id, params, move |call| {
        let staged = StagedCall {
            credential: &call.credential,
            method: call.method,
            id: call.id,
            session: call.session,
            received: call.received,
            grant: grant.as_ref(),
            cutoff: call.cutoff,
        };
        run_staged(&call.state, staged, source, |image_path, _| {
            WorkerCommand::FlashVerify {
                image_path,
                format,
                base_address,
                skip_sections: skip_sections.clone(),
            }
        })
    })
}

// Image, format, base address and sections of a verify
type VerifyImage = (ImageSource, ImageFormat, Option<u64>, Vec<String>);

// Verify params: the image params of a program
// The contract refuses any other param before this
fn verify_params(
    caller: Caller<'_>,
    id: &RpcId,
    params: Option<&Value>,
) -> Result<VerifyImage, Box<RpcResponse>> {
    let skip_sections = skip_sections(id, params)?;
    let source = super::upload::image_source(caller, id, params, "image")?;
    let (format, base_address) = image_place(id, params)?;
    Ok((source, format, base_address, skip_sections))
}

// Grant of a program (acceptance, erase token of a chip erase), if any
fn program_grant(
    id: &RpcId,
    params: Option<&Value>,
    chip_erase: bool,
) -> Result<Option<MutationGrant>, Box<RpcResponse>> {
    let erase_token = erase_token(id, params)?;
    if erase_token.is_some() && !chip_erase {
        return Err(Box::new(invalid_params(
            id.clone(),
            "erase_token needs chip_erase",
        )));
    }
    let acceptance = accept_failed_checks(id, params)?;
    Ok(
        (erase_token.is_some() || acceptance.is_some()).then_some(MutationGrant {
            erase_token,
            acceptance,
        }),
    )
}

// base_address absent or null for elf and hex, required for raw
// Refuse other non-integer before write (never read as no address)
fn program(
    caller: Caller<'_>,
    id: &RpcId,
    params: Option<&Value>,
) -> Result<FlashJob, Box<RpcResponse>> {
    checked_base_address(id, params)?;
    let restore_unwritten = optional_bool(id, params, "restore_unwritten")?;
    let preverify = optional_bool(id, params, "preverify")?;
    let disable_double_buffering = optional_bool(id, params, "disable_double_buffering")?;
    let chip_erase = optional_bool(id, params, "chip_erase")?;
    // Nothing is left to keep or to compare after a chip erase
    if chip_erase && (restore_unwritten || preverify) {
        return Err(Box::new(invalid_params(
            id.clone(),
            "chip_erase does not go with restore_unwritten or preverify",
        )));
    }
    let skip_sections = skip_sections(id, params)?;
    let reset = match params.and_then(|params| params.get("reset")) {
        None | Some(Value::Null) => ResetAfterProgram::Run,
        Some(reset) => ResetAfterProgram::deserialize(reset).map_err(|_| {
            Box::new(invalid_params(
                id.clone(),
                "reset must be \"run\" or \"halt\"",
            ))
        })?,
    };
    // The upload, if named, stays for a resend with acceptance
    let source = super::upload::image_source(caller, id, params, "image")?;
    let (format, base_address) = image_place(id, params)?;
    Ok(FlashJob {
        source,
        format,
        base_address,
        verify: params
            .and_then(|p| p.get("verify"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        reset,
        skip_erase: false,
        restore_unwritten,
        preverify,
        disable_double_buffering,
        skip_sections,
        chip_erase,
    })
}

// base_address absent, null or a non-negative integer
// Refuse other non-integer before write (never read as no address)
fn checked_base_address(id: &RpcId, params: Option<&Value>) -> Result<(), Box<RpcResponse>> {
    if params
        .and_then(|params| params.get("base_address"))
        .is_some_and(|value| !value.is_null() && value.as_u64().is_none())
    {
        return Err(Box::new(invalid_params(
            id.clone(),
            "base_address must be a non-negative integer or null",
        )));
    }
    Ok(())
}

// ELF section names not written or compared (none when absent)
fn skip_sections(id: &RpcId, params: Option<&Value>) -> Result<Vec<String>, Box<RpcResponse>> {
    match params.and_then(|params| params.get("skip_sections")) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(names) => Vec::<String>::deserialize(names).map_err(|_| {
            Box::new(invalid_params(
                id.clone(),
                "skip_sections must be a list of section names",
            ))
        }),
    }
}

// Image format and base address (required for raw)
fn image_place(
    id: &RpcId,
    params: Option<&Value>,
) -> Result<(ImageFormat, Option<u64>), Box<RpcResponse>> {
    checked_base_address(id, params)?;
    let format = required_enum::<ImageFormat>(id, params, "format", "\"elf\", \"hex\" or \"raw\"")?;
    let base_address = param_u64(params, "base_address");
    if matches!(format, ImageFormat::Raw) && base_address.is_none() {
        return Err(Box::new(invalid_params(
            id.clone(),
            "base_address is required for format raw",
        )));
    }
    Ok((format, base_address))
}

// flash.erase command and grant (erase token, acceptance), opi-hub gate
pub(super) fn erase(
    id: &RpcId,
    params: Option<&Value>,
) -> Result<(WorkerCommand, Option<MutationGrant>), Box<RpcResponse>> {
    let region = required_enum::<FlashRegion>(
        id,
        params,
        "region",
        "\"main\", \"option\", \"otp\" or \"external\"",
    )?;
    let range = erase_range(id, params)?;
    if range.is_some() && region != FlashRegion::Main {
        return Err(Box::new(invalid_params(
            id.clone(),
            "start and end need region main",
        )));
    }
    let restore_unwritten = optional_bool(id, params, "restore_unwritten")?;
    if restore_unwritten && range.is_none() {
        return Err(Box::new(invalid_params(
            id.clone(),
            "restore_unwritten needs start and end",
        )));
    }
    let erase_all = optional_bool(id, params, "erase_all")?;
    if erase_all && (range.is_some() || region != FlashRegion::Main) {
        return Err(Box::new(invalid_params(
            id.clone(),
            "erase_all needs region main and takes no start and end",
        )));
    }
    let erase_token = erase_token(id, params)?;
    let acceptance = accept_failed_checks(id, params)?;
    // opi-hub sets worker bool (only gate-checked erase reaches worker)
    Ok((
        WorkerCommand::FlashErase {
            region,
            authorize_destructive: true,
            range,
            restore_unwritten,
            erase_all,
        },
        Some(MutationGrant {
            erase_token,
            acceptance,
        }),
    ))
}

// Optional start and end of flash.erase (both or neither, not empty)
fn erase_range(id: &RpcId, params: Option<&Value>) -> Result<Option<FlashRange>, Box<RpcResponse>> {
    let given = |name: &str| {
        params
            .and_then(|params| params.get(name))
            .is_some_and(|value| !value.is_null())
    };
    if !given("start") && !given("end") {
        return Ok(None);
    }
    match (param_u64(params, "start"), param_u64(params, "end")) {
        (Some(start), Some(end)) if start < end => Ok(Some(FlashRange { start, end })),
        _ => Err(Box::new(invalid_params(
            id.clone(),
            "start and end must be non-negative integers given together, start below end",
        ))),
    }
}

// Optional erase token (missing is left to the gate, null too is bad param)
fn erase_token(id: &RpcId, params: Option<&Value>) -> Result<Option<EraseToken>, Box<RpcResponse>> {
    let Some(token) = params.and_then(|params| params.get("erase_token")) else {
        return Ok(None);
    };
    EraseToken::deserialize(token).map(Some).map_err(|_| {
        Box::new(invalid_params(
            id.clone(),
            "erase_token must be {\"target\": string, \"region\": \"main\", \"option\", \"otp\" or \"external\"}, with \"range\": {\"start\", \"end\"} for a range or \"erase_all\": the erase_all_regions of the status, with \"erase_sequence\": the status's erase_sequence, for a full or chip erase",
        ))
    })
}

// Optional accept_failed_checks (null or other shape is bad param)
fn accept_failed_checks(
    id: &RpcId,
    params: Option<&Value>,
) -> Result<Option<UserFileAcceptance>, Box<RpcResponse>> {
    let Some(acceptance) = params.and_then(|p| p.get("accept_failed_checks")) else {
        return Ok(None);
    };
    UserFileAcceptance::deserialize(acceptance)
        .map(Some)
        .map_err(|_| {
            Box::new(invalid_params(
                id.clone(),
                format!(
                    "accept_failed_checks must be {{\"target\": string, \"checks\": a list of {}}}",
                    check_words()
                ),
            ))
        })
}

// Acceptance check words as quoted list (a, b or c)
fn check_words() -> String {
    let count = opi_protocol::UserFileCheck::ALL.len();
    let mut words = String::new();
    for (index, check) in opi_protocol::UserFileCheck::ALL.iter().enumerate() {
        if index > 0 {
            words.push_str(if index + 1 == count { " or " } else { ", " });
        }
        words.push_str(&json!(check).to_string());
    }
    words
}
