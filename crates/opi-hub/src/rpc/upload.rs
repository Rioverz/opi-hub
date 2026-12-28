//! Uploads: one file sent in pieces, held for its connection

use std::fs::OpenOptions;
use std::io::{Seek as _, SeekFrom};
use std::sync::atomic::AtomicU64;

use opi_protocol::{
    MAX_OPEN_UPLOADS, UploadAppended, UploadCreated, UploadDiscarded, UploadId, WorkerErrorCode,
};

use super::session::encoded;
use tempfile::{NamedTempFile, TempPath};

use super::*;
use crate::ConnectionId;

/// Open uploads of every connection (ids are unique hub-wide)
#[derive(Debug, Default)]
pub(super) struct Uploads {
    open: Mutex<HashMap<ConnectionId, BTreeMap<UploadId, Arc<Upload>>>>,
    // Last id given (the first upload is 1)
    last: AtomicU64,
}

/// One upload, its file in the image folder
///
/// The file goes with the last `Arc` (a running job may hold one)
#[derive(Debug)]
pub(super) struct Upload {
    file: Mutex<UploadFile>,
}

#[derive(Debug)]
struct UploadFile {
    // Taken only by drop
    path: Option<TempPath>,
    length: u64,
}

/// Why an upload call is refused
pub(super) enum UploadRefusal {
    /// -32602 with this text (the request names a wrong upload)
    Request(String),
    /// -32012 `image_staging_failed` (file not made or written)
    Staging(WorkerError),
}

impl UploadRefusal {
    fn reply(self, id: RpcId, method: Method) -> RpcResponse {
        match self {
            Self::Request(message) => invalid_params(id, message),
            Self::Staging(error) => session_reply(id, &error.into(), method),
        }
    }
}

fn unknown(upload: UploadId) -> UploadRefusal {
    UploadRefusal::Request(format!("no upload {upload} on this connection"))
}

fn staging(error: &std::io::Error) -> UploadRefusal {
    UploadRefusal::Staging(WorkerError::Typed {
        code: WorkerErrorCode::ImageStagingFailed,
        message: format!("upload file not written: {error}"),
        target_state_uncertain: TargetStateKnowledge::Known,
        flash_unchanged: false,
        verify_effect: None,
    })
}

impl Uploads {
    fn lock(&self) -> MutexGuard<'_, HashMap<ConnectionId, BTreeMap<UploadId, Arc<Upload>>>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// New empty upload file in `dir` for `connection`
    ///
    /// Refused while the connection holds `MAX_OPEN_UPLOADS`
    pub(super) fn create(
        &self,
        dir: &Path,
        connection: ConnectionId,
    ) -> Result<UploadId, UploadRefusal> {
        let held = self.lock().get(&connection).map_or(0, BTreeMap::len);
        if held >= MAX_OPEN_UPLOADS {
            return Err(UploadRefusal::Request(format!(
                "at most {MAX_OPEN_UPLOADS} uploads may be open on one connection; discard one first"
            )));
        }
        crate::lifecycle::create_private_dir(dir).map_err(|error| staging(&error))?;
        // Closed at once (each piece opens it again)
        let path = NamedTempFile::new_in(dir)
            .map_err(|error| staging(&error))?
            .into_temp_path();
        let upload = Arc::new(Upload {
            file: Mutex::new(UploadFile {
                path: Some(path),
                length: 0,
            }),
        });
        let id = UploadId(self.last.fetch_add(1, Ordering::Relaxed) + 1);
        self.lock()
            .entry(connection)
            .or_default()
            .insert(id, upload);
        Ok(id)
    }

    /// The upload `id` of `connection` (another's reads as unknown)
    pub(super) fn get(
        &self,
        connection: ConnectionId,
        id: UploadId,
    ) -> Result<Arc<Upload>, UploadRefusal> {
        self.lock()
            .get(&connection)
            .and_then(|uploads| uploads.get(&id))
            .cloned()
            .ok_or_else(|| unknown(id))
    }

    /// Write `data` at the end of upload `id`
    ///
    /// `offset` must be its length (else refused, nothing written)
    ///   return: the length after the piece
    pub(super) fn append(
        &self,
        connection: ConnectionId,
        id: UploadId,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, UploadRefusal> {
        let upload = self.get(connection, id)?;
        let mut file = upload.lock();
        if offset != file.length {
            return Err(UploadRefusal::Request(format!(
                "offset must be {}, the upload's length",
                file.length
            )));
        }
        file.write(data).map_err(|error| staging(&error))?;
        Ok(file.length)
    }

    /// Upload `id` leaves `connection` (its file goes with the last Arc)
    pub(super) fn discard(
        &self,
        connection: ConnectionId,
        id: UploadId,
    ) -> Result<(), UploadRefusal> {
        self.lock()
            .get_mut(&connection)
            .and_then(|uploads| uploads.remove(&id))
            .map(drop)
            .ok_or_else(|| unknown(id))
    }

    /// Upload `id` was used up by a command (gone if already gone)
    pub(super) fn used_up(&self, connection: ConnectionId, id: UploadId) {
        let removed = self
            .lock()
            .get_mut(&connection)
            .and_then(|uploads| uploads.remove(&id));
        drop(removed);
    }

    /// Every upload of `connection` goes (the connection ended)
    pub(super) fn close(&self, connection: ConnectionId) {
        let removed = self.lock().remove(&connection);
        drop(removed);
    }
}

impl Upload {
    fn lock(&self) -> MutexGuard<'_, UploadFile> {
        self.file.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Path and length of the file as it is now
    pub(super) fn snapshot(&self) -> (String, u64) {
        let file = self.lock();
        (file.path_text(), file.length)
    }
}

impl UploadFile {
    fn path_text(&self) -> String {
        self.path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    // Open, write at the end, flush and close (no handle stays open)
    // A failed write cuts the file back, so it is as it was
    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        let mut handle = OpenOptions::new().write(true).open(self.path_text())?;
        let written = handle
            .seek(SeekFrom::Start(self.length))
            .and_then(|_| handle.write_all(data))
            .and_then(|()| handle.flush());
        if let Err(error) = written {
            if let Err(cut) = handle.set_len(self.length) {
                crate::lifecycle::hub_log(&format!("upload file not cut back: {cut}"));
            }
            return Err(error);
        }
        self.length += u64::try_from(data.len()).unwrap_or(u64::MAX);
        Ok(())
    }
}

// TempPath drop ignores a failed delete (the sweep at start clears it)
impl Drop for UploadFile {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && let Err(error) = path.close()
        {
            crate::lifecycle::hub_log(&format!("upload file not deleted: {error}"));
        }
    }
}

// Required upload_id (else -32602 before any file)
fn upload_id(id: &RpcId, params: Option<&Value>) -> Result<UploadId, Box<RpcResponse>> {
    param_u64(params, "upload_id").map(UploadId).ok_or_else(|| {
        Box::new(invalid_params(
            id.clone(),
            "upload_id must be a non-negative integer",
        ))
    })
}

/// `image` (or `elf`) text or an upload, exactly one
///
/// The upload is looked up on the caller's connection here, so an
/// unknown one is refused before any session read
pub(super) fn image_source(
    caller: Caller<'_>,
    id: &RpcId,
    params: Option<&Value>,
    image: &str,
) -> Result<super::flash::ImageSource, Box<RpcResponse>> {
    let given = |name| {
        params
            .and_then(|params| params.get(name))
            .is_some_and(|value| !value.is_null())
    };
    match (given(image), given("upload")) {
        (true, false) => Ok(super::flash::ImageSource::Base64(required_str(
            id, params, image,
        )?)),
        (false, true) => {
            let upload = param_u64(params, "upload").map(UploadId).ok_or_else(|| {
                Box::new(invalid_params(
                    id.clone(),
                    "upload must be a non-negative integer",
                ))
            })?;
            caller
                .state
                .uploads
                .get(caller.credential.connection_id(), upload)
                .map(|found| super::flash::ImageSource::Upload(upload, found))
                .map_err(|refused| Box::new(refused.reply(id.clone(), caller.method)))
        }
        (true, true) | (false, false) => Err(Box::new(invalid_params(
            id.clone(),
            format!("give exactly one of {image} or upload"),
        ))),
    }
}

// Upload call run off the async threads, on the caller's connection
fn upload_job(
    caller: Caller<'_>,
    id: RpcId,
    run: impl FnOnce(&RpcState, ConnectionId) -> Result<Value, UploadRefusal> + Send + 'static,
) -> Dispatched {
    let state = caller.state.clone();
    let connection = caller.credential.connection_id();
    let method = caller.method;
    Dispatched::Blocking {
        id: id.clone(),
        job: Box::new(move || {
            Blocked::Reply(match run(&state, connection) {
                Ok(result) => RpcResponse::success(id, result),
                Err(refused) => refused.reply(id, method),
            })
        }),
    }
}

/// `upload.create`: one empty file for the caller's connection
pub(super) fn create_job(caller: Caller<'_>, request: RpcRequest) -> Dispatched {
    upload_job(caller, request.id, |state, connection| {
        let dir = state.images.path().map_err(UploadRefusal::Staging)?;
        let upload_id = state.uploads.create(&dir, connection)?;
        Ok(encoded(&UploadCreated { upload_id }))
    })
}

/// `upload.append`: params checked here, piece decoded in the job
pub(super) fn append_job(caller: Caller<'_>, request: RpcRequest) -> Dispatched {
    let (id, mut params) = (request.id, request.params);
    let parsed = upload_id(&id, params.as_ref()).and_then(|upload| {
        let offset = param_u64(params.as_ref(), "offset").ok_or_else(|| {
            Box::new(invalid_params(
                id.clone(),
                "offset must be a non-negative integer",
            ))
        })?;
        // Text taken out of the params (never copied)
        let data = params
            .as_mut()
            .and_then(|params| params.get_mut("data"))
            .map(Value::take);
        match data {
            Some(Value::String(data)) => Ok((upload, offset, data)),
            _ => Err(Box::new(invalid_params(
                id.clone(),
                "data must be a string",
            ))),
        }
    });
    let (upload, offset, data) = match parsed {
        Ok(parsed) => parsed,
        Err(refused) => return (*refused).into(),
    };
    drop(params);
    upload_job(caller, id, move |state, connection| {
        let bytes = BASE64
            .decode(data)
            .map_err(|error| UploadRefusal::Request(format!("data is not base64: {error}")))?;
        let length = state.uploads.append(connection, upload, offset, &bytes)?;
        Ok(encoded(&UploadAppended { length }))
    })
}

/// `upload.discard`: the upload leaves the caller's connection
pub(super) fn discard_job(caller: Caller<'_>, request: RpcRequest) -> Dispatched {
    let upload = match upload_id(&request.id, request.params.as_ref()) {
        Ok(upload) => upload,
        Err(refused) => return (*refused).into(),
    };
    upload_job(caller, request.id, move |state, connection| {
        state.uploads.discard(connection, upload)?;
        Ok(encoded(&UploadDiscarded { upload_id: upload }))
    })
}
