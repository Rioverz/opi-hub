//! opi-hub connection (connect, negotiate, typed calls)

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::Duration;

use opi_crash::private::{FolderKind, FolderRefusal, PrivateFolder};
use opi_identity::Fingerprint;
use opi_protocol::{
    CONNECT_BOUND, Call, CallBound, ErrorReason, GetSessionStatus, HubBounds, HubNegotiate,
    HubNegotiateParams, HubNegotiateResult, HubStopCause, JSONRPC_VERSION, Liveness,
    MAX_REQUEST_MESSAGE_BYTES, Method, MethodBudgets, OPERATOR_TOKEN_FILE, PENDING_REQUEST_LIMIT,
    RPC_API_VERSION, RpcErrorData, RpcId, RpcRequest, RunState, SessionAttach, SessionAttachParams,
    SessionAttachResult, SessionId, SessionReadParams, SessionSnapshot, SessionSubscribe,
    TargetTransport, UploadDiscard, UploadDiscardParams, UploadId, honours_start_within,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, RwLock, Semaphore, mpsc, oneshot};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::http::StatusCode;

use crate::budgets::{self, BoundsSource, CallBudgets};
use crate::error::{ClientError, Fault};
use crate::events::Events;
use crate::pinned::{self, KeySource};
use crate::reader::{self, Command, Route};
use crate::session::Session;

/// Max calls in flight (opi-hub pending limit, handled one excluded)
///
/// Further calls wait for a free slot
const MAX_IN_FLIGHT: usize = PENDING_REQUEST_LIMIT;

/// Default client name
const DEFAULT_NAME: &str = "opi-client";

// Client id within process (for call with events)
static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// Call bound a send takes (method bound, or flash bound with its step)
#[derive(Debug, Clone, Copy)]
pub(crate) enum Bound {
    Method,
    Flash(Option<Duration>),
}

/// Call budgets each session status advertised (None: negotiate bounds)
///
/// Shared with the reader task, which learns them from state notices
#[derive(Debug)]
pub(crate) struct SessionBudgets {
    compiled: HubBounds,
    sessions: std::sync::Mutex<HashMap<SessionId, Option<Arc<CallBudgets>>>>,
}

impl SessionBudgets {
    pub(crate) fn new(compiled: HubBounds) -> Self {
        Self {
            compiled,
            sessions: std::sync::Mutex::default(),
        }
    }

    // Lock held only for a map read or write (never across an await)
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<SessionId, Option<Arc<CallBudgets>>>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Learn a session status (wire value), a detached session leaves the map
    ///
    /// Undecodable `call_budgets` member dropped, negotiate bounds stay
    pub(crate) fn learn(&self, status: &mut Value) {
        let Some(session) = status
            .get("session_id")
            .and_then(|id| SessionId::deserialize(id).ok())
        else {
            return;
        };
        if matches!(
            status.get("run_state").map(RunState::deserialize),
            Some(Ok(RunState::Detached))
        ) {
            self.forget(session);
            return;
        }
        let member = status
            .as_object_mut()
            .and_then(|status| status.remove("call_budgets"));
        let usable = member.filter(|member| MethodBudgets::deserialize(member).is_ok());
        let budgets = usable.as_ref().and_then(|member| {
            let budgets = budgets::advertised(self.compiled, Some(member));
            (*budgets.source() == BoundsSource::Hub).then_some(budgets)
        });
        if let (Some(member), Some(status)) = (usable, status.as_object_mut()) {
            status.insert("call_budgets".to_owned(), member);
        }
        self.map().insert(session, budgets.map(Arc::new));
    }

    /// Drop a session that ended
    pub(crate) fn forget(&self, session: SessionId) {
        self.map().remove(&session);
    }

    /// Keep only the sessions a `session.list` result still holds
    pub(crate) fn keep_only(&self, listed: &[SessionId]) {
        self.map().retain(|session, _| listed.contains(session));
    }

    // Session status already read (budgets or none)
    fn knows(&self, session: SessionId) -> bool {
        self.map().contains_key(&session)
    }

    // Own budgets of a session (None when it has none)
    fn budgets(&self, session: SessionId) -> Option<Arc<CallBudgets>> {
        self.map().get(&session)?.clone()
    }
}

// Methods whose hub time grows with the probe clock (status read first)
fn clocked(method: Method) -> bool {
    matches!(
        method,
        Method::DebugReadMemory | Method::DebugWriteMemory | Method::RttSubscribe
    )
}

/// Frame observer (direction and frame text)
pub(crate) type Observer = Arc<dyn Fn(Direction, &str) + Send + Sync>;

/// Frame direction (for observer)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Sent,
    Received,
}

/// Connect options
///
/// Default uses opi-hub liveness and waits, no observer, name opi-client
/// Non-exhaustive (start from default, set needed fields)
#[derive(Clone)]
#[non_exhaustive]
pub struct Options {
    /// opi-hub liveness values
    ///
    /// Only read timeout and close bound are used
    /// No frame for read timeout fails all calls (connection closed)
    /// Close frame may take up to close bound
    pub liveness: Liveness,
    /// Handshake wait from TCP accept (TLS and WebSocket upgrade)
    /// The TCP connect before it has its own bound
    pub connect_bound: Duration,
    /// Compiled call bounds, used when the hub advertises none
    ///
    /// A call past its bound fails with Timeout (connection open): timed
    /// from its send plus its start deadline when the hub honours one,
    /// else as the oldest unanswered call
    /// Set opi-hub values (shorter gives up before opi-hub answers)
    pub bounds: HubBounds,
    /// Called with every text frame sent and received
    ///
    /// Runs on reader task (return fast, no reply or pong meanwhile)
    pub observer: Option<Observer>,
    /// Client id sent on each call (display label, not authority)
    pub name: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            liveness: Liveness::DEFAULT,
            connect_bound: CONNECT_BOUND,
            bounds: HubBounds::FROZEN,
            observer: None,
            name: DEFAULT_NAME.to_owned(),
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Options")
            .field("liveness", &self.liveness)
            .field("connect_bound", &self.connect_bound)
            .field("bounds", &self.bounds)
            .field("observer", &self.observer.is_some())
            .field("name", &self.name)
            .finish()
    }
}

/// Negotiated hub connection (drop closes it)
#[derive(Debug)]
pub struct Client {
    commands: mpsc::UnboundedSender<Command>,
    slots: Arc<Semaphore>,
    next_id: AtomicI64,
    name: String,
    bounds: HubBounds,
    id: u64,
    /// opi-hub connection id (once attach or control call reports it)
    connection_id: OnceLock<u64>,
    /// Call bounds of this connection (set by the negotiate answer)
    budgets: OnceLock<CallBudgets>,
    /// opi-hub honours a request start deadline (set by the negotiate answer)
    start_within: OnceLock<bool>,
    /// Call bounds of each session at its probe clock
    sessions: Arc<SessionBudgets>,
    /// Read guard per mutating call (write guard in call with events)
    mutating: RwLock<()>,
    subscribed: Arc<AtomicBool>,
    /// opi-hub stop that ended the connection (set before waiting calls fail)
    stopped: Arc<OnceLock<HubStopCause>>,
    /// Held by subscribe in flight (hidden subscribe waits for tool)
    ///
    /// Second subscribe moves opi-hub read position past unsent events
    subscribing: Mutex<()>,
    /// Uploads dropped without a discard (sent before the next call)
    owed_discards: std::sync::Mutex<Vec<UploadId>>,
}

/// Open WebSocket and negotiate API version
///
///   endpoint: ws URL
///   return:   timeout past connect bound, origin rejected on 403
#[cfg(test)]
pub(crate) async fn connect(endpoint: &str, options: Options) -> Result<Client, ClientError> {
    let handshake = tokio_tungstenite::connect_async(endpoint);
    let (socket, _) = tokio::time::timeout(options.connect_bound, handshake)
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(refused)?;
    negotiated(socket, options).await
}

// Reader task and API negotiation on an open socket (both connects)
pub(crate) async fn negotiated<S>(
    socket: WebSocketStream<S>,
    options: Options,
) -> Result<Client, ClientError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (commands, receiver) = mpsc::unbounded_channel();
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let name = options.name.clone();
    let bounds = options.bounds;
    let subscribed = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(OnceLock::new());
    let sessions = Arc::new(SessionBudgets::new(bounds));
    tokio::spawn(reader::run(
        socket,
        receiver,
        Arc::clone(&slots),
        options,
        Route::none(),
        Arc::clone(&subscribed),
        (Arc::clone(&stopped), Arc::clone(&sessions)),
    ));
    let client = Client {
        commands,
        slots,
        next_id: AtomicI64::new(1),
        name,
        bounds,
        id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
        connection_id: OnceLock::new(),
        budgets: OnceLock::new(),
        start_within: OnceLock::new(),
        sessions,
        mutating: RwLock::new(()),
        subscribed,
        stopped,
        subscribing: Mutex::new(()),
        owed_discards: std::sync::Mutex::default(),
    };
    let params = HubNegotiateParams {
        client_api_version: RPC_API_VERSION.to_owned(),
    };
    client.call::<HubNegotiate>(params).await?;
    Ok(client)
}

// opi-hub refuses disallowed origin with HTTP 403 (reason as body)
// An empty body counts as none
pub(crate) fn refused(error: tungstenite::Error) -> ClientError {
    match error {
        tungstenite::Error::Http(response) if response.status() == StatusCode::FORBIDDEN => {
            let message = response
                .body()
                .as_deref()
                .filter(|body| !body.is_empty())
                .map_or_else(
                    || "opi-hub refused the handshake (HTTP 403)".to_owned(),
                    |body| String::from_utf8_lossy(body).into_owned(),
                );
            let reason = ErrorReason::OriginRejected;
            ClientError::Hub {
                code: reason.code(),
                message,
                data: Some(Box::new(reason.error_data(None, RpcErrorData::default()))),
                raw_data: None,
            }
        }
        error => ClientError::transport(error),
    }
}

/// Connect to the hub at a URL with the key in its run folder
///
///   return: access error for an unsafe or unreadable key file,
///           a refused key or a hub that fails the key check
/// Connect bound per try, a second try after a hub restart
pub async fn connect_pinned(
    url: &str,
    run_dir: &Path,
    options: Options,
) -> Result<Client, ClientError> {
    pinned::connect_with_key(
        KeySource::RunFolder {
            run_dir,
            url: Some(url),
        },
        options,
    )
    .await
}

/// Connect to the hub published in a run folder with its key
///
/// Connect bound per try, a second try after a hub restart
pub async fn connect_discovered_pinned(
    run_dir: &Path,
    options: Options,
) -> Result<Client, ClientError> {
    pinned::connect_with_key(KeySource::RunFolder { run_dir, url: None }, options).await
}

/// Connect to the hub at a URL with the key in a file named by path
///
///   return: access error for an unsafe, unreadable or foreign key
///           file, a refused key or a hub that fails the key check
/// Connect bound per try, the file checked and read on each try
pub async fn connect_key_file(
    url: &str,
    key_file: &Path,
    options: Options,
) -> Result<Client, ClientError> {
    pinned::connect_with_key(
        KeySource::Named {
            url,
            path: key_file,
        },
        options,
    )
    .await
}

/// Connect to the hub at a URL with a key file and the saved pins
///
///   return: as the key file connect, plus the saved-pin form
///           and the store error
/// The pin saved for the file wins over its certificate
pub async fn connect_key_file_with_pins(
    url: &str,
    key_file: &Path,
    state_dir: &Path,
    options: Options,
) -> Result<Client, ClientError> {
    pinned::connect_with_key(
        KeySource::Pinned {
            url,
            path: key_file,
            state_dir,
        },
        options,
    )
    .await
}

/// Where a trust call takes the hub key from
#[derive(Debug, Clone)]
pub enum TrustSource {
    /// A fingerprint the user read from the hub
    Fingerprint(Fingerprint),
    /// A certificate file holding one PEM certificate
    Certificate(PathBuf),
}

/// Prove the hub at a URL holds a key, then save it for a key file
///
///   return: the saved pin, or an access error (nothing saved)
/// One TLS handshake under the connect bound, no token sent
pub async fn trust_key_file(
    url: &str,
    key_file: &Path,
    source: &TrustSource,
    state_dir: &Path,
    options: Options,
) -> Result<Fingerprint, ClientError> {
    pinned::trust_key_file(url, key_file, source, state_dir, options).await
}

/// Operator token the hub wrote in its run dir
///
/// A forced `hub.stop` sends it to force as the hub operator
/// Read through the run folder checked read-only, nothing changed
pub fn read_operator_token(run_dir: &Path) -> Result<String, TokenUnread> {
    let path = run_dir.join(OPERATOR_TOKEN_FILE);
    let read = PrivateFolder::check_read_only(run_dir, FolderKind::Run)
        .and_then(|folder| folder.read_existing(OPERATOR_TOKEN_FILE));
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(FolderRefusal::Io(source)) => return Err(TokenUnread { path, source }),
        Err(refusal) => {
            let refused = pinned::refused_access(refusal, &path);
            return Err(TokenUnread {
                path,
                source: std::io::Error::new(std::io::ErrorKind::PermissionDenied, refused),
            });
        }
    };
    match String::from_utf8(bytes) {
        Ok(token) => Ok(token.trim_end().to_owned()),
        Err(error) => Err(TokenUnread {
            path,
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, error),
        }),
    }
}

/// Operator token file missing or unreadable (caller says so)
#[derive(Debug, thiserror::Error)]
#[error("operator token at {} not read: {source}", path.display())]
pub struct TokenUnread {
    pub path: PathBuf,
    #[source]
    pub source: std::io::Error,
}

impl Client {
    /// Send call and wait for answer
    ///
    /// Answered in turn (dropped call reply discarded)
    /// Does not wait for call with events (Session methods do)
    /// Flash gets no progress clock restart (use Session program)
    /// Flash bound assumes no step (Session program reads it)
    pub async fn call<C: Call>(&self, params: C::Params) -> Result<C::Result, ClientError> {
        self.call_for::<C>(params, None, Bound::Method).await
    }

    // Call with session whose flash progress restarts clock
    pub(crate) async fn call_for<C: Call>(
        &self,
        params: C::Params,
        progress: Option<SessionId>,
        bound: Bound,
    ) -> Result<C::Result, ClientError> {
        self.send::<C>(params, None, progress, bound).await
    }

    /// Attach and hold as this client name
    ///
    /// Speed asks the hub for a probe clock in kHz
    /// No speed keeps the driver clock
    /// Status speed is the clock the driver reported at attach (asked or not)
    /// Its calls then take the session's budgets at that clock
    ///
    ///   return: session handle and attach result
    pub async fn attach(
        &self,
        probe: &str,
        target: Option<&str>,
        transport: Option<TargetTransport>,
        under_reset: bool,
        speed_khz: Option<u32>,
    ) -> Result<(Session<'_>, SessionAttachResult), ClientError> {
        let ask = AttachAsk {
            hold: true,
            under_reset,
            speed_khz,
            semihosting: false,
        };
        self.attach_held(probe, target, transport, ask).await
    }

    /// Attach and hold with the semihosting console on, as `attach`
    ///
    /// The worker answers the firmware's console calls while the core runs
    /// A probe already in a session without the console is refused
    pub async fn attach_semihosting(
        &self,
        probe: &str,
        target: Option<&str>,
        transport: Option<TargetTransport>,
        under_reset: bool,
        speed_khz: Option<u32>,
    ) -> Result<(Session<'_>, SessionAttachResult), ClientError> {
        let ask = AttachAsk {
            hold: true,
            under_reset,
            speed_khz,
            semihosting: true,
        };
        self.attach_held(probe, target, transport, ask).await
    }

    async fn attach_held(
        &self,
        probe: &str,
        target: Option<&str>,
        transport: Option<TargetTransport>,
        ask: AttachAsk,
    ) -> Result<(Session<'_>, SessionAttachResult), ClientError> {
        let result = self.send_attach(probe, target, transport, ask).await?;
        // Controller is this connection (held probe refuses other attach)
        if let Some(controller) = &result.status.controller {
            self.learned(controller.connection_id);
        }
        Ok((self.session(result.status.session_id), result))
    }

    /// Attach without hold (observe only)
    ///
    /// Probe without session gets a Free one, else it is joined
    /// Mismatched target or transport is refused
    /// Learns no connection id
    ///
    /// Speed asks the hub for a probe clock in kHz
    /// No speed keeps the driver clock
    /// Status speed is the session clock the driver reported at attach
    /// A speed on a probe already in a session is refused
    ///
    /// Never asks for semihosting: on a session without it, a semihosting
    /// read is refused with "semihosting is off for this session"
    pub async fn attach_to_watch(
        &self,
        probe: &str,
        target: Option<&str>,
        transport: Option<TargetTransport>,
        speed_khz: Option<u32>,
    ) -> Result<(Session<'_>, SessionAttachResult), ClientError> {
        let ask = AttachAsk {
            hold: false,
            under_reset: false,
            speed_khz,
            semihosting: false,
        };
        let result = self.send_attach(probe, target, transport, ask).await?;
        Ok((self.session(result.status.session_id), result))
    }

    async fn send_attach(
        &self,
        probe: &str,
        target: Option<&str>,
        transport: Option<TargetTransport>,
        ask: AttachAsk,
    ) -> Result<SessionAttachResult, ClientError> {
        let params = SessionAttachParams {
            client_id: Some(self.name.clone()),
            probe: probe.to_owned(),
            target: target.map(str::to_owned),
            transport,
            hold: ask.hold,
            under_reset: ask.under_reset,
            speed_khz: ask.speed_khz,
            semihosting: ask.semihosting,
        };
        self.call::<SessionAttach>(params).await
    }

    /// Handle for a session not attached here (observer or listed)
    pub fn session(&self, id: SessionId) -> Session<'_> {
        Session::new(self, id)
    }

    /// Subscribe (snapshot, then events after its seq)
    ///
    /// Later subscribe ends this stream
    pub async fn subscribe(&self) -> Result<(SessionSnapshot, Events), ClientError> {
        let (route, events) = Route::open();
        let _subscribing = self.subscribing.lock().await;
        let snapshot = self
            .send::<SessionSubscribe>((), Some(route), None, Bound::Method)
            .await?;
        Ok((snapshot, events))
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn connection_id(&self) -> Option<u64> {
        self.connection_id.get().copied()
    }

    // Record hub-reported connection id (first one kept)
    pub(crate) fn learned(&self, connection_id: u64) {
        self.connection_id.set(connection_id).ok();
    }

    /// Where the call bounds of this connection come from
    pub fn bounds_source(&self) -> &BoundsSource {
        self.budgets
            .get()
            .map_or(&budgets::NOT_NEGOTIATED, CallBudgets::source)
    }

    // Call bound: session budgets, else negotiate ones, else compiled
    pub(crate) fn call_bound(
        &self,
        method: Method,
        step: Option<Duration>,
        session: Option<SessionId>,
    ) -> Option<CallBound> {
        if let Some(budgets) = session.and_then(|session| self.sessions.budgets(session)) {
            return budgets.call_bound(method, step);
        }
        match (self.budgets.get(), method) {
            (Some(budgets), _) => budgets.call_bound(method, step),
            (None, Method::FlashProgram | Method::FlashErase) => {
                Some(self.bounds.flash_call_bound(step))
            }
            (None, _) => self.bounds.call_bound(method),
        }
    }

    pub(crate) fn mutating(&self) -> &RwLock<()> {
        &self.mutating
    }

    // Subscribe if needed (drop-all route, after tool subscribe)
    pub(crate) async fn ensure_subscribed(&self) -> Result<(), ClientError> {
        let _subscribing = self.subscribing.lock().await;
        if !self.subscribed.load(Ordering::Relaxed) {
            self.send::<SessionSubscribe>((), Some(Route::none()), None, Bound::Method)
                .await?;
        }
        Ok(())
    }

    // Connection gone: HubStopped after a hub stop, else Closed
    fn gone(&self) -> ClientError {
        self.stopped.get().map_or(ClientError::Closed, |cause| {
            ClientError::HubStopped(cause.clone())
        })
    }

    // Extra route for all notifications (until dropped or next tap)
    pub(crate) fn tap(&self) -> Result<Events, ClientError> {
        let (route, events) = Route::open();
        self.commands
            .send(Command::Tap(route))
            .map_err(|_| self.gone())?;
        Ok(events)
    }

    // Upload dropped without a discard (sent before the next call)
    pub(crate) fn owe_discard(&self, upload: UploadId) {
        self.owed().push(upload);
    }

    fn owed(&self) -> std::sync::MutexGuard<'_, Vec<UploadId>> {
        self.owed_discards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    // Owed discards, taken out at once (lock never held over an await)
    // Their answers never change the call they go before
    async fn send_owed_discards(&self) {
        let owed = std::mem::take(&mut *self.owed());
        for upload_id in owed {
            let params = UploadDiscardParams {
                upload_id,
                client_id: Some(self.name.clone()),
            };
            Box::pin(self.send_now::<UploadDiscard>(params, None, None, Bound::Method))
                .await
                .ok();
        }
    }

    // Send call after the owed discards
    async fn send<C: Call>(
        &self,
        params: C::Params,
        route: Option<Route>,
        progress: Option<SessionId>,
        bound: Bound,
    ) -> Result<C::Result, ClientError> {
        self.send_owed_discards().await;
        self.send_now::<C>(params, route, progress, bound).await
    }

    // Send call (route installed at result, progress session)
    // Owed discards are not sent here (a discard never adds to them)
    async fn send_now<C: Call>(
        &self,
        params: C::Params,
        route: Option<Route>,
        progress: Option<SessionId>,
        bound: Bound,
    ) -> Result<C::Result, ClientError> {
        let method = C::METHOD;
        let encode = |source| ClientError::transport(Fault::Params { method, source });
        let params = serde_json::to_value(params).map_err(encode)?;
        // Session named in the call params
        let session = params
            .get("session_id")
            .and_then(|id| SessionId::deserialize(id).ok());
        // A clocked call on a session never seen reads its status first
        if let Some(session) =
            session.filter(|&session| clocked(method) && !self.sessions.knows(session))
        {
            let status = SessionReadParams {
                session_id: session,
            };
            Box::pin(self.send_now::<GetSessionStatus>(status, None, None, Bound::Method))
                .await
                .ok();
        }
        let bound = match bound {
            Bound::Method => self.call_bound(C::METHOD, None, session),
            Bound::Flash(step) => self.call_bound(C::METHOD, step, session),
        };
        // Start deadline only on a bounded call the hub honours it on
        let start_within = bound
            .filter(|_| self.start_within.get() == Some(&true) && honours_start_within(method))
            .map(|bound| bound.limit);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = RpcRequest {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RpcId::Number(id),
            method: method.name().to_owned(),
            // Unit params encode as null (send no params member)
            params: (!params.is_null()).then_some(params),
            start_within_ms: start_within
                .map(|start_within| u64::try_from(start_within.as_millis()).unwrap_or(u64::MAX)),
        };
        let text = serde_json::to_string(&request).map_err(encode)?;
        // Longer text would end the connection at opi-hub
        if text.len() > MAX_REQUEST_MESSAGE_BYTES {
            return Err(ClientError::transport(Fault::TooLong {
                method,
                size: text.len(),
                limit: MAX_REQUEST_MESSAGE_BYTES,
            }));
        }
        let slot = Arc::clone(&self.slots)
            .acquire_owned()
            .await
            .map_err(|_| self.gone())?;
        let (reply, answer) = oneshot::channel();
        let progress = progress.filter(|_| bound.is_some_and(|bound| bound.restarts_on_progress));
        self.commands
            .send(Command::Call {
                id,
                text,
                slot,
                reply,
                route,
                bound,
                progress,
                start_within,
            })
            .map_err(|_| self.gone())?;
        let mut result = answer.await.map_err(|_| self.gone())??;
        if C::METHOD == Method::HubNegotiate {
            // Taken first, so a bad member never fails or hides a refusal
            let member = result
                .as_object_mut()
                .and_then(|result| result.remove("budgets"));
            self.refused(&result).await?;
            self.budgets
                .set(budgets::advertised(self.bounds, member.as_ref()))
                .ok();
            let honoured = result.get("start_within").and_then(Value::as_bool);
            self.start_within.set(honoured == Some(true)).ok();
        }
        self.learn(method, session, &mut result);
        C::Result::deserialize(result)
            .map_err(|source| ClientError::transport(Fault::Result { method, source }))
    }

    // Learn session budgets from a status result, forget on detach
    fn learn(&self, method: Method, session: Option<SessionId>, result: &mut Value) {
        if method == Method::SessionAttach
            && let Some(status) = result.get_mut("status")
        {
            self.sessions.learn(status);
        } else if method == Method::SessionStatus {
            self.sessions.learn(result);
        } else if method == Method::SessionList
            && let Some(statuses) = result.get_mut("sessions").and_then(Value::as_array_mut)
        {
            for status in statuses.iter_mut() {
                self.sessions.learn(status);
            }
            let listed: Vec<SessionId> = statuses
                .iter()
                .filter_map(|status| SessionId::deserialize(status.get("session_id")?).ok())
                .collect();
            self.sessions.keep_only(&listed);
        } else if method == Method::SessionDetach
            && let Some(session) = session
        {
            self.sessions.forget(session);
        }
    }

    /// Close connection (waiting and later calls fail with Closed)
    pub async fn close(&self) {
        let (done, closed) = oneshot::channel();
        if self.commands.send(Command::Close { done }).is_ok() {
            closed.await.ok();
        }
    }

    // Close on refused negotiation (live Client always negotiated)
    async fn refused(&self, result: &Value) -> Result<(), ClientError> {
        match HubNegotiateResult::deserialize(result) {
            Ok(answer) if !answer.accepted => {
                self.close().await;
                Err(ClientError::Incompatible {
                    api_version: answer.api_version,
                    min_client_api_version: answer.min_client_api_version,
                })
            }
            Ok(_) | Err(_) => Ok(()),
        }
    }
}

// Attach choices besides probe, target and transport
struct AttachAsk {
    hold: bool,
    under_reset: bool,
    speed_khz: Option<u32>,
    semihosting: bool,
}
