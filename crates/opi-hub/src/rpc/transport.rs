//! RPC server (connections, links and events pushed to clients)

use std::io::ErrorKind;
use std::time::Duration;

use super::hub::{
    StopStages, blocking, decide_as_signal, stop_workers, wait_count, wait_replies_owed,
    wait_slots_idle, wait_started_flashes,
};
#[cfg(any(test, feature = "test-support"))]
use super::test_hub::TestAccess;
use super::upgrade::{Admission, HubStream, admit};
use super::*;
use crate::ConnectionId;
use crate::action_log::{ActionLine, ActionLog};
use crate::lifecycle::HubAccess;
// Queue limit for requests read during a resolution, command or send
// Drop client over limit and its resolution (socket always read)
use opi_protocol::PENDING_REQUEST_LIMIT;

type Reader = SplitStream<WebSocketStream<HubStream>>;
type Writer = SplitSink<WebSocketStream<HubStream>, Message>;

#[derive(Debug, Clone, Default)]
pub struct OriginPolicy {
    allowed: HashSet<String>,
}

impl OriginPolicy {
    pub fn new(allowed: impl IntoIterator<Item = String>) -> Self {
        Self {
            allowed: allowed.into_iter().collect(),
        }
    }

    pub fn allows(&self, origin: Option<&str>) -> bool {
        origin.is_none_or(|origin| self.allowed.contains(origin))
    }
}

#[derive(Debug, Clone)]
pub struct HubServer {
    endpoint: EndpointConfig,
    origins: OriginPolicy,
    state: RpcState,
    status_poll: Option<std::time::Duration>,
    liveness: Liveness,
    send_buffer: Option<u32>,
    access: Option<Arc<HubAccess>>,
    // Folders of the access a test server wrote, kept for its life
    #[cfg(any(test, feature = "test-support"))]
    test_access: Option<Arc<TestAccess>>,
    #[cfg(test)]
    accept_fault: Option<ErrorKind>,
    #[cfg(test)]
    accept_peer: Option<SocketAddr>,
    #[cfg(test)]
    stop_hold: Option<Arc<tokio::sync::Notify>>,
    #[cfg(test)]
    stop_line: Option<Arc<std::sync::OnceLock<String>>>,
}

/// Wait before the next accept after a non-connection error
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_secs(1);

// opi-hub listener (test build can fail or re-address its next accept)
struct Listening {
    listener: TcpListener,
    #[cfg(test)]
    fault: Option<ErrorKind>,
    #[cfg(test)]
    peer: Option<SocketAddr>,
}

impl Listening {
    async fn accept(&mut self) -> std::io::Result<(TcpStream, SocketAddr)> {
        #[cfg(test)]
        if let Some(kind) = self.fault.take() {
            return Err(kind.into());
        }
        let (stream, peer) = self.listener.accept().await?;
        #[cfg(test)]
        let peer = self.peer.take().unwrap_or(peer);
        Ok((stream, peer))
    }
}

// Pause before the next accept (none for a connection error)
pub(crate) fn accept_pause(kind: ErrorKind) -> Option<Duration> {
    match kind {
        // Connection error is one peer only (log and accept again at once)
        ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset
        | ErrorKind::Interrupted => None,
        _ => Some(ACCEPT_ERROR_PAUSE),
    }
}

// Log an accept error and give its pause
fn accept_failed(error: &std::io::Error) -> Option<Duration> {
    let pause = accept_pause(error.kind());
    crate::lifecycle::hub_log(&format!(
        "opi-hub: accept failed ({:?}): {error}; {}",
        error.kind(),
        if pause.is_some() {
            "retrying after the pause"
        } else {
            "retrying"
        }
    ));
    pause
}

// Listen backlog as TcpListener::bind (mio uses std value)
// Own send buffer listener differs in nothing else
pub(crate) const LISTEN_BACKLOG: u32 = 128;

#[derive(Debug)]
pub struct HubServerTask {
    local_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    // Raised at stop notice stage (each connection closes)
    closing: watch::Sender<bool>,
    join: JoinHandle<()>,
    poller: Option<StatusPoller>,
    state: RpcState,
    #[cfg(any(test, feature = "test-support"))]
    test_access: Option<Arc<TestAccess>>,
    #[cfg(test)]
    stop_hold: Option<Arc<tokio::sync::Notify>>,
    #[cfg(test)]
    stop_line: Option<Arc<std::sync::OnceLock<String>>>,
}

impl HubServer {
    /// opi-hub that serves TLS 1.3 with this identity and owner token only
    pub fn new(
        endpoint: EndpointConfig,
        origins: OriginPolicy,
        state: RpcState,
        access: HubAccess,
    ) -> Self {
        Self::with_access(endpoint, origins, state, Some(Arc::new(access)))
    }

    /// Plain WebSocket opi-hub with no TLS and no token, tests only
    #[cfg(any(test, feature = "test-support"))]
    pub fn plain(endpoint: EndpointConfig, origins: OriginPolicy, state: RpcState) -> Self {
        Self::with_access(endpoint, origins, state, None)
    }

    /// TLS opi-hub with its access written to temp folders
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test(
        endpoint: EndpointConfig,
        origins: OriginPolicy,
        state: RpcState,
    ) -> Result<Self, crate::LifecycleError> {
        Self::with_test_access(endpoint, origins, state, None)
    }

    /// TLS opi-hub with its access.key written to this run folder
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test_in(
        endpoint: EndpointConfig,
        origins: OriginPolicy,
        state: RpcState,
        run_dir: &std::path::Path,
    ) -> Result<Self, crate::LifecycleError> {
        Self::with_test_access(endpoint, origins, state, Some(run_dir))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn with_test_access(
        endpoint: EndpointConfig,
        origins: OriginPolicy,
        state: RpcState,
        run_dir: Option<&std::path::Path>,
    ) -> Result<Self, crate::LifecycleError> {
        let (folders, access) = TestAccess::new(run_dir)?;
        let mut server = Self::new(endpoint, origins, state, access);
        server.test_access = Some(Arc::new(folders));
        Ok(server)
    }

    fn with_access(
        endpoint: EndpointConfig,
        origins: OriginPolicy,
        state: RpcState,
        access: Option<Arc<HubAccess>>,
    ) -> Self {
        Self {
            endpoint,
            origins,
            state,
            status_poll: None,
            liveness: Liveness::DEFAULT,
            send_buffer: None,
            access,
            #[cfg(any(test, feature = "test-support"))]
            test_access: None,
            #[cfg(test)]
            accept_fault: None,
            #[cfg(test)]
            accept_peer: None,
            #[cfg(test)]
            stop_hold: None,
            #[cfg(test)]
            stop_line: None,
        }
    }

    /// Fail the next WebSocket accept with this kind
    #[cfg(test)]
    #[must_use]
    pub(crate) fn accept_fault(mut self, kind: ErrorKind) -> Self {
        self.accept_fault = Some(kind);
        self
    }

    /// Give the next WebSocket accept this peer address
    #[cfg(test)]
    #[must_use]
    pub(crate) fn accept_peer(mut self, peer: SocketAddr) -> Self {
        self.accept_peer = Some(peer);
        self
    }

    /// Hold stop stage 1 (the abort) until `hold` is notified
    #[cfg(test)]
    #[must_use]
    pub(crate) fn stop_hold(mut self, hold: Arc<tokio::sync::Notify>) -> Self {
        self.stop_hold = Some(hold);
        self
    }

    /// Store the stop line of this hub in `line` as well as the hub log
    #[cfg(test)]
    #[must_use]
    pub(crate) fn stop_line(mut self, line: Arc<std::sync::OnceLock<String>>) -> Self {
        self.stop_line = Some(line);
        self
    }

    /// Poll every running session worker for status each `interval`
    ///
    /// Reports a halt the core makes by itself with no client call
    #[must_use]
    pub fn poll_status(mut self, interval: std::time::Duration) -> Self {
        self.status_poll = Some(interval);
        self
    }

    /// Replace [`Liveness::DEFAULT`] for every accepted connection
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn liveness(mut self, liveness: Liveness) -> Self {
        self.liveness = liveness;
        self
    }

    /// Set send buffer in bytes for every accepted connection
    ///
    /// Unset: OS default
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn send_buffer(mut self, bytes: u32) -> Self {
        self.send_buffer = Some(bytes);
        self
    }

    /// Replace [`opi_protocol::GDB_WRITE_STALL_BOUND`] for every GDB client
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn gdb_write_stall(mut self, bound: std::time::Duration) -> Self {
        self.state.gdb.write_stall = bound;
        self
    }

    /// Set send buffer in bytes for every accepted GDB client
    ///
    /// Unset: OS default
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn gdb_send_buffer(mut self, bytes: u32) -> Self {
        self.state.gdb.send_buffer = Some(bytes);
        self
    }

    /// GDB client write-stall bound
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-support"))]
    pub fn gdb_write_stall_bound(&self) -> std::time::Duration {
        self.state.gdb.write_stall
    }

    // Bind as TcpListener::bind (accepted sockets inherit send buffer)
    async fn listen_on(&self, candidate: SocketAddr) -> Result<TcpListener, std::io::Error> {
        let Some(bytes) = self.send_buffer else {
            return TcpListener::bind(candidate).await;
        };
        let socket = if candidate.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        #[cfg(not(windows))]
        socket.set_reuseaddr(true)?;
        socket.set_send_buffer_size(bytes)?;
        socket.bind(candidate)?;
        socket.listen(LISTEN_BACKLOG)
    }

    // First candidate that binds, one in use skipped unless exact
    pub(super) async fn bind_first(
        &self,
        candidates: Vec<SocketAddr>,
        exact: bool,
    ) -> Result<TcpListener, std::io::Error> {
        for candidate in candidates {
            match self.listen_on(candidate).await {
                Ok(bound) => return Ok(bound),
                Err(error) if !exact && error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => return Err(error),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "no opi-hub port available",
        ))
    }

    pub async fn spawn(&self) -> Result<HubServerTask, std::io::Error> {
        let candidates = self.endpoint.candidates().map_err(std::io::Error::other)?;
        let listener = self.bind_first(candidates, self.endpoint.exact).await?;
        let local_addr = listener.local_addr()?;
        if !local_addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "opi-hub must bind loopback",
            ));
        }
        let admission = Admission::new(
            self.origins.clone(),
            local_addr,
            self.access.clone(),
            self.state.actions().clone(),
        )
        .map_err(std::io::Error::other)?;
        let admission = Arc::new(admission);
        *self.state.facts.endpoint.lock().unwrap() = Some(local_addr);
        let poller = self
            .status_poll
            .map(|interval| StatusPoller::start(self.state.clone(), interval))
            .transpose()?;
        let state = self.state.clone();
        let liveness = self.liveness;
        let (shutdown, mut stopping) = watch::channel(false);
        // Clones, not subscribe, so a connection accepted later still sees it
        let (closing, closing_seen) = watch::channel(false);
        let mut listening = Listening {
            listener,
            #[cfg(test)]
            fault: self.accept_fault,
            #[cfg(test)]
            peer: self.accept_peer,
        };
        let join = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    changed = stopping.changed() => {
                        if changed.is_err() || *stopping.borrow() { break; }
                    }
                    accepted = listening.accept() => {
                        match accepted {
                            Ok((stream, peer)) if peer.ip().is_loopback() => {
                                clients.spawn(run_connection(
                                    stream,
                                    state.clone(),
                                    admission.clone(),
                                    liveness,
                                    closing_seen.clone(),
                                ));
                            }
                            Ok(_) => {}
                            Err(error) => {
                                if let Some(pause) = accept_failed(&error) {
                                    tokio::select! {
                                        changed = stopping.changed() => {
                                            if changed.is_err() || *stopping.borrow() { break; }
                                        }
                                        () = tokio::time::sleep(pause) => {}
                                    }
                                }
                            }
                        }
                    }
                    Some(_) = clients.join_next(), if !clients.is_empty() => {}
                }
            }
            clients.abort_all();
            while clients.join_next().await.is_some() {}
        });
        Ok(HubServerTask {
            local_addr,
            shutdown,
            closing,
            join,
            poller,
            state: self.state.clone(),
            #[cfg(any(test, feature = "test-support"))]
            test_access: self.test_access.clone(),
            #[cfg(test)]
            stop_hold: self.stop_hold.clone(),
            #[cfg(test)]
            stop_line: self.stop_line.clone(),
        })
    }
}

impl HubServerTask {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Run folder of the access a test server wrote, if any
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_run_dir(&self) -> Option<&std::path::Path> {
        self.test_access.as_deref().map(TestAccess::run_dir)
    }

    /// Wait until a client `hub.stop` is answered
    ///
    /// Main runs one stop path on this or Ctrl-C, whichever comes first
    pub async fn stop_requested(&self) {
        let mut stop = self.state.stop.subscribe();
        // Sender lives in state (never dropped here)
        let _ = stop.wait_for(|stop| *stop).await;
    }

    /// Serve until Ctrl-C (`signals`) or a client `hub.stop`, then stop
    ///
    /// Keeps reading `signals` for the whole stop, a later one is logged
    /// and changes nothing (the stop goes on)
    pub async fn run_until_stopped(self, mut signals: tokio::sync::mpsc::Receiver<()>) {
        tokio::select! {
            Some(()) = signals.recv() => {}
            () = self.stop_requested() => {}
        }
        let stop = self.shutdown();
        tokio::pin!(stop);
        loop {
            tokio::select! {
                () = &mut stop => return,
                Some(()) = signals.recv() => {
                    crate::lifecycle::hub_log("stop: another stop signal; the stop goes on");
                }
            }
        }
    }

    /// Stop the hub (a client `hub.stop` decided first, else Ctrl-C)
    ///
    /// Not decided: decides as a signal, so waits for a started flash
    /// Logs one `stop:` line with the time of each stage
    pub async fn shutdown(self) {
        let state = self.state.clone();
        let mut stages = StopStages::default();
        let flashes = blocking(&state, decide_as_signal).await.unwrap_or_default();
        let call_decision = state.lock().hub.call_decision();
        match call_decision {
            Some(took) => stages.mark_given("decision", took, "call".into()),
            None => stages.mark("decision"),
        }
        blocking(&state, move |state| wait_started_flashes(state, &flashes)).await;
        stages.mark("flash wait");
        if let Some(poller) = &self.poller {
            poller.signal_stop();
        }
        #[cfg(test)]
        if let Some(hold) = &self.stop_hold {
            hold.notified().await;
        }
        let slots = state.abort_for_stop();
        stages.mark("abort");
        let slots = blocking(&state, move |state| {
            stop_workers(state, &slots);
            slots
        })
        .await
        .unwrap_or_default();
        stages.mark("workers");
        let replies_until = std::time::Instant::now() + opi_protocol::STOP_REPLY_WAIT;
        blocking(&state, move |state| {
            wait_slots_idle(state, &slots, replies_until);
        })
        .await;
        stages.mark("commands");
        drop(state.lock().hub.close_all_sessions());
        stages.mark("sessions");
        if let Some(poller) = self.poller {
            poller.shutdown().await;
        }
        stages.mark("poller");
        blocking(&state, move |state| wait_replies_owed(state, replies_until)).await;
        stages.mark("replies");
        let notice_until = std::time::Instant::now() + opi_protocol::STOP_NOTICE_WAIT;
        let _ = self.closing.send(true);
        let (ws, gdb) = blocking(&state, move |state| {
            (
                wait_count(&state.ws_open, notice_until),
                wait_count(&state.gdb_open, notice_until),
            )
        })
        .await
        .unwrap_or_default();
        stages.mark_with("notice", format!("aborted {ws} ws, {gdb} gdb"));
        let _ = self.shutdown.send(true);
        let _ = self.join.await;
        stages.mark("server");
        // Write queued closes to session files before stop returns
        state.drain_session_logs().await;
        stages.mark("drain");
        let line = stages.line();
        #[cfg(test)]
        if let Some(slot) = &self.stop_line {
            let _ = slot.set(line.clone());
        }
        crate::lifecycle::hub_log(&line);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one loop reads each frame and dispatches it in order, its shutdown and blocking arms included"
)]
async fn run_connection(
    stream: TcpStream,
    state: RpcState,
    admission: Arc<Admission>,
    liveness: Liveness,
    closing: watch::Receiver<bool>,
) {
    let Some(websocket) = admit(stream, &admission).await else {
        return;
    };
    // Open until this task ends (stop notice stage waits for it)
    let _open = Counted::take(&state.ws_open);
    let credential = ConnectionCredential::issue();
    let connection = credential.connection_id();
    let mut link = Link::new(websocket, liveness);
    let mut negotiation = Negotiation::None;
    // Set by session.subscribe (events sent as they happen)
    // Between requests, in own command or resolution, after each reply
    let mut subscription: Option<Subscription> = None;
    let mut events = state.events.subscribe();
    let mut stop = StopWatch {
        stopping: state.stopping.subscribe(),
        closing,
    };
    // Job still running when the client went away
    let mut left: Option<LeftJob> = None;
    loop {
        let next = next_message(&state, &mut link, &mut events, &mut stop, &mut subscription);
        let (message, read) = match next.await {
            Next::Message(message, read) => (message, read),
            Next::Again => continue,
            Next::End => break,
        };
        let mut stop_after_reply = false;
        // Held until job or RTT read reply is delivered (stop waits for it)
        let mut owed = None;
        let finished = match message {
            Message::Text(text) => {
                match dispatch_at(&state, &credential, &mut negotiation, &text, read) {
                    Dispatched::Reply(response) => response.into(),
                    Dispatched::Shutdown { id, job } => {
                        owed = Some(Counted::take(&state.replies_owed));
                        let ran = run_shutdown_job(
                            id,
                            job,
                            &state,
                            &mut events,
                            &mut subscription,
                            &mut link,
                        )
                        .await;
                        let ran = reply_or_left(ran, &mut left);
                        let Some(response) = ran else { break };
                        // Stop only on success (a refusal leaves the hub running)
                        stop_after_reply = response.error.is_none();
                        response.into()
                    }
                    Dispatched::Blocking { id, job } => {
                        owed = Some(Counted::take(&state.replies_owed));
                        #[cfg(test)]
                        let job = held_job(state.lock().job_hold.take(), connection, job);
                        let ran = run_session_job(
                            id,
                            job,
                            &state,
                            &mut events,
                            &mut subscription,
                            &mut link,
                        )
                        .await;
                        let ran = reply_or_left(ran, &mut left);
                        let Some(response) = ran else { break };
                        response.into()
                    }
                    Dispatched::RttWait(wait) => {
                        owed = Some(Counted::take(&state.replies_owed));
                        let closing = &mut stop.closing;
                        let subscribed = subscription.as_mut();
                        let ran = rtt_wait(*wait, &mut events, subscribed, &mut link, closing);
                        let Some(response) = ran.await else { break };
                        response.into()
                    }
                    Dispatched::Resolve(job) => {
                        let closing = &mut stop.closing;
                        let subscribed = subscription.as_mut();
                        let ran = resolve_while_connected(
                            *job,
                            &mut link,
                            &mut events,
                            subscribed,
                            closing,
                        );
                        let Some(finished) = ran.await else { break };
                        finished
                    }
                }
            }
            Message::Binary(_) => binary_refusal().into(),
            // Only requests wait in pending
            Message::Ping(_) | Message::Pong(_) | Message::Close(_) | Message::Frame(_) => continue,
        };
        let delivered = deliver_noticed(&state, &mut link, finished, negotiation).await;
        drop(owed);
        // Stop only after reply (stop aborts unflushed, even if caller left)
        if stop_after_reply {
            state.request_stop();
        }
        if !delivered || !publish(&state, &mut events, subscription.as_mut(), &mut link).await {
            break;
        }
    }
    let closing = *stop.closing.borrow();
    close_at_end(&state, &mut link, closing).await;
    let disconnected = state.lock().hub.disconnect(connection);
    // Its uploads go (a job still running holds its own file)
    state.uploads.close(connection);
    // Log after lock release (writes cannot panic)
    if let Err(error) = disconnected {
        crate::lifecycle::hub_log(&format!(
            "opi-hub: connection {}: a session missed its disconnect events: {error}",
            connection.value()
        ));
    }
    end_connection(&state, connection, left);
    // Log via hub_log (test harness captures it, raw stderr mixes results)
    if let Some(cut) = link.cut.take() {
        crate::lifecycle::hub_log(&cut_line(connection.value(), &cut));
    }
}

// Blocking job still running after its client went away
struct LeftJob(Pin<Box<dyn Future<Output = ()> + Send>>);

impl LeftJob {
    fn new<T: Send + 'static>(work: tokio::task::JoinHandle<T>) -> Self {
        Self(Box::pin(async move {
            let _ = work.await;
        }))
    }
}

// Job reply, or None with the job kept in left once the client went
fn reply_or_left(
    ran: Result<RpcResponse, LeftJob>,
    left: &mut Option<LeftJob>,
) -> Option<RpcResponse> {
    match ran {
        Ok(response) => Some(response),
        Err(job) => {
            *left = Some(job);
            None
        }
    }
}

// End the closed mark once the connection has no job left
fn end_connection(state: &RpcState, connection: ConnectionId, left: Option<LeftJob>) {
    let Some(job) = left else {
        state.lock().hub.connection_done(connection);
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        job.0.await;
        state.lock().hub.connection_done(connection);
    });
}

/// Test hold of one blocking job or RTT read before it runs
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct JobHold {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
    pub(crate) ended: tokio::sync::Notify,
    pub(crate) held: Mutex<Option<ConnectionId>>,
}

// Hold read before it runs (sets reached, waits on release)
#[cfg(test)]
async fn held_read(hold: Option<Arc<JobHold>>, wait: super::rtt::RttWait) -> RpcResponse {
    if let Some(hold) = hold {
        hold.reached.notify_one();
        hold.release.notified().await;
    }
    wait.run().await
}

// Wrap job so it waits for the release of the armed hold
#[cfg(test)]
fn held_job(
    hold: Option<Arc<JobHold>>,
    connection: ConnectionId,
    job: Box<dyn FnOnce() -> Blocked + Send>,
) -> Box<dyn FnOnce() -> Blocked + Send> {
    let Some(hold) = hold else { return job };
    Box::new(move || {
        *hold.held.lock().unwrap_or_else(PoisonError::into_inner) = Some(connection);
        hold.reached.notify_one();
        tokio::runtime::Handle::current().block_on(hold.release.notified());
        let done = job();
        hold.ended.notify_one();
        done
    })
}

// What the connection loop does next
enum Next {
    // Request and when it was read (its start deadline counts from there)
    Message(Message, std::time::Instant),
    // Read or event published, look again
    Again,
    // Client gone or silent, or closed for the hub stop
    End,
}

// Stop watches of one connection
struct StopWatch {
    // Notice set (an idle connection sends it)
    stopping: watch::Receiver<Option<Arc<opi_protocol::HubStoppingParams>>>,
    // Stop notice stage (the connection closes)
    closing: watch::Receiver<bool>,
}

// Next pending request, else read socket and publish events once
// Or send stop notice or close for the stop
async fn next_message(
    state: &RpcState,
    link: &mut Link,
    events: &mut watch::Receiver<u64>,
    stop: &mut StopWatch,
    subscription: &mut Option<Subscription>,
) -> Next {
    if let Some((message, read)) = link.pending.pop_front() {
        return Next::Message(message, read);
    }
    tokio::select! {
        alive = link.read() => {
            if alive { Next::Again } else { Next::End }
        }
        changed = events.changed(), if subscription.is_some() => {
            if changed.is_err() || !publish(state, events, subscription.as_mut(), link).await {
                Next::End
            } else {
                Next::Again
            }
        }
        changed = stop.stopping.changed() => {
            if changed.is_err() || !send_stop_notice(state, link).await {
                Next::End
            } else {
                Next::Again
            }
        }
        // Owed events first, connection end sends the Close
        _ = stop.closing.changed() => {
            publish(state, events, subscription.as_mut(), link).await;
            Next::End
        }
    }
}

// Reply after any stop notice owed once negotiate reply is out
// Failed notice leaves deliver to fail and roll back
async fn deliver_noticed(
    state: &RpcState,
    link: &mut Link,
    finished: Finished,
    negotiation: Negotiation,
) -> bool {
    let noticed = send_stop_notice(state, link).await;
    let delivered = deliver(link, finished).await && noticed;
    if negotiation == Negotiation::Accepted && link.stop_notice == StopNotice::NotNegotiated {
        link.stop_notice = StopNotice::Owed;
    }
    delivered
}

// Stop notice once per negotiated connection, if a stop committed
//   return: false once socket gone
async fn send_stop_notice(state: &RpcState, link: &mut Link) -> bool {
    if link.stop_notice != StopNotice::Owed {
        return true;
    }
    let Some(params) = state.stop_notice() else {
        return true;
    };
    link.stop_notice = StopNotice::Sent;
    let Ok(encoded) = serde_json::to_string(&stopping_notification(&params)) else {
        return false;
    };
    link.send(Message::Text(encoded.into())).await.is_ok()
}

// Close frame at connection end, why a silent client is cut
// At stop notice stage, owed notice then the stop Close
async fn close_at_end(state: &RpcState, link: &mut Link, closing: bool) {
    if link.ended == Some(Ended::Silent) {
        link.close_silent().await;
    } else if closing && send_stop_notice(state, link).await {
        link.close_stopping().await;
    }
}

// Binary frame refusal (requests are text)
fn binary_refusal() -> RpcResponse {
    error_reply(
        RpcId::Null,
        "binary websocket frames are not supported",
        HubError::new(ErrorReason::InvalidRequest),
    )
}

// hub.stop job as session job, committed stop goes on if caller left
//   return: Err with the job once client gone or silent
async fn run_shutdown_job(
    id: RpcId,
    job: Box<dyn FnOnce() -> RpcResponse + Send>,
    state: &RpcState,
    events: &mut watch::Receiver<u64>,
    subscription: &mut Option<Subscription>,
    link: &mut Link,
) -> Result<RpcResponse, LeftJob> {
    let (committed, decided) = tokio::sync::oneshot::channel();
    let job = Box::new(move || {
        let reply = job();
        let _ = committed.send(reply.error.is_none());
        Blocked::Reply(reply)
    });
    let ran = run_session_job(id, job, state, events, subscription, link).await;
    if ran.is_err() {
        // Caller gone, the job still decides, raise a committed stop here
        let state = state.clone();
        tokio::spawn(async move {
            if decided.await == Ok(true) {
                state.request_stop();
            }
        });
    }
    ran
}

// Run session job on blocking thread (subscription keeps getting events)
//   return: Err with the job once client gone or silent
async fn run_session_job(
    id: RpcId,
    job: Box<dyn FnOnce() -> Blocked + Send>,
    state: &RpcState,
    events: &mut watch::Receiver<u64>,
    subscription: &mut Option<Subscription>,
    link: &mut Link,
) -> Result<RpcResponse, LeftJob> {
    let done = run_blocking(job, state, events, subscription.as_mut(), link).await?;
    let failed = || {
        // A session job that panicked: its worker command may have run
        let error = HubError::knowing(ErrorReason::InternalError, true);
        Blocked::Reply(error_reply(id, "session command failed", error))
    };
    Ok(match done.unwrap_or_else(|_| failed()) {
        Blocked::Reply(response) => response,
        // Subscribe job leaves connection subscribed
        Blocked::Subscribed(response, opened) => {
            *subscription = Some(opened);
            response
        }
    })
}

// Run worker wait off connection task (events and socket reads go on)
//   return: Err with job once client gone or silent, Ok(Err) on panic
async fn run_blocking<T: Send + 'static>(
    job: impl FnOnce() -> T + Send + 'static,
    state: &RpcState,
    events: &mut watch::Receiver<u64>,
    mut subscription: Option<&mut Subscription>,
    link: &mut Link,
) -> Result<Result<T, tokio::task::JoinError>, LeftJob> {
    let mut work = tokio::task::spawn_blocking(job);
    loop {
        tokio::select! {
            done = &mut work => return Ok(done),
            changed = events.changed(), if subscription.is_some() => {
                if changed.is_err()
                    || !publish(state, events, subscription.as_deref_mut(), link).await
                {
                    break;
                }
            }
            // So a live client in a long command answers pings
            alive = link.read() => {
                if !alive {
                    break;
                }
            }
        }
    }
    Err(LeftJob::new(work))
}

// Send unseen subscription events in order as notifications
//   return: false once socket gone or opi-hub event seq broke
async fn publish(
    state: &RpcState,
    events: &mut watch::Receiver<u64>,
    subscription: Option<&mut Subscription>,
    link: &mut Link,
) -> bool {
    if !send_stop_notice(state, link).await {
        return false;
    }
    let Some(subscription) = subscription else {
        return true;
    };
    // Subscriber never left believing it is current
    events.borrow_and_update();
    send_pending(|| state.lock().hub.read(subscription), link).await
}

/// Send all events from `read` by batch, or overflow notice ending it
///
/// opi-hub lock held only inside `read`
///   return: false as for [`publish`]
pub(super) async fn send_pending<W>(
    mut read: impl FnMut() -> Result<Delivery, SessionError>,
    writer: &mut W,
) -> bool
where
    W: Sink<Message> + Unpin,
{
    loop {
        let batch = match read() {
            Ok(Delivery::Events(batch)) => batch,
            Ok(Delivery::Overflowed(notice)) => {
                let encoded = serde_json::to_string(&overflow_notification(&notice))
                    .expect("notification must serialize");
                return writer.send(Message::Text(encoded.into())).await.is_ok();
            }
            Err(_) => return false,
        };
        for event in &batch {
            let encoded =
                serde_json::to_string(&notification(event)).expect("notification must serialize");
            if writer.send(Message::Text(encoded.into())).await.is_err() {
                return false;
            }
        }
        if batch.len() < crate::sessions::MAX_EVENTS_PER_POLL {
            return true;
        }
    }
}

// Send one reply (attach session kept only once its reply is sent)
// Failed send closes that session before connection cleanup
pub(super) async fn deliver<W>(writer: &mut W, finished: Finished) -> bool
where
    W: Sink<Message> + Unpin,
{
    let encoded = serde_json::to_string(&finished.response).expect("response must serialize");
    let sent = writer.send(Message::Text(encoded.into())).await.is_ok();
    let undone = !sent && finished.rollback.is_some();
    if !sent && let Some(rollback) = finished.rollback {
        rollback.run().await;
    }
    send_action(finished.action, undone);
    sent
}

// Cancel resolution if connection task ends first (such as server stop)
struct CancelOnDrop(Cancellation);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

// Run resolution on blocking thread, read socket, queue new requests
//   return: None once client gone (after rollback), else the reply
async fn resolve_while_connected(
    job: ResolveJob,
    link: &mut Link,
    events: &mut watch::Receiver<u64>,
    mut subscription: Option<&mut Subscription>,
    closing: &mut watch::Receiver<bool>,
) -> Option<Finished> {
    let id = job.id.clone();
    let cancel = job.cancel.clone();
    let job_state = job.state.clone();
    let _cancel_on_drop = CancelOnDrop(cancel.clone());
    let mut work = tokio::task::spawn_blocking(move || job.run());
    let mut connected = true;
    loop {
        tokio::select! {
            done = &mut work => {
                let finished = done.unwrap_or_else(|_| {
                    internal_error(id, "target resolution failed").into()
                });
                // Reply keeps the session rollback until sent
                if connected {
                    return Some(finished);
                }
                // Client gone: reap workers, release probe, close unseen session
                let undone = finished.rollback.is_some();
                if let Some(rollback) = finished.rollback {
                    rollback.run().await;
                }
                send_action(finished.action, undone);
                return None;
            }
            changed = events.changed(), if connected && subscription.is_some() => {
                if changed.is_err()
                    || !publish(&job_state, events, subscription.as_deref_mut(), link).await
                {
                    connected = false;
                    cancel.cancel();
                }
            }
            alive = link.read(), if connected => {
                if !alive {
                    connected = false;
                    cancel.cancel();
                }
            }
            // opi-hub stop notice stage, cancel as for a client that left
            _ = closing.changed(), if connected => {
                connected = false;
                cancel.cancel();
            }
        }
    }
}

// Await RTT read while reading socket and publishing events
//   return: None once client gone or silent, or past stop reply wait
async fn rtt_wait(
    wait: super::rtt::RttWait,
    events: &mut watch::Receiver<u64>,
    mut subscription: Option<&mut Subscription>,
    link: &mut Link,
    closing: &mut watch::Receiver<bool>,
) -> Option<RpcResponse> {
    let state = wait.state.clone();
    #[cfg(test)]
    let read = held_read(state.lock().job_hold.take(), wait);
    #[cfg(not(test))]
    let read = wait.run();
    let mut read = std::pin::pin!(read);
    loop {
        tokio::select! {
            response = &mut read => return Some(response),
            changed = events.changed(), if subscription.is_some() => {
                if changed.is_err()
                    || !publish(&state, events, subscription.as_deref_mut(), link).await
                {
                    return None;
                }
            }
            // Client leaving drops the wait, subscriptions end on disconnect
            alive = link.read() => {
                if !alive {
                    return None;
                }
            }
            // opi-hub stop notice stage past reply wait, drop as for a left client
            _ = closing.changed() => return None,
        }
    }
}

// Why connection stopped being read
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    // Close frame, read error or end of stream
    Left,
    // No frame for read timeout
    Silent,
    // Over PENDING_REQUEST_LIMIT requests waiting
    Flooded,
}

// Why opi-hub ended a connection the client did not close
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Cut {
    // No frame for quiet, timer noticed late past deadline
    // Large late means opi-hub ran late, not client
    Silent {
        quiet: std::time::Duration,
        late: std::time::Duration,
    },
    // Requests already queued
    Flooded {
        waiting: usize,
    },
    // Socket failed or ended without close frame
    Lost(String),
}

// Log line for a connection the hub ended
pub(super) fn cut_line(connection: u64, cut: &Cut) -> String {
    let reason = match cut {
        Cut::Silent { quiet, late } => format!(
            "silent, no frame for {} ms; the silence timer fired {} ms late",
            quiet.as_millis(),
            late.as_millis()
        ),
        Cut::Flooded { waiting } => {
            format!("flooded, {waiting} requests waiting (limit {PENDING_REQUEST_LIMIT})")
        }
        Cut::Lost(error) => format!("lost, {error}"),
    };
    format!("opi-hub: connection {connection} ended: {reason}")
}

// Connection socket, requests read early and last-heard clock
// All waits and sends go through it (client heard, pinged, timed out)
pub(super) struct Link {
    reader: Reader,
    writer: Writer,
    // Requests read early, each with its read time
    pending: VecDeque<(Message, std::time::Instant)>,
    liveness: Liveness,
    // Fires read_timeout after last frame received
    silence: Pin<Box<Sleep>>,
    ping: Interval,
    pub(super) ended: Option<Ended>,
    // Why opi-hub ended connection client did not close (first cause kept)
    pub(super) cut: Option<Cut>,
    stop_notice: StopNotice,
}

// Stop notice of one connection (sent once, only after negotiation)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopNotice {
    NotNegotiated,
    Owed,
    Sent,
}

impl Link {
    pub(super) fn new(websocket: WebSocketStream<HubStream>, liveness: Liveness) -> Self {
        let (writer, reader) = websocket.split();
        let mut ping = tokio::time::interval_at(
            tokio::time::Instant::now() + liveness.ping_interval,
            liveness.ping_interval,
        );
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Self {
            reader,
            writer,
            pending: VecDeque::new(),
            liveness,
            silence: Box::pin(tokio::time::sleep(liveness.read_timeout)),
            ping,
            ended: None,
            cut: None,
            stop_notice: StopNotice::NotNegotiated,
        }
    }

    // Wait for next frame, pinging meanwhile (tungstenite answers pings)
    //   return: false once connection ended
    pub(super) async fn read(&mut self) -> bool {
        if self.ended.is_some() {
            return false;
        }
        // Received frames first (silence deadline may pass during a send)
        tokio::select! {
            biased;
            frame = self.reader.next() => self.heard(frame),
            _ = self.ping.tick() => {
                // Skip ping socket cannot take now (never awaited)
                let _ = self.writer.send(Message::Ping(tungstenite::Bytes::new())).now_or_never();
            }
            () = &mut self.silence => self.silenced(),
        }
        self.ended.is_none()
    }

    // Take one client frame (any frame restarts silence clock)
    fn heard(&mut self, frame: Option<Result<Message, tungstenite::Error>>) {
        let message = match frame {
            Some(Ok(message)) => message,
            other => {
                self.ended = Some(Ended::Left);
                let error = match other {
                    Some(Err(error)) => error.to_string(),
                    _ => "the stream ended without a close frame".to_owned(),
                };
                self.cut.get_or_insert(Cut::Lost(error));
                return;
            }
        };
        let now = tokio::time::Instant::now();
        self.silence
            .as_mut()
            .reset(now + self.liveness.read_timeout);
        match message {
            Message::Text(_) | Message::Binary(_) => {
                if self.pending.len() < PENDING_REQUEST_LIMIT {
                    self.pending.push_back((message, now.into_std()));
                } else {
                    self.ended = Some(Ended::Flooded);
                    self.cut.get_or_insert(Cut::Flooded {
                        waiting: self.pending.len(),
                    });
                }
            }
            Message::Close(_) => self.ended = Some(Ended::Left),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
        }
    }

    // Read socket while a send waits (sender heard, silent one timed out)
    //   return: Err once send should give up
    fn poll_heard(&mut self, cx: &mut Context<'_>) -> Result<(), Ended> {
        while self.ended.is_none() {
            match self.reader.poll_next_unpin(cx) {
                Poll::Ready(frame) => self.heard(frame),
                Poll::Pending => break,
            }
        }
        if self.silence.as_mut().poll(cx).is_ready() {
            self.silenced();
        }
        match self.ended {
            Some(ended @ (Ended::Silent | Ended::Flooded)) => Err(ended),
            // Left client only noted, send fails by itself if socket gone
            Some(Ended::Left) | None => Ok(()),
        }
    }

    // Read socket on every writer step (long send run still hears client)
    fn poll_writer(
        &mut self,
        cx: &mut Context<'_>,
        step: impl FnOnce(&mut Writer, &mut Context<'_>) -> Poll<Result<(), tungstenite::Error>>,
    ) -> Poll<Result<(), Ended>> {
        let written = step(&mut self.writer, cx);
        if let Err(ended) = self.poll_heard(cx) {
            return Poll::Ready(Err(ended));
        }
        written.map(|result| result.map_err(|error| self.lost(&error)))
    }

    // Record silence (client quiet time and how late timer was noticed)
    fn silenced(&mut self) {
        let late = tokio::time::Instant::now().saturating_duration_since(self.silence.deadline());
        self.ended = Some(Ended::Silent);
        self.cut.get_or_insert(Cut::Silent {
            quiet: self.liveness.read_timeout + late,
            late,
        });
    }

    // Send failed (socket gone), no cut after the client's Close frame
    fn lost(&mut self, error: &tungstenite::Error) -> Ended {
        if self.ended != Some(Ended::Left) {
            self.cut
                .get_or_insert_with(|| Cut::Lost(format!("send failed: {error}")));
        }
        Ended::Left
    }

    // opi-hub stop close, no own timeout or wait for peer close
    // Notice stage deadline and server abort bound it
    async fn close_stopping(&mut self) {
        let close = CloseFrame {
            code: CloseCode::Away,
            reason: "hub stopping".into(),
        };
        let _ = self.writer.send(Message::Close(Some(close))).await;
    }

    // Send silent client a close reason (if taken within close_bound)
    async fn close_silent(&mut self) {
        let close = CloseFrame {
            code: CloseCode::Policy,
            reason: format!(
                "no frame received for {} s",
                self.liveness.read_timeout.as_secs_f64()
            )
            .into(),
        };
        let _ = tokio::time::timeout(
            self.liveness.close_bound,
            self.writer.send(Message::Close(Some(close))),
        )
        .await;
    }
}

impl Sink<Message> for Link {
    type Error = Ended;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Ended>> {
        self.get_mut().poll_writer(cx, SinkExt::poll_ready_unpin)
    }

    fn start_send(self: Pin<&mut Self>, message: Message) -> Result<(), Ended> {
        let link = self.get_mut();
        link.writer
            .start_send_unpin(message)
            .map_err(|error| link.lost(&error))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Ended>> {
        self.get_mut().poll_writer(cx, SinkExt::poll_flush_unpin)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Ended>> {
        self.get_mut().poll_writer(cx, SinkExt::poll_close_unpin)
    }
}

// Reply plus attach session rollback if reply never reaches client
// Action line written once the reply fate is known
#[derive(Debug)]
pub(super) struct Finished {
    pub(super) response: RpcResponse,
    pub(super) rollback: Option<Rollback>,
    pub(super) action: Option<(ActionLog, ActionLine)>,
}

impl From<RpcResponse> for Finished {
    fn from(response: RpcResponse) -> Self {
        Self {
            response,
            rollback: None,
            action: None,
        }
    }
}

// Action line once the reply fate is known
// Failed reply_unsent when a rollback undid its change
fn send_action(action: Option<(ActionLog, ActionLine)>, undone: bool) {
    if let Some((log, line)) = action {
        log.send(if undone { line.unsent() } else { line });
    }
}
