//! Socket owner task (match replies by id, read on for opi-hub pings)

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use opi_protocol::{
    CallBound, ErrorCode, HubStopCause, HubStoppingParams, Notification, OVERFLOW_LAG, RpcError,
    RpcErrorData, RpcId, RpcNotification, RpcResponse, SessionId,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::{self, Message};

use crate::client::{Direction, Observer, Options, SessionBudgets};
use crate::error::{ClientError, Fault};
use crate::events::Events;

type Reply = Result<Value, ClientError>;

pub(crate) enum Command {
    Call {
        id: i64,
        text: String,
        slot: OwnedSemaphorePermit,
        reply: oneshot::Sender<Reply>,
        /// Notification route installed at result
        route: Option<Route>,
        /// Wait limit as oldest unanswered call (None for silence net)
        bound: Option<CallBound>,
        /// Session whose flash progress restarts the clock
        progress: Option<SessionId>,
        /// Start deadline sent to the hub (the call then gives up at it
        /// plus its bound from the send, not as oldest call)
        start_within: Option<Duration>,
    },
    /// Second route beside subscribe route (gets every notification)
    Tap(Route),
    Close {
        done: oneshot::Sender<()>,
    },
}

// Unanswered call (slot frees on reply or close, not on timeout)
struct Waiting {
    /// None once timed out
    reply: Option<oneshot::Sender<Reply>>,
    route: Option<Route>,
    bound: Option<CallBound>,
    progress: Option<SessionId>,
    /// Own give-up time (start deadline plus bound from the send)
    deadline: Option<Instant>,
    _slot: OwnedSemaphorePermit,
}

impl Waiting {
    // Counts its time (a flash call stops once progress is lost)
    fn timed(&self, progress_lost: bool) -> bool {
        !(progress_lost && self.progress.is_some())
    }

    // Own deadline while the call counts its time
    fn own_deadline(&self, progress_lost: bool) -> Option<Instant> {
        self.deadline.filter(|_| self.timed(progress_lost))
    }

    // Own deadline at least its bound from now (never earlier)
    fn hold_open(&mut self, now: Instant) {
        if let (Some(deadline), Some(bound)) = (self.deadline, self.bound) {
            self.deadline = Some(deadline.max(now + bound.limit));
        }
    }
}

/// Notification target (newest subscribe events or nowhere)
pub(crate) struct Route {
    sender: Option<mpsc::Sender<RpcNotification>>,
    /// Seq of first dropped notification (set once)
    overflowed: Arc<OnceLock<Option<u64>>>,
}

impl Route {
    pub(crate) fn none() -> Self {
        Self {
            sender: None,
            overflowed: Arc::default(),
        }
    }

    /// Live route sized to opi-hub overflow lag (opi-hub overflows first)
    pub(crate) fn open() -> (Self, Events) {
        let capacity = usize::try_from(OVERFLOW_LAG).unwrap_or(usize::MAX);
        let (sender, receiver) = mpsc::channel(capacity);
        let overflowed = Arc::new(OnceLock::new());
        let route = Self {
            sender: Some(sender),
            overflowed: Arc::clone(&overflowed),
        };
        (route, Events::new(receiver, overflowed))
    }

    // Never waits (full channel ends stream with one overflow item)
    fn deliver(&mut self, notification: RpcNotification) {
        if let Some(sender) = &self.sender {
            match sender.try_send(notification) {
                Ok(()) => {}
                Err(TrySendError::Full(dropped)) => {
                    let event_seq = dropped
                        .params
                        .as_ref()
                        .and_then(|params| params.get("event_seq"))
                        .and_then(Value::as_u64);
                    self.overflowed.set(event_seq).ok();
                    self.sender = None;
                }
                Err(TrySendError::Closed(_)) => self.sender = None,
            }
        }
    }
}

struct Reader {
    waiting: HashMap<i64, Waiting>,
    /// Unanswered calls, oldest first
    ///
    /// A call sent with a start deadline is timed by its own deadline
    /// Of the others only the oldest is timed (opi-hub answers in turn)
    order: VecDeque<i64>,
    /// Oldest call deadline (None when idle, unbounded or own deadline)
    clock: Option<Instant>,
    route: Route,
    tap: Route,
    /// opi-hub holds subscription (set at result, cleared at overflow)
    subscribed: Arc<AtomicBool>,
    observer: Option<Observer>,
    /// Cause from a readable `hub.stopping` (socket end then is `HubStopped`)
    stopped: Option<HubStopCause>,
    /// opi-hub overflow seen since last subscribe
    progress_lost: bool,
    /// Session budgets a state notice updates
    sessions: Arc<SessionBudgets>,
}

pub(crate) async fn run<S>(
    mut socket: WebSocketStream<S>,
    mut commands: mpsc::UnboundedReceiver<Command>,
    slots: Arc<Semaphore>,
    options: Options,
    route: Route,
    subscribed: Arc<AtomicBool>,
    (stopped, sessions): (Arc<OnceLock<HubStopCause>>, Arc<SessionBudgets>),
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let read_timeout = options.liveness.read_timeout;
    let mut reader = Reader {
        waiting: HashMap::new(),
        order: VecDeque::new(),
        clock: None,
        route,
        tap: Route::none(),
        subscribed,
        observer: options.observer,
        stopped: None,
        progress_lost: false,
        sessions,
    };
    let mut silence = Instant::now() + read_timeout;
    let mut closing = None;
    let end = loop {
        let due = reader.next_due();
        tokio::select! {
            frame = socket.next() => {
                silence = Instant::now() + read_timeout;
                if let Err(end) = reader.frame(frame) {
                    break reader.socket_end(end);
                }
            }
            command = commands.recv() => match command {
                Some(Command::Call { id, text, slot, reply, route, bound, progress, start_within }) => {
                    reader.observe(Direction::Sent, &text);
                    let deadline = start_within
                        .zip(bound)
                        .and_then(|(start_within, bound)| {
                            Instant::now().checked_add(start_within.saturating_add(bound.limit))
                        });
                    let waiting = Waiting {
                        reply: Some(reply),
                        route,
                        bound,
                        progress,
                        deadline,
                        _slot: slot,
                    };
                    reader.waiting.insert(id, waiting);
                    reader.order.push_back(id);
                    if reader.order.len() == 1 {
                        reader.restart_clock();
                    }
                    if let Err(error) = socket.send(Message::text(text)).await {
                        break reader.socket_end(ended(error));
                    }
                }
                Some(Command::Tap(tap)) => reader.tap = tap,
                Some(Command::Close { done }) => {
                    closing = Some(done);
                    break ClientError::Closed;
                }
                None => break ClientError::Closed,
            },
            () = sleep_until(silence) => break ClientError::Timeout,
            () = sleep_until(due.unwrap_or(silence)), if due.is_some() => {
                reader.time_out_due(Instant::now());
            }
        }
    };
    if let ClientError::HubStopped(cause) = &end {
        stopped.set(cause.clone()).ok();
    }
    slots.close();
    for (_, waiting) in reader.waiting.drain() {
        if let Some(reply) = waiting.reply {
            reply.send(Err(end.clone())).ok();
        }
    }
    timeout(options.liveness.close_bound, socket.close(None))
        .await
        .ok();
    if let Some(done) = closing {
        done.send(()).ok();
    }
}

impl Reader {
    // Socket closed after a stop notice: the hub stopped
    fn socket_end(&mut self, end: ClientError) -> ClientError {
        match (end, self.stopped.take()) {
            (ClientError::Closed, Some(cause)) => ClientError::HubStopped(cause),
            (end, _) => end,
        }
    }

    fn observe(&self, direction: Direction, text: &str) {
        if let Some(observer) = &self.observer {
            observer(direction, text);
        }
    }

    // Start clock of oldest call
    // None for a flash after lost progress or a call with own deadline
    fn restart_clock(&mut self) {
        self.clock = self
            .order
            .front()
            .and_then(|id| self.waiting.get(id))
            .filter(|waiting| waiting.timed(self.progress_lost))
            .filter(|waiting| waiting.deadline.is_none())
            .and_then(|waiting| waiting.bound)
            .map(|bound| Instant::now() + bound.limit);
    }

    // Earliest own deadline of a waiting call
    // A flash has none once progress is lost
    fn next_deadline(&self) -> Option<Instant> {
        self.order
            .iter()
            .filter_map(|id| self.waiting.get(id))
            .filter_map(|call| call.own_deadline(self.progress_lost))
            .min()
    }

    // Next time a call may time out (oldest call clock or an own deadline)
    fn next_due(&self) -> Option<Instant> {
        match (self.clock, self.next_deadline()) {
            (Some(clock), Some(deadline)) => Some(clock.min(deadline)),
            (clock, deadline) => clock.or(deadline),
        }
    }

    // Time out calls past their own deadline, then the oldest call clock
    // Slots kept until late answers
    fn time_out_due(&mut self, now: Instant) {
        let head = self.order.front().copied();
        let progress_lost = self.progress_lost;
        let waiting = &mut self.waiting;
        self.order.retain(|id| {
            let Some(call) = waiting.get_mut(id) else {
                return true;
            };
            let due = call
                .own_deadline(progress_lost)
                .is_some_and(|deadline| deadline <= now);
            if due && let Some(reply) = call.reply.take() {
                reply.send(Err(ClientError::Timeout)).ok();
            }
            !due
        });
        if self.clock.is_some_and(|clock| clock <= now) {
            self.time_out_head();
        } else if self.order.front().copied() != head {
            self.restart_clock();
        }
    }

    // Time out oldest call (stays open, slot kept until late answer)
    fn time_out_head(&mut self) {
        if let Some(id) = self.order.pop_front()
            && let Some(reply) = self
                .waiting
                .get_mut(&id)
                .and_then(|waiting| waiting.reply.take())
        {
            reply.send(Err(ClientError::Timeout)).ok();
        }
        self.restart_clock();
    }

    // Restart oldest call clock on flash progress for its session
    // First own-deadline call there gets at least its bound from now
    fn progressed(&mut self, notification: &RpcNotification) {
        let session = notification
            .params
            .as_ref()
            .and_then(|params| params.get("session_id"))
            .and_then(Value::as_str)
            .and_then(|id| id.parse::<SessionId>().ok());
        if session.is_some()
            && let Some(call) = self
                .order
                .iter()
                .find(|id| {
                    self.waiting
                        .get(*id)
                        .is_some_and(|call| call.progress == session)
                })
                .copied()
                .and_then(|id| self.waiting.get_mut(&id))
        {
            call.hold_open(Instant::now());
        }
        let head = self.order.front().and_then(|id| self.waiting.get(id));
        if session.is_some() && head.and_then(|waiting| waiting.progress) == session {
            self.restart_clock();
        }
    }

    // Decide every frame type (text-only rule in one place)
    fn frame(
        &mut self,
        frame: Option<Result<Message, tungstenite::Error>>,
    ) -> Result<(), ClientError> {
        match frame {
            None | Some(Ok(Message::Close(_))) => Err(ClientError::Closed),
            Some(Err(error)) => Err(ended(error)),
            Some(Ok(Message::Text(text))) => {
                self.observe(Direction::Received, text.as_str());
                self.text(text.as_str())
            }
            Some(Ok(Message::Binary(_))) => Err(ClientError::transport(Fault::Binary)),
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => Ok(()),
        }
    }

    // Read text frame (bad frame closes, unmatched reply id dropped)
    fn text(&mut self, text: &str) -> Result<(), ClientError> {
        let garbled = |error| ClientError::transport(Fault::Frame(error));
        let frame: Value = serde_json::from_str(text).map_err(garbled)?;
        if frame.get("method").is_some() {
            let mut notification = RpcNotification::deserialize(frame).map_err(garbled)?;
            match Notification::from_name(&notification.method) {
                Some(Notification::SessionSubscriptionOverflowed) => {
                    self.subscribed.store(false, Ordering::Relaxed);
                    self.progress_lost = true;
                    // Stop a running flash deadline (fixed bounds keep theirs)
                    let head = self.order.front().and_then(|id| self.waiting.get(id));
                    if head.is_some_and(|waiting| waiting.progress.is_some()) {
                        self.clock = None;
                    }
                }
                Some(Notification::FlashProgress) => self.progressed(&notification),
                Some(Notification::HubStopping) => {
                    // Unreadable params give no cause (end stays Closed)
                    self.stopped = notification
                        .params
                        .as_ref()
                        .and_then(|params| HubStoppingParams::deserialize(params).ok())
                        .map(|params| params.stop);
                }
                Some(Notification::SessionStateChanged) => {
                    if let Some(status) = notification
                        .params
                        .as_mut()
                        .and_then(|params| params.get_mut("status"))
                    {
                        self.sessions.learn(status);
                    }
                }
                Some(
                    Notification::SessionControlChanged
                    | Notification::SessionOperation
                    | Notification::SessionTargetRecovered,
                )
                | None => {}
            }
            if self.tap.sender.is_some() {
                self.tap.deliver(notification.clone());
            }
            self.route.deliver(notification);
        } else {
            let response = RpcResponse::deserialize(frame).map_err(garbled)?;
            if let RpcId::Number(id) = response.id
                && let Some(waiting) = self.waiting.remove(&id)
            {
                let head = self.order.front() == Some(&id);
                self.order.retain(|live| *live != id);
                let answer = answer(response);
                // Subscribe route takes over at result, late or not (hub subscribed)
                // Error keeps old route, hidden subscribe keeps a live one
                if answer.is_ok()
                    && let Some(route) = waiting.route
                {
                    let hidden = route.sender.is_none();
                    if !(hidden && self.subscribed.load(Ordering::Relaxed)) {
                        self.route = route;
                    }
                    self.subscribed.store(true, Ordering::Relaxed);
                    let resumed = self.progress_lost;
                    self.progress_lost = false;
                    // Stopped flash deadlines count again from now
                    if resumed {
                        let now = Instant::now();
                        self.waiting
                            .values_mut()
                            .filter(|call| call.progress.is_some())
                            .for_each(|call| call.hold_open(now));
                    }
                }
                if head {
                    self.restart_clock();
                }
                if let Some(reply) = waiting.reply {
                    reply.send(answer).ok();
                }
            }
        }
        Ok(())
    }
}

fn answer(response: RpcResponse) -> Reply {
    let Some(RpcError {
        code,
        message,
        data,
    }) = response.error
    else {
        return Ok(response.result.unwrap_or(Value::Null));
    };
    // Raw data kept when it or any member did not parse
    let (data, raw_data) = match data.map(|raw| (RpcErrorData::read_lenient(&raw), raw)) {
        None => (None, None),
        Some((Some((data, false)), _)) => (Some(Box::new(data)), None),
        Some((Some((data, true)), raw)) => (Some(Box::new(data)), Some(raw)),
        Some((None, raw)) => (None, Some(raw)),
    };
    Err(ClientError::Hub {
        code: ErrorCode::from(code),
        message,
        data,
        raw_data,
    })
}

// Connection loss is Closed (close frame, reset or broken pipe)
pub(crate) fn ended(error: tungstenite::Error) -> ClientError {
    match error {
        tungstenite::Error::ConnectionClosed
        | tungstenite::Error::AlreadyClosed
        | tungstenite::Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
            ClientError::Closed
        }
        tungstenite::Error::Io(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            ClientError::Closed
        }
        error => ClientError::transport(error),
    }
}
