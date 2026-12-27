//! RTT methods (subscribe, unsubscribe, read with its wait)

use std::num::NonZeroU32;
use std::time::Duration;

use opi_protocol::{
    RttControlBlock, RttFrom, RttReadLimit, RttReadParams, RttStopped, RttSubscribeParams, RttText,
    RttUnsubscribeParams, RttUnsubscribed, RttWaitMs, RttWriteParams, SemihostingReadParams,
    SemihostingText,
};
use tokio::time::Instant;

use crate::ConnectionId;
use crate::sessions::{RttFeed, RttWindow, incomplete_tail, key_stream, subscribe_rtt};

use super::*;

// Typed params (bounds live in the types) or -32602
fn typed<T: DeserializeOwned>(id: &RpcId, params: Option<&Value>) -> Result<T, Box<RpcResponse>> {
    T::deserialize(params.unwrap_or(&Value::Null))
        .map_err(|error| Box::new(invalid_params(id.clone(), error.to_string())))
}

// rtt.write command (one worker write, short write left to caller)
pub(super) fn write(id: &RpcId, params: Option<&Value>) -> Parsed {
    let RttWriteParams { channel, data, .. } = typed(id, params)?;
    refuse_empty_data(id, data.as_slice())?;
    Ok(WorkerCommand::RttWrite { channel, data })
}

// rtt.subscribe (attach runs off async threads without a handle)
pub(super) fn subscribe(
    state: &RpcState,
    credential: &ConnectionCredential,
    request: RpcRequest,
) -> Dispatched {
    let id = request.id;
    let params: RttSubscribeParams = match typed(&id, request.params.as_ref()) {
        Ok(params) => params,
        Err(refused) => return (*refused).into(),
    };
    let (state, credential) = (state.clone(), credential.clone());
    Dispatched::Blocking {
        id: id.clone(),
        job: Box::new(move || Blocked::Reply(run_subscribe(&state, &credential, id, &params))),
    }
}

// Record subscription, then first attach as a lease-free read
// Refused attach leaves no subscription and no ring
fn run_subscribe(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    params: &RttSubscribeParams,
) -> RpcResponse {
    let scan = RttControlBlock::scan(params.control_block);
    match subscribe_rtt(state, params.session_id, credential, params.channel, scan) {
        Ok(subscribed) => RpcResponse::success(id, encoded(&subscribed)),
        Err(error) => session_reply(id, &error, Method::RttSubscribe),
    }
}

// rtt.unsubscribe (opi-hub only, not subscribed is a no-op success)
pub(super) fn unsubscribe(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    params: Option<&Value>,
) -> RpcResponse {
    let params: RttUnsubscribeParams = match typed(&id, params) {
        Ok(params) => params,
        Err(refused) => return *refused,
    };
    let channel = params.channel;
    let unsubscribed =
        state
            .lock()
            .hub
            .rtt_unsubscribe(params.session_id, credential.connection_id(), channel);
    match unsubscribed {
        Ok(()) => RpcResponse::success(id, encoded(&RttUnsubscribed { channel })),
        Err(error) => session_reply(id, &error, Method::RttUnsubscribe),
    }
}

/// Refusal of a console read or join on a session without the option
pub(super) const SEMIHOSTING_OFF: &str = "semihosting is off for this session";

// Feed a read waits on (RTT channel or semihosting console)
#[derive(Debug, Clone, Copy)]
enum FeedSource {
    Rtt { channel: u32 },
    Semihosting,
}

const IDLE_OVER_WAIT: &str = "idle_ms must not exceed wait_ms";

// Read position, length and waits of one read
#[derive(Clone, Copy)]
struct ReadAsk {
    from: RttFrom,
    max_bytes: RttReadLimit,
    wait_ms: RttWaitMs,
    idle_ms: Option<NonZeroU32>,
    // Window bytes as they came (rtt.read only)
    raw: bool,
}

impl ReadAsk {
    fn idle_over_wait(&self) -> bool {
        self.idle_ms
            .is_some_and(|idle| idle.get() > self.wait_ms.ms())
    }
}

// rtt.read (refusals answer at once and the wait runs on its task)
pub(super) fn read(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    params: Option<&Value>,
) -> Dispatched {
    let params: RttReadParams = match typed(&id, params) {
        Ok(params) => params,
        Err(refused) => return (*refused).into(),
    };
    let ask = ReadAsk {
        from: params.from,
        max_bytes: params.max_bytes,
        wait_ms: params.wait_ms,
        idle_ms: params.idle_ms,
        raw: params.raw,
    };
    if ask.idle_over_wait() {
        return invalid_params(id, IDLE_OVER_WAIT).into();
    }
    let connection = credential.connection_id();
    let (session, channel) = (params.session_id, params.channel);
    let found = state.lock().hub.rtt_feed(session, connection, channel);
    let feed = match found {
        Ok((feed, ..)) => feed,
        Err(error) => return session_reply(id, &error, Method::RttRead).into(),
    };
    let source = FeedSource::Rtt { channel };
    wait_on(state, credential, id, session, source, feed, ask)
}

// semihosting.read (rtt.read's bounds and wait on the session console)
pub(super) fn semihosting_read(
    state: &RpcState,
    credential: &ConnectionCredential,
    request: RpcRequest,
) -> Dispatched {
    let id = request.id;
    let params: SemihostingReadParams = match typed(&id, request.params.as_ref()) {
        Ok(params) => params,
        Err(refused) => return (*refused).into(),
    };
    let ask = ReadAsk {
        from: params.from,
        max_bytes: params.max_bytes,
        wait_ms: params.wait_ms,
        idle_ms: params.idle_ms,
        raw: false,
    };
    if ask.idle_over_wait() {
        return invalid_params(id, IDLE_OVER_WAIT).into();
    }
    let session = params.session_id;
    let found = state.lock().hub.semihosting_feed(session);
    let feed = match found {
        Ok(Some((feed, ..))) => feed,
        Ok(None) => return invalid_params(id, SEMIHOSTING_OFF).into(),
        Err(error) => return session_reply(id, &error, Method::SemihostingRead).into(),
    };
    let source = FeedSource::Semihosting;
    wait_on(state, credential, id, session, source, feed, ask)
}

// Wait on a found feed (a start past the end refused)
fn wait_on(
    state: &RpcState,
    credential: &ConnectionCredential,
    id: RpcId,
    session: SessionId,
    source: FeedSource,
    feed: Arc<RttFeed>,
    ask: ReadAsk,
) -> Dispatched {
    let (from, end) = feed.with_ring(|ring| (ring.offset(ask.from), ring.end()));
    if from > end {
        return invalid_params(id, "from is past the newest byte").into();
    }
    Dispatched::RttWait(Box::new(RttWait {
        id,
        state: state.clone(),
        session,
        connection: credential.connection_id(),
        source,
        feed,
        from,
        max: ask.max_bytes.get(),
        wait: ask.wait_ms.get(),
        idle: ask
            .idle_ms
            .map(|idle| Duration::from_millis(idle.get().into())),
        raw: ask.raw,
    }))
}

/// One `rtt.read` wait (wakes on ring push, never blocks a thread)
pub(super) struct RttWait {
    id: RpcId,
    pub(super) state: RpcState,
    session: SessionId,
    connection: ConnectionId,
    source: FeedSource,
    feed: Arc<RttFeed>,
    from: u64,
    max: usize,
    wait: Duration,
    idle: Option<Duration>,
    raw: bool,
}

impl RttWait {
    /// Whether the wait is zero (answers on its first pass)
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn answers_at_once(&self) -> bool {
        self.wait.is_zero()
    }

    /// Wait for bytes until a stop rule holds
    pub(super) async fn run(self) -> RpcResponse {
        let deadline = Instant::now() + self.wait;
        let mut woken = self.feed.woken();
        let mut seen = 0;
        let mut grew = Instant::now();
        loop {
            woken.borrow_and_update();
            if self.feed.has_ended() {
                return self.ended();
            }
            // Asked before the text, so the text holds all it promises
            let read_halt = self.read_halt();
            let (window, full) = self.feed.with_ring(|ring| {
                if self.raw {
                    raw_window(ring, self.from, self.max)
                } else {
                    text_window(ring, self.from, self.max)
                }
            });
            if window.bytes.len() > seen {
                seen = window.bytes.len();
                grew = Instant::now();
            }
            let idle_at = self.idle.filter(|_| seen > 0).map(|idle| grew + idle);
            let now = Instant::now();
            let stopped = if full {
                Some(RttStopped::Bytes)
            } else if window.run_ends {
                Some(RttStopped::Epoch)
            } else if idle_at.is_some_and(|at| now >= at) {
                Some(RttStopped::Idle)
            } else if now >= deadline {
                Some(RttStopped::Timeout)
            } else {
                None
            };
            if let Some(stopped) = stopped {
                return self.reply(&window, stopped, read_halt);
            }
            let until = idle_at.map_or(deadline, |at| at.min(deadline));
            // Timeout or closed wake both loop to a stop rule
            let _ = tokio::time::timeout_at(until, woken.changed()).await;
        }
    }

    // Halt whose RTT text the hub has all read (never for the console)
    fn read_halt(&self) -> Option<u64> {
        match self.source {
            FeedSource::Rtt { .. } => self.state.lock().hub.rtt_read_halt(self.session),
            FeedSource::Semihosting => None,
        }
    }

    // Ended feed answers with session state (closed or detached)
    fn ended(&self) -> RpcResponse {
        let locked = self.state.lock();
        let (fed, method, ended) = match self.source {
            FeedSource::Rtt { channel } => (
                locked
                    .hub
                    .rtt_feed(self.session, self.connection, channel)
                    .map(|_| ()),
                Method::RttRead,
                "rtt ring ended while its session goes on",
            ),
            FeedSource::Semihosting => (
                locked.hub.semihosting_feed(self.session).map(|_| ()),
                Method::SemihostingRead,
                "semihosting feed ended while its session goes on",
            ),
        };
        match fed {
            Err(error) => session_reply(self.id.clone(), &error, method),
            Ok(()) => internal_error(self.id.clone(), ended),
        }
    }

    // Reply with what the source adds, read under opi-hub lock now
    fn reply(
        &self,
        window: &RttWindow,
        stopped: RttStopped,
        read_halt: Option<u64>,
    ) -> RpcResponse {
        let text = String::from_utf8_lossy(&window.bytes).into_owned();
        let next = window.start + window.bytes.len() as u64;
        match self.source {
            FeedSource::Rtt { channel } => {
                let fed = self
                    .state
                    .lock()
                    .hub
                    .rtt_feed(self.session, self.connection, channel);
                let (session_epoch, attached) = match fed {
                    Ok((_, epoch, attached)) => (epoch, attached),
                    Err(error) => {
                        return session_reply(self.id.clone(), &error, Method::RttRead);
                    }
                };
                let epoch = if window.bytes.is_empty() {
                    session_epoch
                } else {
                    window.epoch
                };
                let text = RttText {
                    text,
                    next,
                    lost: window.lost,
                    epoch,
                    stopped: stopped.into(),
                    attached,
                    read_halt_seq: read_halt,
                    data: self.raw.then(|| window.bytes.clone()),
                };
                RpcResponse::success(self.id.clone(), encoded(&text))
            }
            FeedSource::Semihosting => {
                let fed = self.state.lock().hub.semihosting_feed(self.session);
                let (unsupported, exit) = match fed {
                    Ok(Some((_, unsupported, exit))) => (unsupported, exit),
                    Ok(None) => return invalid_params(self.id.clone(), SEMIHOSTING_OFF),
                    Err(error) => {
                        return session_reply(self.id.clone(), &error, Method::SemihostingRead);
                    }
                };
                // Empty window keys the newest kept text (stdout when none)
                let text = SemihostingText {
                    text,
                    stream: key_stream(window.epoch).into(),
                    next,
                    lost: window.lost,
                    unsupported,
                    exit,
                    stopped: stopped.into(),
                };
                RpcResponse::success(self.id.clone(), encoded(&text))
            }
        }
    }
}

// Window as it came (nothing held back)
//   return: window and whether it reached max bytes
fn raw_window(ring: &crate::sessions::RttRing, from: u64, max: usize) -> (RttWindow, bool) {
    let window = ring.window(from, max);
    let full = window.bytes.len() >= max;
    (window, full)
}

// Window as text (unfinished UTF-8 tail held back while it may complete)
//   return: window and whether it reached max bytes
fn text_window(ring: &crate::sessions::RttRing, from: u64, max: usize) -> (RttWindow, bool) {
    let (mut window, full) = raw_window(ring, from, max);
    let held = incomplete_tail(&window.bytes);
    // Full window of one split character goes out replaced (no stall)
    if !window.run_ends && (held < window.bytes.len() || !full) {
        window.bytes.truncate(window.bytes.len() - held);
    }
    (window, full)
}
