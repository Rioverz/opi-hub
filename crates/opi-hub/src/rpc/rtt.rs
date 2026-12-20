//! RTT methods (subscribe, unsubscribe, read with its wait)

use std::time::Duration;

use opi_protocol::{
    RttControlBlock, RttReadParams, RttStopped, RttSubscribeParams, RttText, RttUnsubscribeParams,
    RttUnsubscribed, RttWriteParams,
};
use tokio::time::Instant;

use crate::ConnectionId;
use crate::sessions::{RttFeed, RttWindow, incomplete_tail, subscribe_rtt};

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
    if params
        .idle_ms
        .is_some_and(|idle| idle.get() > params.wait_ms.ms())
    {
        return invalid_params(id, "idle_ms must not exceed wait_ms").into();
    }
    let connection = credential.connection_id();
    let (session, channel) = (params.session_id, params.channel);
    let found = state.lock().hub.rtt_feed(session, connection, channel);
    let feed = match found {
        Ok((feed, ..)) => feed,
        Err(error) => return session_reply(id, &error, Method::RttRead).into(),
    };
    let (from, end) = feed.with_ring(|ring| (ring.offset(params.from), ring.end()));
    if from > end {
        return invalid_params(id, "from is past the newest byte").into();
    }
    Dispatched::RttWait(Box::new(RttWait {
        id,
        state: state.clone(),
        session,
        connection,
        channel,
        feed,
        from,
        max: params.max_bytes.get(),
        wait: params.wait_ms.get(),
        idle: params
            .idle_ms
            .map(|idle| Duration::from_millis(idle.get().into())),
    }))
}

/// One `rtt.read` wait (wakes on ring push, never blocks a thread)
pub(super) struct RttWait {
    id: RpcId,
    pub(super) state: RpcState,
    session: SessionId,
    connection: ConnectionId,
    channel: u32,
    feed: Arc<RttFeed>,
    from: u64,
    max: usize,
    wait: Duration,
    idle: Option<Duration>,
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
            let (window, full) = self
                .feed
                .with_ring(|ring| text_window(ring, self.from, self.max));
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
                return self.reply(&window, stopped);
            }
            let until = idle_at.map_or(deadline, |at| at.min(deadline));
            // Timeout or closed wake both loop to a stop rule
            let _ = tokio::time::timeout_at(until, woken.changed()).await;
        }
    }

    // Ended feed answers with session state (closed or detached)
    fn ended(&self) -> RpcResponse {
        let fed = self
            .state
            .lock()
            .hub
            .rtt_feed(self.session, self.connection, self.channel);
        match fed {
            Err(error) => session_reply(self.id.clone(), &error, Method::RttRead),
            Ok(_) => internal_error(self.id.clone(), "rtt ring ended while its session goes on"),
        }
    }

    // Reply with session epoch and handle read under opi-hub lock now
    fn reply(&self, window: &RttWindow, stopped: RttStopped) -> RpcResponse {
        let fed = self
            .state
            .lock()
            .hub
            .rtt_feed(self.session, self.connection, self.channel);
        let (session_epoch, attached) = match fed {
            Ok((_, epoch, attached)) => (epoch, attached),
            Err(error) => return session_reply(self.id.clone(), &error, Method::RttRead),
        };
        let epoch = if window.bytes.is_empty() {
            session_epoch
        } else {
            window.epoch
        };
        let text = RttText {
            text: String::from_utf8_lossy(&window.bytes).into_owned(),
            next: window.start + window.bytes.len() as u64,
            lost: window.lost,
            epoch,
            stopped: stopped.into(),
            attached,
        };
        RpcResponse::success(self.id.clone(), encoded(&text))
    }
}

// Window as text (unfinished UTF-8 tail held back while it may complete)
//   return: window and whether it reached max bytes
fn text_window(ring: &crate::sessions::RttRing, from: u64, max: usize) -> (RttWindow, bool) {
    let mut window = ring.window(from, max);
    let full = window.bytes.len() >= max;
    let held = incomplete_tail(&window.bytes);
    // Full window of one split character goes out replaced (no stall)
    if !window.run_ends && (held < window.bytes.len() || !full) {
        window.bytes.truncate(window.bytes.len() - held);
    }
    (window, full)
}
