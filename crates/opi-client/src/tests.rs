// Client against scripted WebSocket server
use std::ffi::OsString;
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use opi_hub::{HubServerTask, SupervisorConfig, WorkerProgram, spawn_test_hub, spawn_tls_test_hub};
use opi_protocol::{
    AccessWidth, BUDGETS_VERSION, BreakpointKind, CommandDeadlines, EraseToken, ErrorAction,
    ErrorCode, FlashProgressStage, FlashRegion, ForceApproval, HubBounds, HubNegotiate,
    HubNegotiateParams, HubStatus, ImageFormat, Lenient, Liveness, Method, MethodBudget,
    OVERFLOW_LAG, RPC_API_VERSION, RpcErrorData, RunState, SessionId, SessionList, UserFileCheck,
    WORKER_KILL_BOUND, WORKER_START_BOUND, WatchAccess, call_ceiling,
};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::{self, Message};

use crate::client::connect;
use crate::reader::ended;
use crate::{BoundsSource, Client, ClientError, Event, Events, FallbackWhy, Options};

#[cfg(all(test, target_os = "linux"))]
mod connect_cases;
#[cfg(test)]
mod pinned;
#[cfg(test)]
mod trust;

type Server = WebSocketStream<tokio::net::TcpStream>;
type Payloads = Vec<Vec<u8>>;

/// Read timeout outside silence-net cases (never met, over the
/// longest `class_bounds` wait: core plus default limit, 15.12 s)
const LONG_READ_TIMEOUT: Duration = Duration::from_secs(18);
/// Silence-net read timeout (margins at least 2x)
const SHORT_READ_TIMEOUT: Duration = Duration::from_millis(300);
/// Watch time for a request that must not arrive
const QUIET_WINDOW: Duration = Duration::from_millis(400);
/// Bound on any test wait (stuck client fails)
const CASE_BOUND: Duration = Duration::from_secs(20);

fn options(read_timeout: Duration) -> Options {
    Options {
        liveness: Liveness {
            read_timeout,
            ..Liveness::DEFAULT
        },
        ..Options::default()
    }
}

fn negotiate_result(accepted: bool, api_version: &str) -> Value {
    json!({"accepted": accepted, "api_version": api_version, "min_client_api_version": api_version})
}

fn status_result(hub_version: &str) -> Value {
    json!({"api_version": RPC_API_VERSION, "hub_version": hub_version, "pid": 1, "uptime_ms": 0,
           "endpoint": "ws://127.0.0.1:1", "discovery_path": "x", "log_dir": "x"})
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(socket: &mut WebSocketStream<S>, frame: Value) {
    socket.send(Message::text(frame.to_string())).await.unwrap();
}

async fn reply<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
    id: &Value,
    result: Value,
) {
    send(socket, result_frame(id, result)).await;
}

/// Next client request (control frames skipped)
async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
) -> Option<Value> {
    while let Some(Ok(message)) = socket.next().await {
        if let Message::Text(text) = message {
            return Some(serde_json::from_str(text.as_str()).unwrap());
        }
    }
    None
}

/// Answer every request (negotiate accepted, rest get status)
async fn answer_all<S: AsyncRead + AsyncWrite + Unpin>(socket: &mut WebSocketStream<S>) {
    while let Some(request) = request(socket).await {
        let result = if request["method"] == "hub.negotiate" {
            negotiate_result(true, RPC_API_VERSION)
        } else {
            status_result("0")
        };
        reply(socket, &request["id"], result).await;
    }
}

/// Accept one client, answer negotiate, run script (returns URL)
async fn scripted<F, Fut>(script: F) -> String
where
    F: FnOnce(Server) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    scripted_negotiating(negotiate_result(true, RPC_API_VERSION), script).await
}

/// As scripted, negotiate answered with this result
async fn scripted_negotiating<F, Fut>(negotiated: Value, script: F) -> String
where
    F: FnOnce(Server) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let negotiate = request(&mut socket).await.unwrap();
        assert_eq!(negotiate["method"], "hub.negotiate");
        assert_eq!(negotiate["params"]["client_api_version"], RPC_API_VERSION);
        reply(&mut socket, &negotiate["id"], negotiated).await;
        script(socket).await;
    });
    format!("ws://{address}")
}

async fn connected<F, Fut>(read_timeout: Duration, script: F) -> Client
where
    F: FnOnce(Server) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    connect(&scripted(script).await, options(read_timeout))
        .await
        .unwrap()
}

async fn status(client: &Client) -> Result<opi_protocol::HubStatusResult, ClientError> {
    timeout(CASE_BOUND, client.call::<HubStatus>(()))
        .await
        .expect("the call never ended")
}

fn is_transport(result: &Result<impl std::fmt::Debug, ClientError>) -> bool {
    matches!(result, Err(ClientError::Transport(_)))
}

fn is_closed(result: &Result<impl std::fmt::Debug, ClientError>) -> bool {
    matches!(result, Err(ClientError::Closed))
}

#[tokio::test]
async fn a_refused_negotiation_is_incompatible_with_both_versions_and_closes_the_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (ended, socket_ended) = oneshot::channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let negotiate = request(&mut socket).await.unwrap();
        let result =
            json!({"accepted": false, "api_version": "9.1.0", "min_client_api_version": "9.0.0"});
        reply(&mut socket, &negotiate["id"], result).await;
        let rest = timeout(CASE_BOUND, request(&mut socket)).await;
        ended.send(rest).unwrap();
    });
    let refused = connect(&format!("ws://{address}"), options(LONG_READ_TIMEOUT)).await;
    match refused {
        Err(ClientError::Incompatible {
            api_version,
            min_client_api_version,
        }) => assert_eq!(
            (api_version.as_str(), min_client_api_version.as_str()),
            ("9.1.0", "9.0.0")
        ),
        other => panic!("expected Incompatible, got {other:?}"),
    }
    let rest = socket_ended.await.unwrap();
    assert!(
        matches!(rest, Ok(None)),
        "the socket should end with no further request: {rest:?}"
    );
}

// An incompatible answer prints each version in its own place
#[test]
fn an_incompatible_error_prints_both_versions() {
    let error = ClientError::Incompatible {
        api_version: "9.1.0".to_owned(),
        min_client_api_version: "9.0.0".to_owned(),
    };
    assert_eq!(
        error.to_string(),
        "opi-hub speaks 9.1.0 (oldest client 9.0.0)"
    );
}

#[tokio::test]
async fn an_error_reply_returns_its_code_message_and_typed_data() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        let error = json!({"code": -32602, "message": "bad params",
                           "data": {"code": "bad_thing", "detail": "why"}});
        send(
            &mut socket,
            json!({"jsonrpc": "2.0", "id": call["id"], "error": error}),
        )
        .await;
        answer_all(&mut socket).await;
    })
    .await;
    match status(&client).await {
        Err(ClientError::Hub {
            code,
            message,
            data,
            raw_data,
        }) => {
            assert_eq!(code, ErrorCode::InvalidParams);
            assert_eq!(message, "bad params");
            let data = data.expect("the data member reads");
            assert_eq!(data.code.as_deref(), Some("bad_thing"));
            assert_eq!(data.detail.as_deref(), Some("why"));
            assert_eq!(raw_data, None);
        }
        other => panic!("expected Hub, got {other:?}"),
    }
}

#[tokio::test]
async fn an_error_whose_data_does_not_read_keeps_code_and_message() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        let error =
            json!({"code": -32014, "message": "not yet", "data": "a string, not an object"});
        send(
            &mut socket,
            json!({"jsonrpc": "2.0", "id": call["id"], "error": error}),
        )
        .await;
        answer_all(&mut socket).await;
    })
    .await;
    match status(&client).await {
        Err(ClientError::Hub {
            code,
            message,
            data,
            raw_data,
        }) => {
            assert_eq!(code, ErrorCode::from(-32014));
            assert_eq!(message, "not yet");
            assert!(data.is_none());
            assert_eq!(raw_data, Some(json!("a string, not an object")));
        }
        other => panic!("expected Hub, got {other:?}"),
    }
}

#[tokio::test]
async fn a_garbled_frame_fails_the_waiting_call_with_transport_and_later_calls_with_closed() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        request(&mut socket).await.unwrap();
        socket.send(Message::text("{not json")).await.unwrap();
        answer_all(&mut socket).await;
    })
    .await;
    let garbled = status(&client).await;
    assert!(is_transport(&garbled), "{garbled:?}");
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

#[tokio::test]
async fn a_binary_frame_fails_the_waiting_call_with_transport_and_later_calls_with_closed() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        let frame = json!({"jsonrpc": "2.0", "id": call["id"], "result": status_result("0")});
        socket
            .send(Message::binary(frame.to_string().into_bytes()))
            .await
            .unwrap();
        answer_all(&mut socket).await;
    })
    .await;
    let binary = status(&client).await;
    assert!(is_transport(&binary), "{binary:?}");
    assert_eq!(binary.as_ref().unwrap_err().unreadable_result(), None);
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

#[tokio::test]
async fn a_result_that_does_not_read_fails_that_call_naming_the_method_and_the_next_call_works() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        reply(&mut socket, &call["id"], json!({"unexpected": 1})).await;
        answer_all(&mut socket).await;
    })
    .await;
    match status(&client).await {
        Err(error @ ClientError::Transport(_)) => {
            let text = error.to_string();
            assert!(text.contains("hub.status"), "{text}");
            assert!(text.contains("missing field"), "{text}");
            assert_eq!(error.unreadable_result(), Some(Method::HubStatus));
        }
        other => panic!("expected Transport, got {other:?}"),
    }
    let next = status(&client).await;
    assert!(next.is_ok(), "{next:?}");
}

#[tokio::test]
async fn a_reply_with_an_unknown_id_is_dropped_and_the_call_gets_its_own() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        reply(&mut socket, &json!(987_654), status_result("stray")).await;
        reply(&mut socket, &call["id"], status_result("own")).await;
        answer_all(&mut socket).await;
    })
    .await;
    assert_eq!(status(&client).await.unwrap().hub_version, "own");
    assert!(status(&client).await.is_ok());
}

#[tokio::test]
async fn an_error_reply_with_a_null_id_is_dropped_and_the_call_gets_its_own() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        let error = json!({"code": -32700, "message": "parse error"});
        send(
            &mut socket,
            json!({"jsonrpc": "2.0", "id": null, "error": error}),
        )
        .await;
        reply(&mut socket, &call["id"], status_result("own")).await;
        answer_all(&mut socket).await;
    })
    .await;
    assert_eq!(status(&client).await.unwrap().hub_version, "own");
    assert!(status(&client).await.is_ok());
}

#[tokio::test]
async fn a_negotiate_call_answered_not_accepted_is_incompatible_and_later_calls_are_closed() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        assert_eq!(call["method"], "hub.negotiate");
        reply(&mut socket, &call["id"], negotiate_result(false, "9.0.0")).await;
        answer_all(&mut socket).await;
    })
    .await;
    let refused = client
        .call::<HubNegotiate>(HubNegotiateParams {
            client_api_version: "9.0.0".to_owned(),
        })
        .await;
    assert!(
        matches!(&refused, Err(ClientError::Incompatible { api_version, .. }) if api_version == "9.0.0"),
        "{refused:?}"
    );
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

#[tokio::test]
async fn close_ends_the_connection_and_later_calls_are_closed() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        answer_all(&mut socket).await;
    })
    .await;
    assert!(status(&client).await.is_ok());
    timeout(CASE_BOUND, client.close()).await.unwrap();
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

#[tokio::test]
async fn a_close_frame_mid_call_gives_closed() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        request(&mut socket).await.unwrap();
        socket.close(None).await.unwrap();
        while socket.next().await.is_some() {}
    })
    .await;
    let closed = status(&client).await;
    assert!(is_closed(&closed), "{closed:?}");
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

#[tokio::test]
async fn a_tcp_drop_mid_call_gives_closed() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        request(&mut socket).await.unwrap();
        drop(socket);
    })
    .await;
    let dropped = status(&client).await;
    assert!(is_closed(&dropped), "{dropped:?}");
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

/// Hold requests, check quiet window, answer all (records peak)
async fn hold_then_answer(
    mut socket: Server,
    hold: usize,
    most_waiting: Arc<AtomicUsize>,
    on_full: Option<oneshot::Sender<()>>,
) {
    let mut waiting = Vec::new();
    while waiting.len() < hold {
        waiting.push(request(&mut socket).await.unwrap());
        most_waiting.fetch_max(waiting.len(), Ordering::SeqCst);
    }
    if let Some(on_full) = on_full {
        on_full.send(()).unwrap();
    }
    if let Ok(Some(extra)) = timeout(QUIET_WINDOW, request(&mut socket)).await {
        waiting.push(extra);
        most_waiting.fetch_max(waiting.len(), Ordering::SeqCst);
    }
    for call in waiting {
        reply(&mut socket, &call["id"], status_result("held")).await;
    }
    answer_all(&mut socket).await;
}

#[tokio::test]
async fn sixty_five_calls_together_never_show_the_hub_more_than_sixty_four_waiting() {
    let most_waiting = Arc::new(AtomicUsize::new(0));
    let most = Arc::clone(&most_waiting);
    let client = Arc::new(
        connected(LONG_READ_TIMEOUT, move |socket| {
            hold_then_answer(socket, opi_protocol::PENDING_REQUEST_LIMIT, most, None)
        })
        .await,
    );
    let calls: Vec<_> = (0..=opi_protocol::PENDING_REQUEST_LIMIT)
        .map(|_| {
            let client = Arc::clone(&client);
            tokio::spawn(async move { status(&client).await })
        })
        .collect();
    for call in calls {
        let result = call.await.unwrap();
        assert!(result.is_ok(), "{result:?}");
    }
    assert_eq!(
        most_waiting.load(Ordering::SeqCst),
        opi_protocol::PENDING_REQUEST_LIMIT
    );
}

#[tokio::test]
async fn dropped_calls_keep_their_slots_until_the_hub_answers() {
    let most_waiting = Arc::new(AtomicUsize::new(0));
    let most = Arc::clone(&most_waiting);
    let (held, all_held) = oneshot::channel();
    let client = Arc::new(
        connected(LONG_READ_TIMEOUT, move |socket| {
            hold_then_answer(
                socket,
                opi_protocol::PENDING_REQUEST_LIMIT,
                most,
                Some(held),
            )
        })
        .await,
    );
    let first: Vec<_> = (0..opi_protocol::PENDING_REQUEST_LIMIT)
        .map(|_| {
            let client = Arc::clone(&client);
            tokio::spawn(async move { status(&client).await })
        })
        .collect();
    timeout(CASE_BOUND, all_held).await.unwrap().unwrap();
    for call in &first {
        call.abort();
    }
    let second: Vec<_> = (0..opi_protocol::PENDING_REQUEST_LIMIT)
        .map(|_| {
            let client = Arc::clone(&client);
            tokio::spawn(async move { status(&client).await })
        })
        .collect();
    for call in second {
        let result = call.await.unwrap();
        assert!(result.is_ok(), "{result:?}");
    }
    assert_eq!(
        most_waiting.load(Ordering::SeqCst),
        opi_protocol::PENDING_REQUEST_LIMIT
    );
}

#[tokio::test]
async fn a_dropped_calls_late_reply_does_not_reach_the_next_call() {
    let (first_sent, first_arrived) = oneshot::channel();
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let first = request(&mut socket).await.unwrap();
        first_sent.send(()).unwrap();
        let second = request(&mut socket).await.unwrap();
        reply(&mut socket, &first["id"], status_result("late")).await;
        reply(&mut socket, &second["id"], status_result("fresh")).await;
        answer_all(&mut socket).await;
    })
    .await;
    let dropped = client.call::<HubStatus>(());
    tokio::select! {
        _ = dropped => panic!("the first call should still be waiting"),
        arrived = first_arrived => arrived.unwrap(),
    }
    assert_eq!(status(&client).await.unwrap().hub_version, "fresh");
}

/// Ping, answer each request late, report pings and pongs
async fn pinging(
    mut socket: Server,
    every: Duration,
    answer_after: Duration,
    mut stop: oneshot::Receiver<()>,
    report: oneshot::Sender<(Payloads, Payloads)>,
) {
    let (mut pings, mut pongs_read) = (Vec::new(), Vec::new());
    let mut ticker = tokio::time::interval(every);
    let (due, mut answers) = mpsc::unbounded_channel::<Value>();
    let mut pinging = true;
    loop {
        tokio::select! {
            _ = ticker.tick(), if pinging => {
                let payload = format!("ping-{}", pings.len()).into_bytes();
                socket.send(Message::Ping(payload.clone().into())).await.unwrap();
                pings.push(payload);
            }
            _ = &mut stop, if pinging => pinging = false,
            Some(id) = answers.recv() => reply(&mut socket, &id, status_result("late")).await,
            message = socket.next() => match message {
                Some(Ok(Message::Pong(payload))) => pongs_read.push(payload.to_vec()),
                Some(Ok(Message::Text(text))) => {
                    let request: Value = serde_json::from_str(text.as_str()).unwrap();
                    let due = due.clone();
                    tokio::spawn(async move {
                        sleep(answer_after).await;
                        let _ = due.send(request["id"].clone());
                    });
                }
                Some(Ok(_)) => {}
                _ => break,
            },
        }
    }
    let _ = report.send((pings, pongs_read));
}

#[tokio::test]
async fn a_reply_later_than_the_read_timeout_arrives_while_the_hub_pings() {
    let (_stop, stopped) = oneshot::channel();
    let (report, _) = oneshot::channel();
    let client = connected(SHORT_READ_TIMEOUT, move |socket| {
        pinging(
            socket,
            SHORT_READ_TIMEOUT / 3,
            SHORT_READ_TIMEOUT * 3,
            stopped,
            report,
        )
    })
    .await;
    let late = status(&client).await;
    assert_eq!(late.unwrap().hub_version, "late");
}

#[tokio::test]
async fn a_silent_hub_gives_timeout_then_closed() {
    let client = connected(SHORT_READ_TIMEOUT, |mut socket| async move {
        request(&mut socket).await.unwrap();
        sleep(CASE_BOUND).await;
    })
    .await;
    let silent = timeout(SHORT_READ_TIMEOUT * 10, client.call::<HubStatus>(())).await;
    assert!(
        matches!(silent, Ok(Err(ClientError::Timeout))),
        "{silent:?}"
    );
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

#[tokio::test]
async fn an_idle_client_answers_every_ping_and_stays_connected() {
    let (stop, stopped) = oneshot::channel();
    let (report, reported) = oneshot::channel();
    let client = connected(SHORT_READ_TIMEOUT, move |socket| {
        pinging(
            socket,
            SHORT_READ_TIMEOUT / 3,
            Duration::ZERO,
            stopped,
            report,
        )
    })
    .await;
    sleep(SHORT_READ_TIMEOUT * 3).await;
    stop.send(()).unwrap();
    // Last pong goes out on next read
    sleep(SHORT_READ_TIMEOUT / 3).await;
    let next = status(&client).await;
    assert!(next.is_ok(), "{next:?}");
    client.close().await;
    let (pings, pongs_read) = timeout(CASE_BOUND, reported).await.unwrap().unwrap();
    assert!(pings.len() >= 6, "only {} pings", pings.len());
    assert_eq!(pongs_read, pings);
}

// Target recovered notice with given event sequence
fn recovered(event_seq: u64) -> Value {
    json!({"jsonrpc": "2.0", "method": "session.target_recovered",
           "params": {"event_seq": event_seq, "session_id": SESSION, "target_epoch": 2,
                      "reason": "target_lost"}})
}

// Full notice channel never delays reply (stream ends in overflow)
#[tokio::test]
async fn a_full_notification_channel_never_holds_back_a_reply() {
    let capacity = usize::try_from(OVERFLOW_LAG).unwrap();
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(0)).await;
        for event_seq in 1..=OVERFLOW_LAG + 10 {
            send(&mut socket, recovered(event_seq)).await;
        }
        let call = request(&mut socket).await.unwrap();
        reply(&mut socket, &call["id"], status_result("own")).await;
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    assert_eq!(status(&client).await.unwrap().hub_version, "own");
    client.close().await;
    let seen = drain(&mut events).await;
    assert_eq!(seen.len(), capacity + 1);
    for (n, event) in seen[..capacity].iter().enumerate() {
        match event {
            Event::TargetRecovered(params) => {
                assert_eq!(params.event_seq, u64::try_from(n).unwrap() + 1);
            }
            other => panic!("item {n}: {other:?}"),
        }
    }
    assert!(
        matches!(
            seen[capacity],
            Event::ClientOverflowed {
                first_lost_event_seq: Some(seq)
            } if seq == OVERFLOW_LAG + 1
        ),
        "{:?}",
        seen[capacity]
    );
    assert!(events.next().await.is_none());
}

#[test]
fn options_debug_shows_the_liveness_and_whether_an_observer_is_set() {
    let plain = format!("{:?}", Options::default());
    assert!(
        plain.starts_with("Options { liveness: Liveness {"),
        "{plain}"
    );
    assert!(
        plain.ends_with("observer: false, name: \"opi-client\" }"),
        "{plain}"
    );
    let observed = Options {
        observer: Some(Arc::new(|_: crate::Direction, _: &str| {})),
        ..Options::default()
    };
    let shown = format!("{observed:?}");
    assert!(shown.contains("observer: true"), "{shown}");
}

#[test]
fn a_reset_or_aborted_socket_is_closed() {
    for kind in [
        std::io::ErrorKind::ConnectionReset,
        std::io::ErrorKind::ConnectionAborted,
    ] {
        let error = ended(tungstenite::Error::Io(kind.into()));
        assert!(matches!(error, ClientError::Closed), "{kind:?}: {error:?}");
    }
}

#[test]
fn any_other_socket_error_keeps_its_cause_as_transport() {
    let error = ended(tungstenite::Error::Io(std::io::ErrorKind::TimedOut.into()));
    assert!(matches!(error, ClientError::Transport(_)), "{error:?}");
}

/// Contract fixture session
const SESSION: &str = "sess-7f3b2c9d4e1a4b8c9d0e1f2a3b4c5d6e";

fn fixture_result(text: &str) -> Value {
    serde_json::from_str::<Value>(text).unwrap()["result"].clone()
}

fn snapshot(event_seq: u64) -> Value {
    let mut snapshot = fixture_result(include_str!(
        "../../../contracts/fixtures/res_session_subscribe_snapshot.json"
    ));
    snapshot["event_seq"] = event_seq.into();
    snapshot
}

// Contract result per session method
fn session_result(method: &str) -> Value {
    match method {
        "session.attach" => fixture_result(include_str!(
            "../../../contracts/fixtures/res_session_attach.json"
        )),
        "session.status" => fixture_result(include_str!(
            "../../../contracts/fixtures/res_session_status.json"
        )),
        "session.capabilities" => fixture_result(include_str!(
            "../../../contracts/fixtures/res_session_capabilities.json"
        )),
        "session.acquire_control" => serde_json::from_str::<Value>(include_str!(
            "../../../contracts/fixtures/ntf_session_control_changed.json"
        ))
        .unwrap()["params"]["to"]
            .clone(),
        "session.force_control" => fixture_result(include_str!(
            "../../../contracts/fixtures/res_session_force_control.json"
        )),
        "session.release_control" => json!({"released": true}),
        "session.detach" => fixture_result(include_str!(
            "../../../contracts/fixtures/res_session_detach.json"
        )),
        "session.list" => json!({"sessions": []}),
        "session.subscribe" => snapshot(0),
        other => panic!("no scripted result for {other}"),
    }
}

/// Answer each request with session result (and report it)
async fn answer_sessions(mut socket: Server, seen: mpsc::UnboundedSender<Value>) {
    while let Some(request) = request(&mut socket).await {
        let result = session_result(request["method"].as_str().unwrap());
        seen.send(request.clone()).unwrap();
        reply(&mut socket, &request["id"], result).await;
    }
}

fn named(name: &str) -> Options {
    Options {
        name: name.to_owned(),
        ..options(LONG_READ_TIMEOUT)
    }
}

async fn subscribed(client: &Client) -> (opi_protocol::SessionSnapshot, Events) {
    timeout(CASE_BOUND, client.subscribe())
        .await
        .expect("subscribe never ended")
        .unwrap()
}

async fn next_event(events: &mut Events) -> Option<Event> {
    timeout(CASE_BOUND, events.next())
        .await
        .expect("the stream neither gave an event nor ended")
}

async fn drain(events: &mut Events) -> Vec<Event> {
    let mut seen = Vec::new();
    while let Some(event) = next_event(events).await {
        seen.push(event);
    }
    seen
}

// Session sends client name only on calls the contract names
#[tokio::test]
async fn a_session_sends_the_clients_name_only_where_the_contract_has_one() {
    let (seen, mut requests) = mpsc::unbounded_channel();
    let url = scripted(|socket| answer_sessions(socket, seen)).await;
    let client = connect(&url, named("agent-a")).await.unwrap();
    let (session, attached) = client
        .attach("dap:0", Some("STM32F072RB"), None, false, None)
        .await
        .unwrap();
    let id: SessionId = SESSION.parse().unwrap();
    assert_eq!(session.id(), id);
    assert_eq!(attached.status.session_id, id);
    assert_eq!(session.status().await.unwrap().session_id, id);
    assert!(session.capabilities().await.unwrap().debug);
    session.acquire_control().await.unwrap();
    assert!(session.release_control().await.unwrap().released);
    let forced = session
        .force_control(ForceApproval::Interactive, "bench reset")
        .await
        .unwrap();
    let in_flight = forced.in_flight.expect("the fixture's in_flight");
    assert_eq!(
        (in_flight.operation_id, in_flight.kind.known().copied()),
        (12, Some(Method::FlashProgram))
    );
    session.detach().await.unwrap();
    client.call::<SessionList>(()).await.unwrap();
    subscribed(&client).await;
    client.close().await;

    let mut sent = Vec::new();
    while let Some(request) = requests.recv().await {
        sent.push(request);
    }
    let methods: Vec<&str> = sent
        .iter()
        .map(|request| request["method"].as_str().unwrap())
        .collect();
    assert_eq!(
        methods,
        [
            "session.attach",
            "session.status",
            "session.capabilities",
            "session.acquire_control",
            "session.release_control",
            "session.force_control",
            "session.detach",
            "session.list",
            "session.subscribe",
        ]
    );
    for request in &sent {
        let method = request["method"].as_str().unwrap();
        let client_id = request
            .get("params")
            .and_then(|params| params.get("client_id"));
        match method {
            "session.attach"
            | "session.detach"
            | "session.acquire_control"
            | "session.release_control"
            | "session.force_control" => {
                assert_eq!(client_id, Some(&json!("agent-a")), "{method}");
            }
            _ => assert_eq!(client_id, None, "{method}"),
        }
        if !matches!(
            method,
            "session.attach" | "session.list" | "session.subscribe"
        ) {
            assert_eq!(request["params"]["session_id"], SESSION, "{method}");
        }
    }
    assert_eq!(sent[0]["params"]["probe"], "dap:0");
    assert_eq!(sent[0]["params"]["target"], "STM32F072RB");
    assert_eq!(sent[5]["params"]["approval"], "interactive");
    assert_eq!(sent[5]["params"]["reason"], "bench reset");
}

// Client with no name set sends default name
#[tokio::test]
async fn a_client_with_no_name_set_sends_the_default() {
    let (seen, mut requests) = mpsc::unbounded_channel();
    let url = scripted(|socket| answer_sessions(socket, seen)).await;
    let client = connect(&url, options(LONG_READ_TIMEOUT)).await.unwrap();
    client
        .attach("dap:0", None, None, false, None)
        .await
        .unwrap();
    client
        .session(SESSION.parse().unwrap())
        .acquire_control()
        .await
        .unwrap();
    client.close().await;
    for _ in 0..2 {
        let request = requests.recv().await.unwrap();
        assert_eq!(request["params"]["client_id"], "opi-client", "{request}");
    }
}

// Event in same flush as subscribe reply reaches the stream
#[tokio::test]
async fn an_event_in_the_same_flush_as_the_subscribe_reply_is_in_the_stream() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        let answer = json!({"jsonrpc": "2.0", "id": subscribe["id"], "result": snapshot(41)});
        socket
            .feed(Message::text(answer.to_string()))
            .await
            .unwrap();
        socket
            .feed(Message::text(recovered(42).to_string()))
            .await
            .unwrap();
        socket.flush().await.unwrap();
        answer_all(&mut socket).await;
    })
    .await;
    let (snapshot, mut events) = subscribed(&client).await;
    assert_eq!(snapshot.event_seq, 41);
    match next_event(&mut events).await {
        Some(Event::TargetRecovered(params)) => {
            assert_eq!(params.event_seq, 42);
            assert_eq!(params.session_id, SESSION.parse().unwrap());
        }
        other => panic!("expected the event after the snapshot, got {other:?}"),
    }
}

// Later subscribe ends earlier stream
#[tokio::test]
async fn a_later_subscribe_ends_the_earlier_stream() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let first = request(&mut socket).await.unwrap();
        reply(&mut socket, &first["id"], snapshot(5)).await;
        send(&mut socket, recovered(6)).await;
        let second = request(&mut socket).await.unwrap();
        reply(&mut socket, &second["id"], snapshot(6)).await;
        send(&mut socket, recovered(7)).await;
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut first) = subscribed(&client).await;
    assert!(matches!(
        next_event(&mut first).await,
        Some(Event::TargetRecovered(params)) if params.event_seq == 6
    ));
    let (snapshot, mut second) = subscribed(&client).await;
    assert_eq!(snapshot.event_seq, 6);
    assert!(next_event(&mut first).await.is_none());
    assert!(matches!(
        next_event(&mut second).await,
        Some(Event::TargetRecovered(params)) if params.event_seq == 7
    ));
}

// opi-hub overflow notice ends stream (subscribe works again)
#[tokio::test]
async fn the_hubs_overflow_notice_ends_the_stream_and_subscribe_works_again() {
    let overflow = hubs_overflow();
    let client = connected(LONG_READ_TIMEOUT, move |mut socket| async move {
        let first = request(&mut socket).await.unwrap();
        reply(&mut socket, &first["id"], snapshot(6)).await;
        send(&mut socket, overflow).await;
        let second = request(&mut socket).await.unwrap();
        reply(&mut socket, &second["id"], snapshot(4200)).await;
        send(&mut socket, recovered(4201)).await;
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    match next_event(&mut events).await {
        Some(Event::Overflowed(params)) => {
            assert_eq!(params.lost.first_event_seq, 7);
            assert_eq!(params.lost.last_event_seq, 4200);
            assert_eq!(params.sessions[0].halts.user_halt, Some(2));
        }
        other => panic!("expected the overflow notice, got {other:?}"),
    }
    assert!(next_event(&mut events).await.is_none());
    let (snapshot, mut again) = subscribed(&client).await;
    assert_eq!(snapshot.event_seq, 4200);
    assert!(matches!(
        next_event(&mut again).await,
        Some(Event::TargetRecovered(params)) if params.event_seq == 4201
    ));
}

// Unknown and unreadable notices keep method and params
#[tokio::test]
async fn untyped_and_unreadable_notices_keep_their_method_and_params() {
    let bad_status = json!({"event_seq": 3, "session_id": SESSION});
    let notices = [
        json!({"jsonrpc": "2.0", "method": "session.from_mars", "params": {"event_seq": 2}}),
        json!({"jsonrpc": "2.0", "method": "session.from_mars"}),
        json!({"jsonrpc": "2.0", "method": "session.state_changed", "params": bad_status.clone()}),
        json!({"jsonrpc": "2.0", "method": "session.state_changed"}),
        recovered(4),
    ];
    let client = connected(LONG_READ_TIMEOUT, move |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(0)).await;
        for notice in notices {
            send(&mut socket, notice).await;
        }
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    match next_event(&mut events).await {
        Some(Event::Unknown { method, params }) => {
            assert_eq!(method, "session.from_mars");
            assert_eq!(params, Some(json!({"event_seq": 2})));
        }
        other => panic!("unknown method: {other:?}"),
    }
    match next_event(&mut events).await {
        Some(Event::Unknown { method, params }) => {
            assert_eq!(method, "session.from_mars");
            assert_eq!(params, None);
        }
        other => panic!("unknown method, no params: {other:?}"),
    }
    match next_event(&mut events).await {
        Some(Event::Unreadable {
            method,
            params,
            error,
        }) => {
            assert_eq!(method, "session.state_changed");
            assert_eq!(params, Some(bad_status));
            assert!(error.to_string().contains("status"), "{error}");
        }
        other => panic!("unreadable params: {other:?}"),
    }
    match next_event(&mut events).await {
        Some(Event::Unreadable { method, params, .. }) => {
            assert_eq!(method, "session.state_changed");
            assert_eq!(params, None);
        }
        other => panic!("no params: {other:?}"),
    }
    assert!(matches!(
        next_event(&mut events).await,
        Some(Event::TargetRecovered(params)) if params.event_seq == 4
    ));
}

// Every hub event gives back the method and params it was read from
#[test]
fn every_hub_event_gives_back_its_method_and_params() {
    let fixtures = [
        include_str!("../../../contracts/fixtures/ntf_session_state_changed.json"),
        include_str!("../../../contracts/fixtures/ntf_session_control_changed.json"),
        include_str!("../../../contracts/fixtures/ntf_session_operation_issued.json"),
        include_str!("../../../contracts/fixtures/ntf_flash_progress.json"),
        include_str!("../../../contracts/fixtures/ntf_session_target_recovered.json"),
        include_str!("../../../contracts/fixtures/ntf_hub_stopping_signal.json"),
    ];
    let mut frames: Vec<Value> = fixtures
        .iter()
        .map(|text| serde_json::from_str(text).unwrap())
        .collect();
    // State change sample drops what the typed status does not keep
    assert_eq!(frames[0]["method"], "session.state_changed");
    let status = &mut frames[0]["params"]["status"];
    status["detached_reason"] = Value::Null;
    frames.push(hubs_overflow());
    let mut methods: Vec<&str> = frames
        .iter()
        .map(|frame| frame["method"].as_str().unwrap())
        .collect();
    methods.sort_unstable();
    let mut kinds = opi_protocol::Notification::ALL.map(opi_protocol::Notification::name);
    kinds.sort_unstable();
    assert_eq!(methods, kinds);
    for frame in frames {
        let event = crate::events::read(serde_json::from_value(frame.clone()).unwrap());
        assert!(
            !matches!(event, Event::Unknown { .. } | Event::Unreadable { .. }),
            "{event:?}"
        );
        let (method, params) = event.to_notification().expect("an opi-hub event");
        assert_eq!(method, frame["method"]);
        assert_eq!(params, frame["params"]);
    }
}

// Unknown and unreadable events give back their method and params
#[test]
fn unknown_and_unreadable_events_give_back_their_method_and_params() {
    let bad_progress = json!({"stage": 42});
    let cases = [
        (
            json!({"jsonrpc": "2.0", "method": "probe.from_saturn", "params": {"lag": 5}}),
            json!({"lag": 5}),
        ),
        (
            json!({"jsonrpc": "2.0", "method": "session.to_jupiter"}),
            Value::Null,
        ),
        (
            json!({"jsonrpc": "2.0", "method": "flash.progress", "params": bad_progress.clone()}),
            bad_progress,
        ),
        (
            json!({"jsonrpc": "2.0", "method": "hub.stopping"}),
            Value::Null,
        ),
    ];
    for (frame, params) in cases {
        let event = crate::events::read(serde_json::from_value(frame.clone()).unwrap());
        let known = frame["method"]
            .as_str()
            .and_then(opi_protocol::Notification::from_name)
            .is_some();
        assert_eq!(
            matches!(event, Event::Unreadable { .. }),
            known,
            "{event:?}"
        );
        assert_eq!(matches!(event, Event::Unknown { .. }), !known, "{event:?}");
        let method = frame["method"].as_str().unwrap();
        assert_eq!(event.to_notification(), Some((method, params)));
    }
}

// Operation with unknown access width keeps its address and length
#[test]
fn a_session_operation_with_an_unknown_access_width_reads_as_an_operation() {
    let mut frame = operation("issued", "debug.read_memory", 9, 1, SESSION);
    frame["params"]["summary"] = json!({"address": 4096, "length": 8, "access_width": 64});
    let event = crate::events::read(serde_json::from_value(frame).unwrap());
    let Event::Operation(params) = &event else {
        panic!("{event:?}");
    };
    let summary = params.summary.as_ref().unwrap();
    assert_eq!(summary.access_width, Some(Lenient::Unknown(64)));
    assert_eq!((summary.address, summary.length), (Some(4096), Some(8)));
}

// A loss this client made gives no hub notification
#[test]
fn a_loss_this_client_made_gives_no_hub_notification() {
    for first_lost_event_seq in [Some(7), None] {
        let event = Event::ClientOverflowed {
            first_lost_event_seq,
        };
        assert_eq!(event.to_notification(), None);
    }
}

// Typed event keeps a value unknown to this build
#[tokio::test]
async fn a_state_change_from_a_newer_hub_reads() {
    let mut status = session_result("session.status");
    status["run_state"] = json!("from_mars");
    status["from_mars"] = json!(1);
    let notice = json!({"jsonrpc": "2.0", "method": "session.state_changed",
                        "params": {"event_seq": 1, "session_id": SESSION, "status": status}});
    let client = connected(LONG_READ_TIMEOUT, move |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(0)).await;
        send(&mut socket, notice).await;
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    match next_event(&mut events).await {
        Some(Event::StateChanged(params)) => {
            assert_eq!(
                params.status.run_state,
                RunState::Unknown("from_mars".into())
            );
        }
        other => panic!("{other:?}"),
    }
}

// Refused subscribe keeps earlier stream
#[tokio::test]
async fn a_refused_subscribe_keeps_the_earlier_stream() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let first = request(&mut socket).await.unwrap();
        reply(&mut socket, &first["id"], snapshot(5)).await;
        let second = request(&mut socket).await.unwrap();
        let error = json!({"code": -32603, "message": "no"});
        send(
            &mut socket,
            json!({"jsonrpc": "2.0", "id": second["id"], "error": error}),
        )
        .await;
        send(&mut socket, recovered(6)).await;
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut first) = subscribed(&client).await;
    let refused = timeout(CASE_BOUND, client.subscribe())
        .await
        .expect("subscribe never ended");
    assert!(
        matches!(refused, Err(ClientError::Hub { .. })),
        "{:?}",
        refused.map(|(snapshot, _)| snapshot)
    );
    assert!(matches!(
        next_event(&mut first).await,
        Some(Event::TargetRecovered(params)) if params.event_seq == 6
    ));
}

// Contract result per debug and flash method
fn debug_result(method: &str) -> Value {
    match method {
        "debug.list_registers" => {
            json!({"registers": [{"name": "pc", "value": 134_218_000_u64, "available": true}]})
        }
        "debug.read_register" => json!({"name": "pc", "value": 134_218_000_u64, "available": true}),
        "debug.read_memory" => fixture_result(include_str!(
            "../../../contracts/fixtures/res_debug_read_memory.json"
        )),
        "flash.program" | "flash.erase" => fixture_result(include_str!(
            "../../../contracts/fixtures/res_flash_program.json"
        )),
        _ => json!({"ok": true, "operation_id": OWN_OPERATION}),
    }
}

fn any_result(method: &str) -> Value {
    if method.starts_with("session.") {
        session_result(method)
    } else {
        debug_result(method)
    }
}

/// Operation id of call under test (as flash fixture)
const OWN_OPERATION: u64 = 11;
/// Controller connection of attach fixture
const OWN_CONNECTION: u64 = 7;
const OTHER_SESSION: &str = "sess-00000000000000000000000000000001";

// Session operation notice
fn operation(
    phase: &str,
    kind: &str,
    operation_id: u64,
    connection_id: u64,
    session: &str,
) -> Value {
    json!({"jsonrpc": "2.0", "method": "session.operation",
           "params": {"event_seq": 1, "session_id": session, "phase": phase,
                      "operation": {"kind": kind, "operation_id": operation_id},
                      "origin": {"client_id": "cli", "connection_id": connection_id}}})
}

fn own(phase: &str) -> Value {
    operation(
        phase,
        "flash.program",
        OWN_OPERATION,
        OWN_CONNECTION,
        SESSION,
    )
}

// Flash progress notice
fn progress(stage: &str, operation_id: u64, session: &str) -> Value {
    json!({"jsonrpc": "2.0", "method": "flash.progress",
           "params": {"event_seq": 1, "session_id": session, "operation_id": operation_id,
                      "stage": stage, "bytes_done": 0, "total_bytes": 4096}})
}

fn refusal() -> Value {
    json!({"code": -32011, "message": "observer cannot mutate the session"})
}

/// Scripted hub (logs every request read)
struct Hub {
    socket: Server,
    log: mpsc::UnboundedSender<Value>,
}

impl Hub {
    async fn next(&mut self) -> Value {
        let request = request(&mut self.socket).await.expect("the client hung up");
        self.log.send(request.clone()).ok();
        request
    }

    /// Read next request and answer with its result
    async fn answer(&mut self) -> Value {
        let request = self.next().await;
        self.reply(&request).await;
        request
    }

    async fn reply(&mut self, request: &Value) {
        let result = any_result(request["method"].as_str().unwrap());
        reply(&mut self.socket, &request["id"], result).await;
    }

    /// Answer the flash step read (session.status), read the flash call
    async fn flash(&mut self) -> Value {
        let status = self.answer().await;
        assert_eq!(status["method"], "session.status", "{status}");
        self.next().await
    }

    async fn fail(&mut self, request: &Value) {
        let frame = json!({"jsonrpc": "2.0", "id": request["id"], "error": refusal()});
        send(&mut self.socket, frame).await;
    }

    async fn notify(&mut self, frames: &[Value]) {
        for frame in frames {
            send(&mut self.socket, frame.clone()).await;
        }
    }

    /// Answer attach, event subscribe and first fence
    async fn open(&mut self) {
        for _ in 0..3 {
            self.answer().await;
        }
    }

    /// Answer all until client hangs up
    async fn rest(self) {
        self.rest_holding(|_| None).await;
    }

    /// Answer all until client hangs up, except requests `hold` gives
    /// notifications for: those stay unanswered, the notifications sent
    async fn rest_holding(mut self, mut hold: impl FnMut(&Value) -> Option<Vec<Value>> + Send) {
        while let Some(request) = request(&mut self.socket).await {
            self.log.send(request.clone()).ok();
            match hold(&request) {
                Some(frames) => self.notify(&frames).await,
                None => self.reply(&request).await,
            }
        }
    }
}

/// Client named cli on scripted hub, with opi-hub request log
async fn hub<F, Fut>(script: F) -> (Client, mpsc::UnboundedReceiver<Value>)
where
    F: FnOnce(Hub) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let (log, requests) = mpsc::unbounded_channel();
    let url = scripted(move |socket| script(Hub { socket, log })).await;
    (connect(&url, named("cli")).await.unwrap(), requests)
}

async fn methods(client: &Client, mut requests: mpsc::UnboundedReceiver<Value>) -> Vec<String> {
    client.close().await;
    let mut sent = Vec::new();
    while let Some(request) = timeout(CASE_BOUND, requests.recv()).await.expect("log") {
        sent.push(request["method"].as_str().unwrap().to_owned());
    }
    sent
}

async fn attached(client: &Client) -> crate::Session<'_> {
    client
        .attach("dap:0", Some("STM32F072RB"), None, false, None)
        .await
        .unwrap()
        .0
}

/// Event as (kind or progress stage, operation id, session)
fn seen(event: &Event) -> (String, u64, String) {
    match event {
        Event::Operation(params) => (
            format!("{:?}", params.phase).to_lowercase(),
            params
                .operation
                .operation_id
                .expect("a handed-on operation has an id"),
            params.session_id.to_string(),
        ),
        Event::FlashProgress(params) => (
            format!("{:?}", params.stage).to_lowercase(),
            params.operation_id,
            params.session_id.to_string(),
        ),
        other => panic!("handed on: {other:?}"),
    }
}

fn own_seen(what: &[&str]) -> Vec<(String, u64, String)> {
    what.iter()
        .map(|what| ((*what).to_owned(), OWN_OPERATION, SESSION.to_owned()))
        .collect()
}

fn image() -> Vec<u8> {
    vec![0xde, 0xad, 0xbe, 0xef]
}

fn is_fault(result: &Result<impl std::fmt::Debug, ClientError>, fault: &str) -> bool {
    match result {
        Err(ClientError::Transport(cause)) => {
            let cause: &(dyn std::error::Error + Send + Sync) = cause.as_ref();
            cause
                .downcast_ref::<crate::error::Fault>()
                .is_some_and(|found| format!("{found:?}") == fault)
        }
        _ => false,
    }
}

// Sixteen target calls send client name only on mutating ones
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one session walked through all sixteen calls in order, then one check of what was sent"
)]
async fn the_sixteen_target_calls_send_the_name_only_on_the_mutating_ones() {
    let (client, requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    assert_eq!(
        session.halt(Some(1000)).await.unwrap().operation_id,
        OWN_OPERATION
    );
    session.run().await.unwrap();
    session.step().await.unwrap();
    session.reset().await.unwrap();
    session.reset_halt(None).await.unwrap();
    assert_eq!(
        session.list_registers().await.unwrap().registers[0].name,
        "pc"
    );
    assert_eq!(
        session.read_register("pc").await.unwrap().value,
        134_218_000
    );
    session.write_register("r0", 7).await.unwrap();
    assert_eq!(
        session
            .read_memory(0x2000_0000, 4, None)
            .await
            .unwrap()
            .data,
        image()
    );
    session
        .write_memory(0x2000_0000, image(), None)
        .await
        .unwrap();
    session
        .set_breakpoint(0x0800_0100, BreakpointKind::Hardware)
        .await
        .unwrap();
    session.clear_breakpoint(0x0800_0100).await.unwrap();
    session
        .set_watchpoint(0x2000_0000, WatchAccess::Write)
        .await
        .unwrap();
    session.clear_watchpoint(0x2000_0000).await.unwrap();
    let programmed = session
        .program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
        .await
        .unwrap();
    assert_eq!(programmed.operation_id, OWN_OPERATION);
    let token = EraseToken {
        erase_all: None,
        target: "STM32F072RB".into(),
        region: FlashRegion::Main,
        identity_unverified: false,
        range: None,
        erase_sequence: false,
    };
    session.erase(FlashRegion::Main, Some(token)).await.unwrap();
    client.close().await;

    let mut sent = Vec::new();
    let mut requests = requests;
    while let Some(request) = requests.recv().await {
        sent.push(request);
    }
    let methods: Vec<&str> = sent[1..]
        .iter()
        .map(|request| request["method"].as_str().unwrap())
        .collect();
    assert_eq!(
        methods,
        [
            "debug.halt",
            "debug.run",
            "debug.step",
            "debug.reset",
            "debug.reset_halt",
            "debug.list_registers",
            "debug.read_register",
            "debug.write_register",
            "debug.read_memory",
            "debug.write_memory",
            "debug.set_breakpoint",
            "debug.clear_breakpoint",
            "debug.set_watchpoint",
            "debug.clear_watchpoint",
            "session.subscribe",
            "session.status",
            "flash.program",
            "session.status",
            "flash.erase",
        ]
    );
    for request in sent[1..]
        .iter()
        .filter(|sent| sent["method"] != "session.subscribe")
    {
        let method = request["method"].as_str().unwrap();
        let params = &request["params"];
        assert_eq!(params["session_id"], SESSION, "{method}");
        match method {
            // Flash step reads (session.status) are reads too
            "debug.list_registers"
            | "debug.read_register"
            | "debug.read_memory"
            | "session.status" => {
                assert_eq!(params.get("client_id"), None, "{method}");
            }
            _ => assert_eq!(params["client_id"], "cli", "{method}"),
        }
    }
    let params = |n: usize| &sent[n]["params"];
    assert_eq!(params(1)["timeout_ms"], 1000);
    assert_eq!(params(5).get("timeout_ms"), None);
    assert_eq!(params(7)["name"], "pc");
    assert_eq!(params(8)["value"], 7);
    assert_eq!(params(9)["length"], 4);
    assert_eq!(params(10)["data"], "3q2+7w==");
    assert_eq!(params(11)["kind"], "hardware");
    assert_eq!(params(13)["access"], "write");
    assert_eq!(params(17)["format"], "raw");
    assert_eq!(params(17)["base_address"], 0x0800_0000);
    assert_eq!(params(17).get("verify"), None);
    assert_eq!(params(19)["erase_token"]["target"], "STM32F072RB");
}

// program_with_options sends restore_unwritten only when given, program never
#[tokio::test]
async fn restore_unwritten_is_sent_only_when_given() {
    let (client, requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    for restore_unwritten in [Some(true), Some(false), None] {
        let options = crate::ProgramOptions {
            restore_unwritten,
            ..Default::default()
        };
        session
            .program_with_options(ImageFormat::Raw, image(), Some(0x0800_0000), options)
            .await
            .unwrap();
    }
    session
        .program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
        .await
        .unwrap();
    client.close().await;

    let mut sent = Vec::new();
    let mut requests = requests;
    while let Some(request) = requests.recv().await {
        sent.push(request);
    }
    let restores: Vec<Option<&Value>> = sent
        .iter()
        .filter(|request| request["method"] == "flash.program")
        .map(|request| request["params"].get("restore_unwritten"))
        .collect();
    assert_eq!(
        restores,
        [Some(&json!(true)), Some(&json!(false)), None, None]
    );
}

// set_watchpoint_with_length sends length only when given, set_watchpoint never
#[tokio::test]
async fn a_watchpoint_length_is_sent_only_when_given() {
    let (client, requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    for length in [Some(1), Some(8), None] {
        session
            .set_watchpoint_with_length(0x2000_0000, length, WatchAccess::Write)
            .await
            .unwrap();
    }
    session
        .set_watchpoint(0x2000_0000, WatchAccess::Write)
        .await
        .unwrap();
    client.close().await;

    let mut sent = Vec::new();
    let mut requests = requests;
    while let Some(request) = requests.recv().await {
        sent.push(request);
    }
    let lengths: Vec<Option<&Value>> = sent
        .iter()
        .filter(|request| request["method"] == "debug.set_watchpoint")
        .map(|request| request["params"].get("length"))
        .collect();
    assert_eq!(lengths, [Some(&json!(1)), Some(&json!(8)), None, None]);
}

// Memory calls send access width only when given
#[tokio::test]
async fn the_memory_calls_send_the_access_width_only_when_given() {
    let (client, requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    session
        .read_memory(0x2000_0000, 4, Some(AccessWidth::Bits16))
        .await
        .unwrap();
    session.read_memory(0x2000_0000, 4, None).await.unwrap();
    session
        .write_memory(0x2000_0000, image(), Some(AccessWidth::Bits32))
        .await
        .unwrap();
    session
        .write_memory(0x2000_0000, image(), Some(AccessWidth::Bits8))
        .await
        .unwrap();
    session
        .write_memory(0x2000_0000, image(), None)
        .await
        .unwrap();
    client.close().await;

    let mut sent = Vec::new();
    let mut requests = requests;
    while let Some(request) = requests.recv().await {
        sent.push(request);
    }
    let widths: Vec<(&str, Option<&Value>)> = sent[1..]
        .iter()
        .map(|request| {
            (
                request["method"].as_str().unwrap(),
                request["params"].get("access_width"),
            )
        })
        .collect();
    assert_eq!(
        widths,
        [
            ("debug.read_memory", Some(&json!(16))),
            ("debug.read_memory", None),
            ("debug.write_memory", Some(&json!(32))),
            ("debug.write_memory", Some(&json!(8))),
            ("debug.write_memory", None),
        ]
    );
}

// Watched call hands on only its own events (subscribes first)
#[tokio::test]
async fn call_with_events_hands_on_only_the_calls_own_events() {
    let (client, requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        hub.notify(&[
            operation(
                "issued",
                "flash.program",
                OWN_OPERATION,
                OWN_CONNECTION + 1,
                SESSION,
            ),
            operation(
                "issued",
                "flash.program",
                OWN_OPERATION,
                OWN_CONNECTION,
                OTHER_SESSION,
            ),
            operation(
                "issued",
                "debug.read_memory",
                OWN_OPERATION + 1,
                OWN_CONNECTION,
                SESSION,
            ),
            own("issued"),
            progress("erase", OWN_OPERATION + 1, SESSION),
            progress("erase", OWN_OPERATION, OTHER_SESSION),
            progress("erase", OWN_OPERATION, SESSION),
            operation(
                "result",
                "debug.read_memory",
                OWN_OPERATION + 1,
                OWN_CONNECTION,
                SESSION,
            ),
            progress("program", OWN_OPERATION, SESSION),
            own("result"),
        ])
        .await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned")
    .unwrap();
    assert_eq!(result.operation_id, OWN_OPERATION);
    assert_eq!(handed, own_seen(&["issued", "erase", "program", "result"]));
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.attach",
            "session.subscribe",
            "session.status",
            "session.status",
            "flash.program",
            "session.status",
        ]
    );
}

// Watched call returns after result event that follows reply
#[tokio::test]
async fn call_with_events_returns_after_a_result_that_follows_the_reply() {
    let (client, _requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        hub.notify(&[own("issued"), progress("verify", OWN_OPERATION, SESSION)])
            .await;
        hub.reply(&program).await;
        let fence = hub.next().await;
        hub.notify(&[own("result")]).await;
        hub.reply(&fence).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned");
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(handed, own_seen(&["issued", "verify", "result"]));
}

// Watched call passes over refused event that looks like its own
#[tokio::test]
async fn call_with_events_passes_over_a_refused_event_that_looks_like_its_own() {
    let mut refused = own("refused");
    refused["params"]["operation"]["operation_id"] = Value::Null;
    let (client, _requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        hub.notify(&[refused, own("issued"), own("result")]).await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned");
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(handed, own_seen(&["issued", "result"]));
}

// Events held before watched call see same events (one subscribe)
#[tokio::test]
async fn an_events_held_before_call_with_events_sees_the_same_events() {
    let (client, requests) = hub(|mut hub| async move {
        hub.answer().await;
        hub.answer().await;
        hub.answer().await;
        let program = hub.flash().await;
        hub.notify(&[
            own("issued"),
            progress("erase", OWN_OPERATION, SESSION),
            own("result"),
        ])
        .await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let (_, mut events) = subscribed(&client).await;
    let mut handed = Vec::new();
    timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned")
    .unwrap();
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(seen(&next_event(&mut events).await.unwrap()));
    }
    assert_eq!(held, handed);
    assert_eq!(handed, own_seen(&["issued", "erase", "result"]));
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.attach",
            "session.subscribe",
            "session.status",
            "session.status",
            "flash.program",
            "session.status",
        ]
    );
}

// In-flight subscribe is the only one and its events miss nothing
// Scripted hub drops recorded events on resubscribe (as real hub)
#[tokio::test]
async fn a_subscribe_in_flight_is_the_only_one_and_its_events_miss_nothing() {
    let earlier = OWN_OPERATION - 1;
    let (first_seen, tool_subscribe_sent) = oneshot::channel();
    let (client, requests) = hub(move |mut hub| async move {
        hub.answer().await;
        let tool = hub.next().await;
        first_seen.send(()).unwrap();
        let hidden = timeout(QUIET_WINDOW, request(&mut hub.socket))
            .await
            .ok()
            .flatten();
        hub.reply(&tool).await;
        if let Some(hidden) = hidden {
            hub.log.send(hidden.clone()).ok();
            hub.reply(&hidden).await;
        } else {
            hub.notify(&[operation(
                "result",
                "flash.program",
                earlier,
                OWN_CONNECTION,
                SESSION,
            )])
            .await;
        }
        hub.answer().await;
        let program = hub.flash().await;
        hub.notify(&[own("issued"), own("result")]).await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    let call = async {
        tool_subscribe_sent.await.unwrap();
        session
            .call_with_events(
                async |s| {
                    s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                        .await
                },
                |event| handed.push(seen(&event)),
            )
            .await
    };
    let ((_, mut events), result) = timeout(CASE_BOUND, async {
        tokio::join!(subscribed(&client), call)
    })
    .await
    .expect("the subscribe or call_with_events never ended");
    result.unwrap();
    assert_eq!(handed, own_seen(&["issued", "result"]));
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.attach",
            "session.subscribe",
            "session.status",
            "session.status",
            "flash.program",
            "session.status",
        ]
    );
    let held: Vec<_> = drain(&mut events).await.iter().map(seen).collect();
    let mut expected = vec![("result".to_owned(), earlier, SESSION.to_owned())];
    expected.extend(handed);
    assert_eq!(held, expected);
}

// Late issued event of earlier call is not taken as own
#[tokio::test]
async fn an_earlier_calls_late_issued_is_not_taken() {
    let earlier = OWN_OPERATION - 1;
    let (client, _requests) = hub(move |mut hub| async move {
        hub.answer().await;
        hub.answer().await;
        let fence = hub.next().await;
        hub.notify(&[
            operation("issued", "flash.program", earlier, OWN_CONNECTION, SESSION),
            progress("erase", earlier, SESSION),
        ])
        .await;
        hub.reply(&fence).await;
        let program = hub.flash().await;
        hub.notify(&[
            operation("result", "flash.program", earlier, OWN_CONNECTION, SESSION),
            own("issued"),
            own("result"),
        ])
        .await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned")
    .unwrap();
    assert_eq!(handed, own_seen(&["issued", "result"]));
}

// Second mutating call waits for watched call to return
#[tokio::test]
async fn a_second_mutating_call_waits_for_call_with_events() {
    let (started, program_seen) = oneshot::channel();
    let (client, requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        started.send(()).unwrap();
        // Request here belongs to other task (sent before call ends)
        if let Ok(Some(early)) = timeout(QUIET_WINDOW, request(&mut hub.socket)).await {
            hub.log.send(early.clone()).ok();
            hub.reply(&early).await;
        }
        hub.notify(&[own("issued"), own("result")]).await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let client = Arc::new(client);
    attached(&client).await;
    let other = Arc::clone(&client);
    let id: SessionId = SESSION.parse().unwrap();
    let session = client.session(id);
    let call = session.call_with_events(
        async |s| {
            s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                .await
        },
        |_| {},
    );
    let second = async {
        program_seen.await.unwrap();
        tokio::spawn(async move { other.session(id).run().await }).await
    };
    let (result, second) = timeout(CASE_BOUND, async { tokio::join!(call, second) })
        .await
        .expect("call_with_events or the second call never ended");
    result.unwrap();
    second.unwrap().unwrap();
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.attach",
            "session.subscribe",
            "session.status",
            "session.status",
            "flash.program",
            "session.status",
            "debug.run",
        ]
    );
}

// Watched call without known connection sends nothing
#[tokio::test]
async fn call_with_events_without_a_known_connection_sends_nothing() {
    let (client, requests) = hub(Hub::rest).await;
    let session = client.session(SESSION.parse().unwrap());
    let mut called = false;
    let mut handed = 0;
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                called = true;
                s.run().await
            },
            |_| handed += 1,
        ),
    )
    .await
    .expect("call_with_events never returned");
    assert!(is_fault(&result, "NoControl"), "{result:?}");
    assert!(!called);
    assert_eq!(handed, 0);
    assert!(methods(&client, requests).await.is_empty());
}

// Call refused before issued never calls callback
#[tokio::test]
async fn a_call_refused_before_issued_never_calls_the_callback() {
    let (client, _requests) = hub(|mut hub| async move {
        hub.open().await;
        let halt = hub.next().await;
        hub.fail(&halt).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = 0;
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(async |s| s.halt(None).await, |_| handed += 1),
    )
    .await
    .expect("call_with_events never returned");
    assert!(matches!(result, Err(ClientError::Hub { .. })), "{result:?}");
    assert_eq!(handed, 0);
}

// Call failing after issued returns after its result event
#[tokio::test]
async fn a_call_failing_after_issued_returns_after_its_result() {
    let (client, _requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        hub.fail(&program).await;
        let fence = hub.next().await;
        hub.notify(&[own("issued"), own("result")]).await;
        hub.reply(&fence).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned");
    assert!(matches!(result, Err(ClientError::Hub { .. })), "{result:?}");
    assert_eq!(handed, own_seen(&["issued", "result"]));
}

// Reply then opi-hub overflow returns reply result
#[tokio::test]
async fn a_reply_then_the_hubs_overflow_returns_the_reply() {
    let overflow = hubs_overflow();
    let (client, _requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        hub.notify(&[own("issued")]).await;
        hub.reply(&program).await;
        hub.notify(&[overflow]).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| {
                if !matches!(event, Event::Overflowed(_)) {
                    handed.push(seen(&event));
                }
            },
        ),
    )
    .await
    .expect("call_with_events never returned");
    assert_eq!(result.unwrap().operation_id, OWN_OPERATION);
    assert_eq!(handed, own_seen(&["issued"]));
}

/// opi-hub overflow notice fixture
fn hubs_overflow() -> Value {
    serde_json::from_str(include_str!(
        "../../../contracts/fixtures/ntf_session_subscription_overflowed.json"
    ))
    .unwrap()
}

/// Event as seen (either overflow as one kind)
fn seen_or_overflow(event: &Event) -> (String, u64, String) {
    match event {
        Event::Overflowed(_) | Event::ClientOverflowed { .. } => {
            ("overflow".to_owned(), 0, String::new())
        }
        other => seen(other),
    }
}

// Watched call hands opi-hub overflow once then nothing
#[tokio::test]
async fn call_with_events_hands_the_hubs_overflow_once_and_nothing_after() {
    let (client, _requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        hub.notify(&[
            own("issued"),
            hubs_overflow(),
            progress("program", OWN_OPERATION, SESSION),
        ])
        .await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let mut handed = Vec::new();
    let result = timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                s.program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen_or_overflow(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned");
    assert_eq!(result.unwrap().operation_id, OWN_OPERATION);
    let mut want = own_seen(&["issued"]);
    want.push(("overflow".to_owned(), 0, String::new()));
    assert_eq!(handed, want);
}

// Filter hands client overflow once and nothing after own result
#[test]
fn the_filter_hands_the_clients_overflow_once_and_nothing_after_the_own_result() {
    let read = |frame: Value| crate::events::read(serde_json::from_value(frame).unwrap());
    let lost = || Event::ClientOverflowed {
        first_lost_event_seq: Some(2),
    };
    let flashed = read(progress("program", OWN_OPERATION, SESSION));
    let mut overflow_after_issued = own_seen(&["issued"]);
    overflow_after_issued.push(("overflow".to_owned(), 0, String::new()));
    let cases = [
        (
            vec![read(own("issued")), lost(), flashed],
            overflow_after_issued,
        ),
        (
            vec![read(own("issued")), read(own("result")), lost()],
            own_seen(&["issued", "result"]),
        ),
    ];
    for (events, want) in cases {
        let method = Arc::new(OnceLock::new());
        method.set(Method::FlashProgram).unwrap();
        let mut filter =
            crate::session::Filter::new(SESSION.parse().unwrap(), OWN_CONNECTION, method);
        let mut handed = Vec::new();
        for event in events {
            filter.pass(event, &mut |event| handed.push(seen_or_overflow(&event)));
        }
        assert_eq!(handed, want);
    }
}

// Flash outlives its bound after opi-hub overflow
#[tokio::test]
async fn a_flash_outlives_its_bound_after_the_hubs_overflow() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let frames = vec![hubs_overflow()];
    let (client, _) = bounded_hub(with_bounds(bounds), move |hub| {
        program_under(hub, bound, frames, true)
    })
    .await;
    let session = attached(&client).await;
    let programmed = program(&session).await;
    assert_eq!(programmed.unwrap().operation_id, OWN_OPERATION);
}

/// Read timeout past flash bound (base ends at bound first)
const PAST_FLASH_BOUND: Duration = Duration::from_secs(1);

// Flash after opi-hub overflow ends on read timeout
#[tokio::test]
async fn a_flash_after_the_hubs_overflow_ends_on_the_read_timeout() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let read_timeout = bound + PAST_FLASH_BOUND;
    assert!(read_timeout > bound + BOUND_SLACK);
    let options = Options {
        liveness: Liveness {
            read_timeout,
            ..Liveness::DEFAULT
        },
        ..with_bounds(bounds)
    };
    let (client, _) = bounded_hub(options, |mut hub| async move {
        hub.answer().await;
        hub.answer().await;
        let _program = hub.flash().await;
        hub.notify(&[hubs_overflow()]).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let started = std::time::Instant::now();
    let programmed = program(&session).await;
    assert!(is_timeout(&programmed), "{programmed:?}");
    ended_at(started.elapsed(), read_timeout, BOUND_SLACK);
}

// Fixed bound call after opi-hub overflow still times out
#[tokio::test]
async fn a_fixed_bound_call_after_the_hubs_overflow_still_times_out() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::HubStatus);
    let (client, _) = bounded_hub(with_bounds(bounds), move |mut hub| async move {
        let _first = hub.next().await;
        sleep(bound * 3 / 4).await;
        hub.notify(&[hubs_overflow()]).await;
        let _second = hub.next().await;
        hub.rest().await;
    })
    .await;
    for _ in 0..2 {
        let started = std::time::Instant::now();
        let answer = status(&client).await;
        assert!(is_timeout(&answer), "{answer:?}");
        ended_at(started.elapsed(), bound, BOUND_SLACK);
    }
}

// Subscribe after opi-hub overflow brings flash bound back
#[tokio::test]
async fn a_subscribe_after_the_hubs_overflow_brings_the_flash_bound_back() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let (client, _) = bounded_hub(with_bounds(bounds), |mut hub| async move {
        hub.answer().await;
        hub.notify(&[hubs_overflow()]).await;
        let subscribe = hub.answer().await;
        assert_eq!(subscribe["method"], "session.subscribe", "{subscribe}");
        let _program = hub.flash().await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let started = std::time::Instant::now();
    let programmed = program(&session).await;
    assert!(is_timeout(&programmed), "{programmed:?}");
    ended_at(started.elapsed(), bound, BOUND_SLACK);
}

// Flash queued behind call at opi-hub overflow outlives its bound
#[tokio::test]
async fn a_flash_queued_behind_a_call_at_the_hubs_overflow_outlives_its_bound() {
    let bounds = tiny_bounds();
    let status_bound = limit(bounds, opi_protocol::Method::HubStatus);
    let flash_bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let (client, _) = bounded_hub(with_bounds(bounds), move |mut hub| async move {
        hub.answer().await;
        // Hold the status and answer every flash step up to the flash
        let program = loop {
            let request = hub.next().await;
            match request["method"].as_str() {
                Some("hub.status") => {}
                Some("flash.program") => break request,
                _ => hub.reply(&request).await,
            }
        };
        hub.notify(&[hubs_overflow()]).await;
        sleep(status_bound + flash_bound * 2).await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let (answer, programmed) = tokio::join!(status(&client), program(&session));
    assert!(is_timeout(&answer), "{answer:?}");
    assert_eq!(programmed.unwrap().operation_id, OWN_OPERATION);
}

// Wrong call inside watched call fails and sends nothing
#[tokio::test]
async fn a_wrong_call_inside_call_with_events_fails_and_sends_nothing() {
    let (client, requests) = hub(|mut hub| async move {
        hub.open().await;
        // Answer closure read, its fence and second call fence
        for _ in 0..3 {
            hub.answer().await;
        }
        let run = hub.next().await;
        hub.notify(&[
            operation(
                "issued",
                "debug.run",
                OWN_OPERATION,
                OWN_CONNECTION,
                SESSION,
            ),
            operation(
                "result",
                "debug.run",
                OWN_OPERATION,
                OWN_CONNECTION,
                SESSION,
            ),
        ])
        .await;
        hub.reply(&run).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let other: SessionId = OTHER_SESSION.parse().unwrap();
    let (mut to_other, mut nested) = (None, None);
    timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                to_other = Some(client.session(other).run().await);
                nested = Some(s.call_with_events(async |n| n.run().await, |_| {}).await);
                s.status().await
            },
            |_| {},
        ),
    )
    .await
    .expect("call_with_events never returned")
    .unwrap();
    let to_other = to_other.unwrap();
    assert!(is_fault(&to_other, "InsideCallWithEvents"), "{to_other:?}");
    let nested = nested.unwrap();
    assert!(is_fault(&nested, "InsideCallWithEvents"), "{nested:?}");

    let mut second = None;
    timeout(
        CASE_BOUND,
        session.call_with_events(
            async |s| {
                let first = s.run().await;
                second = Some(s.step().await);
                first
            },
            |_| {},
        ),
    )
    .await
    .expect("call_with_events never returned")
    .unwrap();
    let second = second.unwrap();
    assert!(is_fault(&second, "InsideCallWithEvents"), "{second:?}");
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.attach",
            "session.subscribe",
            "session.status",
            "session.status",
            "session.status",
            "session.status",
            "debug.run",
            "session.status",
        ]
    );
}

// Captured handle to same session makes the watched call
#[tokio::test]
async fn a_captured_handle_to_the_same_session_is_the_watched_call() {
    let (client, _requests) = hub(|mut hub| async move {
        hub.open().await;
        let program = hub.flash().await;
        hub.notify(&[
            own("issued"),
            progress("program", OWN_OPERATION, SESSION),
            own("result"),
        ])
        .await;
        hub.reply(&program).await;
        hub.rest().await;
    })
    .await;
    let session = attached(&client).await;
    let outer = client.session(SESSION.parse().unwrap());
    let mut handed = Vec::new();
    timeout(
        CASE_BOUND,
        session.call_with_events(
            async |_| {
                outer
                    .program(ImageFormat::Raw, image(), Some(0x0800_0000), None)
                    .await
            },
            |event| handed.push(seen(&event)),
        ),
    )
    .await
    .expect("call_with_events never returned")
    .unwrap();
    assert_eq!(handed, own_seen(&["issued", "program", "result"]));
}

// Flash progress reads as typed event (unknown stage kept)
#[tokio::test]
async fn flash_progress_reads_as_its_typed_event() {
    let notices = [
        progress("erase", OWN_OPERATION, SESSION),
        progress("fill", OWN_OPERATION, SESSION),
    ];
    let client = connected(LONG_READ_TIMEOUT, move |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(0)).await;
        for notice in notices {
            send(&mut socket, notice).await;
        }
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    match next_event(&mut events).await {
        Some(Event::FlashProgress(params)) => {
            assert_eq!(params.stage, FlashProgressStage::Erase);
            assert_eq!(params.operation_id, OWN_OPERATION);
            assert_eq!(params.total_bytes, 4096);
        }
        other => panic!("flash.progress: {other:?}"),
    }
    match next_event(&mut events).await {
        Some(Event::FlashProgress(params)) => {
            assert_eq!(params.stage, FlashProgressStage::Unknown("fill".into()));
        }
        other => panic!("fill: {other:?}"),
    }
}

// Connect bound, call bound and flash progress

/// Scheduling slack past a bound (client and test share runtime)
const BOUND_SLACK: Duration = Duration::from_millis(500);
/// Slowest host scheduler tick (Windows, 15.6 ms)
const TICK: Duration = Duration::from_millis(16);
/// Connect case bound and slack past it
const CONNECT_CASE_BOUND: Duration = Duration::from_millis(300);
const CONNECT_SLACK: Duration = Duration::from_millis(100);

/// Short opi-hub waits (fixed call bounds near 1 s margin floor)
fn tiny_bounds() -> opi_protocol::HubBounds {
    let ms = Duration::from_millis;
    opi_protocol::HubBounds {
        deadlines: opi_protocol::CommandDeadlines {
            core: ms(10),
            attach: ms(20),
            memory: ms(20),
            short: ms(20),
            flash_idle: Some(ms(20)),
        },
        worker_start: ms(5),
        worker_kill: ms(5),
        clock: opi_protocol::TransferClock::NONE,
    }
}

/// Short opi-hub waits (core and other classes 590 ms apart, over slack)
fn class_bounds() -> opi_protocol::HubBounds {
    let ms = Duration::from_millis;
    opi_protocol::HubBounds {
        deadlines: opi_protocol::CommandDeadlines {
            core: ms(10),
            attach: ms(600),
            memory: ms(600),
            short: ms(600),
            flash_idle: Some(ms(20)),
        },
        worker_start: ms(5),
        worker_kill: ms(5),
        clock: opi_protocol::TransferClock::NONE,
    }
}

fn limit(bounds: opi_protocol::HubBounds, method: opi_protocol::Method) -> Duration {
    bounds.call_bound(method).unwrap().limit
}

fn with_bounds(bounds: opi_protocol::HubBounds) -> Options {
    Options {
        bounds,
        name: "cli".to_owned(),
        ..options(LONG_READ_TIMEOUT)
    }
}

/// Scripted hub client with given options
async fn bounded_hub<F, Fut>(
    options: Options,
    script: F,
) -> (Client, mpsc::UnboundedReceiver<Value>)
where
    F: FnOnce(Hub) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    bounded_hub_negotiating(options, negotiate_result(true, RPC_API_VERSION), script).await
}

/// As `bounded_hub`, negotiate answered with this result
async fn bounded_hub_negotiating<F, Fut>(
    options: Options,
    negotiated: Value,
    script: F,
) -> (Client, mpsc::UnboundedReceiver<Value>)
where
    F: FnOnce(Hub) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let (log, requests) = mpsc::unbounded_channel();
    let url = scripted_negotiating(negotiated, move |socket| script(Hub { socket, log })).await;
    (connect(&url, options).await.unwrap(), requests)
}

fn is_timeout(result: &Result<impl std::fmt::Debug, ClientError>) -> bool {
    matches!(result, Err(ClientError::Timeout))
}

/// Assert elapsed within bound plus slack
fn ended_at(elapsed: Duration, bound: Duration, slack: Duration) {
    assert!(
        elapsed >= bound && elapsed <= bound + slack,
        "ended after {elapsed:?}, bound {bound:?}"
    );
}

/// TCP listener that reads one connection and never answers
async fn never_upgrades() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_until_closed(&mut stream).await;
    });
    (address, held)
}

/// Read a stream until it closes, answering nothing
async fn read_until_closed<S: AsyncRead + Unpin>(stream: &mut S) {
    use tokio::io::AsyncReadExt;
    let mut buffer = [0_u8; 4096];
    while stream.read(&mut buffer).await.is_ok_and(|read| read > 0) {}
}

fn connect_options() -> Options {
    Options {
        connect_bound: CONNECT_CASE_BOUND,
        ..options(LONG_READ_TIMEOUT)
    }
}

// Connect to non-upgrading listener times out within bound
#[tokio::test]
async fn connect_times_out_against_a_listener_that_never_upgrades() {
    let (address, held) = never_upgrades().await;
    let started = std::time::Instant::now();
    let connected = timeout(
        CASE_BOUND,
        connect(&format!("ws://{address}"), connect_options()),
    )
    .await
    .expect("connect never ended");
    assert!(
        matches!(connected, Err(ClientError::Timeout)),
        "{:?}",
        connected.err()
    );
    ended_at(started.elapsed(), CONNECT_CASE_BOUND, TICK + CONNECT_SLACK);
    held.abort();
}

// Discovered connect on the same listener gives no secure connection
#[tokio::test]
async fn connect_discovered_gives_no_secure_connection_against_the_same_listener() {
    let (address, held) = never_upgrades().await;
    let (_dir, run) = pinned::run_folder();
    pinned::write_key(&run, pinned::TOKEN, &pinned::test_key(false).pem);
    pinned::write_discovery(&run, &format!("wss://{address}"));
    let started = std::time::Instant::now();
    let connected = timeout(
        CASE_BOUND,
        crate::connect_discovered_pinned(run.path(), connect_options()),
    )
    .await
    .expect("connect never ended");
    let Err(error) = connected else {
        panic!("connected to a listener that never answers");
    };
    pinned::no_secure_connection_at(&error, &format!("wss://{address}"));
    ended_at(started.elapsed(), CONNECT_CASE_BOUND, TICK + CONNECT_SLACK);
    held.abort();
}

// Error of a discovered pinned connect through this run folder
async fn discovered_error(
    run: &opi_crash::private::PrivateFolder,
    options: Options,
) -> ClientError {
    match crate::connect_discovered_pinned(run.path(), options).await {
        Ok(_) => panic!("connected with no opi-hub"),
        Err(error) => error,
    }
}

// Only a refused connect or a missing record reads as no hub there
#[tokio::test]
async fn no_listener_is_true_only_for_a_refused_connect_or_no_record() {
    let key = pinned::test_key(false);
    let (_dir, run) = pinned::run_folder();
    pinned::write_key(&run, pinned::TOKEN, &key.pem);
    let no_record = discovered_error(&run, options(LONG_READ_TIMEOUT)).await;
    assert!(no_record.no_listener(), "{no_record:?}");
    // Bound but never listening, held so no other test takes the port
    let unlistened = tokio::net::TcpSocket::new_v4().unwrap();
    unlistened.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    pinned::write_discovery(&run, &format!("wss://{}", unlistened.local_addr().unwrap()));
    let closed_port = discovered_error(&run, options(LONG_READ_TIMEOUT)).await;
    assert!(closed_port.no_listener(), "{closed_port:?}");
    drop(unlistened);
    pinned::write_json(&run, opi_protocol::DISCOVERY_FILE, &"not a record");
    let bad_record = discovered_error(&run, options(LONG_READ_TIMEOUT)).await;
    pinned::write_discovery(&run, "wss://127.0.0.1");
    let no_port = discovered_error(&run, options(LONG_READ_TIMEOUT)).await;
    let discovery = run.path().join(opi_protocol::DISCOVERY_FILE);
    std::fs::remove_file(&discovery).unwrap();
    std::fs::create_dir(&discovery).unwrap();
    let folder_record = discovered_error(&run, options(LONG_READ_TIMEOUT)).await;
    let config = pinned::server_config(
        pinned::certified(&key.cert, &key.key),
        &rustls::version::TLS13,
    );
    let listener = pinned::listen(config, pinned::Upgrade::Never).await;
    let stalled_upgrade = crate::connect_pinned(&listener.url(), run.path(), connect_options())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(stalled_upgrade, ClientError::Timeout),
        "{stalled_upgrade:?}"
    );
    let url = listener.url();
    let path = run.path().join(opi_protocol::ACCESS_KEY_FILE);
    let unreadable = ClientError::transport(crate::error::Fault::Discovery {
        path: discovery,
        source: std::io::ErrorKind::PermissionDenied.into(),
    });
    let access = [
        crate::AccessError::NoSecureConnection {
            url: url.clone(),
            source: Arc::new(std::io::ErrorKind::TimedOut.into()),
        },
        crate::AccessError::NotTheHub {
            url: url.clone(),
            path: path.clone(),
        },
        crate::AccessError::Refused { url, path },
    ];
    for error in [
        bad_record,
        no_port,
        folder_record,
        stalled_upgrade,
        unreadable,
    ]
    .into_iter()
    .chain(access.into_iter().map(ClientError::Access))
    {
        assert!(!error.no_listener(), "{error:?}");
    }
}

// Handshake answered at half the bound connects
#[tokio::test]
async fn a_handshake_answered_at_half_the_bound_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        sleep(CONNECT_CASE_BOUND / 2).await;
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        answer_all(&mut socket).await;
    });
    let connected = connect(&format!("ws://{address}"), connect_options()).await;
    assert!(connected.is_ok(), "{:?}", connected.err());
}

/// Ping, log each request, send only replies the test gives
async fn pinged(
    mut socket: Server,
    every: Duration,
    seen: mpsc::UnboundedSender<Value>,
    mut answers: mpsc::UnboundedReceiver<(Value, Value)>,
) {
    let mut ticker = tokio::time::interval(every);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if socket.send(Message::Ping(b"ping".to_vec().into())).await.is_err() {
                    break;
                }
            }
            Some((id, result)) = answers.recv() => reply(&mut socket, &id, result).await,
            message = socket.next() => match message {
                Some(Ok(Message::Text(text))) => {
                    seen.send(serde_json::from_str(text.as_str()).unwrap()).unwrap();
                }
                Some(Ok(_)) => {}
                _ => break,
            },
        }
    }
}

async fn seen_next(seen: &mut mpsc::UnboundedReceiver<Value>) -> Value {
    timeout(CASE_BOUND, seen.recv()).await.unwrap().unwrap()
}

// Unanswered call times out despite pings (late answer dropped)
#[tokio::test]
async fn a_call_the_hub_never_answers_times_out_though_the_hub_pings() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::HubStatus);
    let (seen_tx, mut seen) = mpsc::unbounded_channel();
    let (answers, answer_rx) = mpsc::unbounded_channel();
    let url = scripted(move |socket| pinged(socket, bound / 10, seen_tx, answer_rx)).await;
    let client = connect(&url, with_bounds(bounds)).await.unwrap();

    let started = std::time::Instant::now();
    let unanswered = status(&client).await;
    assert!(is_timeout(&unanswered), "{unanswered:?}");
    ended_at(started.elapsed(), bound, BOUND_SLACK);
    let first = seen_next(&mut seen).await;

    let (second, ()) = tokio::join!(status(&client), async {
        let second = seen_next(&mut seen).await;
        answers
            .send((second["id"].clone(), status_result("fresh")))
            .unwrap();
    });
    assert_eq!(second.unwrap().hub_version, "fresh");

    answers
        .send((first["id"].clone(), status_result("late")))
        .unwrap();
    let (third, ()) = tokio::join!(status(&client), async {
        let third = seen_next(&mut seen).await;
        answers
            .send((third["id"].clone(), status_result("third")))
            .unwrap();
    });
    assert_eq!(third.unwrap().hub_version, "third");
}

// Timed-out call keeps its slot until late answer (64 slots)
#[tokio::test]
async fn a_timed_out_calls_slot_stays_until_its_late_answer() {
    let bounds = tiny_bounds();
    let (first_timed_out, timed_out) = oneshot::channel::<()>();
    let (report, extra_arrived) = oneshot::channel();
    let url = scripted(move |mut socket| async move {
        let first = request(&mut socket).await.unwrap();
        timed_out.await.unwrap();
        let mut held = Vec::new();
        while held.len() < opi_protocol::PENDING_REQUEST_LIMIT - 1 {
            held.push(request(&mut socket).await.unwrap());
        }
        let extra = timeout(QUIET_WINDOW, request(&mut socket)).await;
        report.send(extra.is_ok()).unwrap();
        if let Ok(Some(extra)) = extra {
            held.push(extra);
        }
        reply(&mut socket, &first["id"], status_result("late")).await;
        for call in held {
            reply(&mut socket, &call["id"], status_result("held")).await;
        }
        answer_all(&mut socket).await;
    })
    .await;
    let client = Arc::new(connect(&url, with_bounds(bounds)).await.unwrap());
    let unanswered = status(&client).await;
    assert!(is_timeout(&unanswered), "{unanswered:?}");
    first_timed_out.send(()).unwrap();
    let calls: Vec<_> = (0..opi_protocol::PENDING_REQUEST_LIMIT)
        .map(|_| {
            let client = Arc::clone(&client);
            tokio::spawn(async move { status(&client).await })
        })
        .collect();
    assert!(
        !timeout(CASE_BOUND, extra_arrived).await.unwrap().unwrap(),
        "the 64th further call reached opi-hub while the timed-out call held its slot"
    );
    for call in calls {
        let result = call.await.unwrap();
        assert!(result.is_ok(), "{result:?}");
    }
}

// Core call times out before memory call (each own bound)
#[tokio::test]
async fn a_core_call_times_out_before_a_default_call() {
    let bounds = class_bounds();
    let core = limit(bounds, opi_protocol::Method::DebugStep);
    let default = limit(bounds, opi_protocol::Method::DebugReadMemory);
    assert!(core + BOUND_SLACK < default, "{core:?} {default:?}");
    let (client, mut requests) = bounded_hub(with_bounds(bounds), |mut hub| async move {
        hub.answer().await;
        hub.next().await;
        hub.next().await;
        sleep(CASE_BOUND).await;
    })
    .await;
    let session = attached(&client).await;
    let started = std::time::Instant::now();
    let ((stepped, step_at), (read, read_at)) =
        tokio::join!(async { (session.step().await, started.elapsed()) }, async {
            (
                session.read_memory(0x2000_0000, 4, None).await,
                started.elapsed(),
            )
        },);
    assert!(is_timeout(&stepped), "{stepped:?}");
    assert!(is_timeout(&read), "{read:?}");
    ended_at(step_at, core, BOUND_SLACK);
    ended_at(read_at, core + default, BOUND_SLACK * 2);
    let sent: Vec<Value> = (0..3).map(|_| requests.try_recv().unwrap()).collect();
    assert_eq!(sent[1]["method"], "debug.step");
    assert_eq!(sent[2]["method"], "debug.read_memory");
}

// Two calls answered at 0.8 bound each both succeed
#[tokio::test]
async fn two_calls_answered_at_0_8_bound_each_both_succeed() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::HubStatus);
    let url = scripted(move |mut socket| async move {
        let first = request(&mut socket).await.unwrap();
        let second = request(&mut socket).await.unwrap();
        sleep(bound * 4 / 5).await;
        reply(&mut socket, &first["id"], status_result("first")).await;
        sleep(bound * 4 / 5).await;
        reply(&mut socket, &second["id"], status_result("second")).await;
        answer_all(&mut socket).await;
    })
    .await;
    let client = connect(&url, with_bounds(bounds)).await.unwrap();
    let (first, second) = tokio::join!(status(&client), status(&client));
    assert_eq!(first.unwrap().hub_version, "first");
    assert_eq!(second.unwrap().hub_version, "second");
}

// Call behind timed-out call gets own full bound
#[tokio::test]
async fn a_call_behind_a_timed_out_call_gets_its_own_full_bound() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::HubStatus);
    let url = scripted(move |mut socket| async move {
        let _never = request(&mut socket).await.unwrap();
        let second = request(&mut socket).await.unwrap();
        sleep(bound + bound * 4 / 5).await;
        reply(&mut socket, &second["id"], status_result("second")).await;
        answer_all(&mut socket).await;
    })
    .await;
    let client = connect(&url, with_bounds(bounds)).await.unwrap();
    let (first, second) = tokio::join!(status(&client), status(&client));
    assert!(is_timeout(&first), "{first:?}");
    assert_eq!(second.unwrap().hub_version, "second");
}

/// Hold program three bounds (frames every half bound), then answer
async fn program_under(mut hub: Hub, bound: Duration, frames: Vec<Value>, ping: bool) {
    hub.answer().await;
    hub.answer().await;
    let program = hub.flash().await;
    for _ in 0..6 {
        sleep(bound / 2).await;
        hub.notify(&frames).await;
        if ping {
            hub.socket
                .send(Message::Ping(b"ping".to_vec().into()))
                .await
                .unwrap();
        }
    }
    hub.reply(&program).await;
    hub.rest().await;
}

async fn program(session: &crate::Session<'_>) -> Result<opi_protocol::FlashResult, ClientError> {
    timeout(
        CASE_BOUND,
        session.program(ImageFormat::Raw, image(), Some(0x0800_0000), None),
    )
    .await
    .expect("program never ended")
}

// Program survives three bounds of its own progress
#[tokio::test]
async fn program_survives_three_bounds_of_its_own_progress() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let frames = vec![progress("program", OWN_OPERATION, SESSION)];
    let (client, _) = bounded_hub(with_bounds(bounds), move |hub| {
        program_under(hub, bound, frames, false)
    })
    .await;
    let session = attached(&client).await;
    let programmed = program(&session).await;
    assert_eq!(programmed.unwrap().operation_id, OWN_OPERATION);
}

// The same with a start deadline, so its own progress holds it open
#[tokio::test]
async fn program_with_a_start_deadline_survives_three_bounds_of_its_own_progress() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let frames = vec![progress("program", OWN_OPERATION, SESSION)];
    let (client, mut requests) = bounded_hub_negotiating(
        with_bounds(bounds),
        negotiate_with_start_within(),
        move |hub| program_under(hub, bound, frames, false),
    )
    .await;
    let session = attached(&client).await;
    let programmed = program(&session).await;
    assert_eq!(programmed.unwrap().operation_id, OWN_OPERATION);
    let flashes = sent_of(&mut requests, "flash.program");
    assert_eq!(flashes.len(), 1, "{flashes:?}");
    start_within_of(&flashes[0]);
}

// Progress for other session does not restart clock
#[tokio::test]
async fn progress_for_another_session_does_not_extend_program() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let frames = vec![progress("program", OWN_OPERATION, OTHER_SESSION)];
    let (client, _) = bounded_hub(with_bounds(bounds), move |hub| {
        program_under(hub, bound, frames, false)
    })
    .await;
    let session = attached(&client).await;
    let started = std::time::Instant::now();
    let programmed = program(&session).await;
    assert!(is_timeout(&programmed), "{programmed:?}");
    ended_at(started.elapsed(), bound, BOUND_SLACK);
}

// Operation notices and pings do not restart clock
#[tokio::test]
async fn operation_notices_and_pings_do_not_extend_program() {
    let bounds = tiny_bounds();
    let bound = limit(bounds, opi_protocol::Method::FlashProgram);
    let frames = vec![own("issued")];
    let (client, _) = bounded_hub(with_bounds(bounds), move |hub| {
        program_under(hub, bound, frames, true)
    })
    .await;
    let session = attached(&client).await;
    let started = std::time::Instant::now();
    let programmed = program(&session).await;
    assert!(is_timeout(&programmed), "{programmed:?}");
    ended_at(started.elapsed(), bound, BOUND_SLACK);
}

// Program on unsubscribed connection subscribes first
#[tokio::test]
async fn program_on_an_unsubscribed_connection_subscribes_first() {
    let (client, requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    program(&session).await.unwrap();
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.attach",
            "session.subscribe",
            "session.status",
            "flash.program"
        ]
    );
}

/// Listener answering upgrade with given status and body
async fn http_answer(status: &'static str, body: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !head.ends_with(b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            assert!(read > 0, "the client hung up before its request ended");
            head.extend_from_slice(&buffer[..read]);
        }
        let answer = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(answer.as_bytes()).await.unwrap();
        let _ = stream.read(&mut buffer).await;
    });
    format!("ws://{address}")
}

// 403 reads as origin rejected (with or without body)
#[tokio::test]
async fn a_403_with_a_body_is_origin_rejected_with_the_body() {
    let body = "origin http://evil.example is not allowed";
    let url = http_answer("403 Forbidden", body).await;
    // Contract fixture data of -32027, compared whole
    let row = json!({"code": "origin_rejected", "action": "stop", "target_state_uncertain": false});
    match connect(&url, options(LONG_READ_TIMEOUT)).await.err() {
        Some(ClientError::Hub {
            code,
            message,
            data,
            raw_data,
        }) => {
            assert_eq!(code, ErrorCode::OriginRejected);
            assert!(message.contains(body), "{message}");
            assert_eq!(serde_json::to_value(data.as_deref()).unwrap(), row);
            assert!(raw_data.is_none(), "{raw_data:?}");
        }
        other => panic!("{other:?}"),
    }
    let url = http_answer("403 Forbidden", "").await;
    let bare = connect(&url, options(LONG_READ_TIMEOUT)).await.err();
    assert!(
        matches!(
            bare,
            Some(ClientError::Hub {
                code: ErrorCode::OriginRejected,
                ..
            })
        ),
        "{bare:?}"
    );
    if let Some(ClientError::Hub {
        message,
        data,
        raw_data,
        ..
    }) = bare
    {
        assert_eq!(message, "opi-hub refused the handshake (HTTP 403)");
        assert_eq!(serde_json::to_value(data.as_deref()).unwrap(), row);
        assert!(raw_data.is_none(), "{raw_data:?}");
    }
}

// 404 stays transport error
#[tokio::test]
async fn a_404_stays_transport() {
    let url = http_answer("404 Not Found", "no").await;
    let refused = connect(&url, options(LONG_READ_TIMEOUT)).await;
    assert!(is_transport(&refused), "{:?}", refused.err());
}

// Broken pipe reads as closed (as reset or abort)
#[test]
fn a_broken_pipe_is_closed() {
    let error = ended(tungstenite::Error::Io(
        std::io::ErrorKind::BrokenPipe.into(),
    ));
    assert!(matches!(error, ClientError::Closed), "{error:?}");
}

// Session list waits past fixed bounds until silence net
#[tokio::test]
async fn a_pinged_session_list_waits_past_every_fixed_bound_until_the_silence_net() {
    let bounds = tiny_bounds();
    // Read bounds of RTT and semihosting are wait caps, not hub bounds
    let longest = opi_protocol::Method::ALL
        .into_iter()
        .filter(|method| {
            !matches!(
                method,
                opi_protocol::Method::RttRead | opi_protocol::Method::SemihostingRead
            )
        })
        .filter_map(|method| bounds.call_bound(method))
        .map(|bound| bound.limit)
        .max()
        .unwrap();
    let (stop, stopped) = oneshot::channel();
    let (report, _) = oneshot::channel();
    // Scripted hub stays silent past the longest bound
    // rtt.subscribe keeps its 60 s scan budget floor under tiny bounds
    let silent = longest + CASE_BOUND;
    let url =
        scripted(move |socket| pinging(socket, SHORT_READ_TIMEOUT / 3, silent, stopped, report))
            .await;
    let options = Options {
        bounds,
        ..options(SHORT_READ_TIMEOUT)
    };
    let client = connect(&url, options).await.unwrap();
    let mut listing = Box::pin(client.call::<SessionList>(()));
    let early = timeout(longest + BOUND_SLACK, &mut listing).await;
    assert!(early.is_err(), "ended while opi-hub pinged: {early:?}");
    stop.send(()).unwrap();
    let ended = timeout(SHORT_READ_TIMEOUT * 10, listing).await;
    assert!(matches!(ended, Ok(Err(ClientError::Timeout))), "{ended:?}");
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

// Fault behind a transport error (if any)
fn fault(result: &Result<impl std::fmt::Debug, ClientError>) -> Option<&crate::error::Fault> {
    match result {
        Err(ClientError::Transport(cause)) => {
            let cause: &(dyn std::error::Error + Send + Sync) = cause.as_ref();
            cause.downcast_ref::<crate::error::Fault>()
        }
        _ => None,
    }
}

// Close returns only after its close frame is sent
#[test]
fn a_closed_client_has_sent_its_close_frame_when_close_returns() {
    let (report, reported) = std::sync::mpsc::channel();
    let server = tokio::runtime::Runtime::new().unwrap();
    let url = server.block_on(scripted(move |mut socket| async move {
        let mut closed = false;
        while let Some(Ok(message)) = socket.next().await {
            if let Message::Close(_) = message {
                closed = true;
                break;
            }
        }
        report.send(closed).ok();
    }));
    let client_side = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    client_side.block_on(async {
        let client = connect(&url, options(LONG_READ_TIMEOUT)).await.unwrap();
        timeout(CASE_BOUND, client.close()).await.unwrap();
        drop(client);
    });
    drop(client_side);
    assert_eq!(reported.recv_timeout(CASE_BOUND), Ok(true));
}

// Unreadable negotiate result is a result fault (socket stays open)
#[tokio::test]
async fn an_unreadable_negotiate_result_is_a_result_fault_and_keeps_the_socket() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        assert_eq!(call["method"], "hub.negotiate");
        reply(&mut socket, &call["id"], json!({"accepted": "yes"})).await;
        answer_all(&mut socket).await;
    })
    .await;
    let answer = timeout(
        CASE_BOUND,
        client.call::<HubNegotiate>(HubNegotiateParams {
            client_api_version: RPC_API_VERSION.to_owned(),
        }),
    )
    .await
    .expect("the call never ended");
    assert!(
        matches!(
            fault(&answer),
            Some(crate::error::Fault::Result { method, .. }) if *method == Method::HubNegotiate
        ),
        "{answer:?}"
    );
    assert_eq!(
        answer.as_ref().unwrap_err().unreadable_result(),
        Some(Method::HubNegotiate)
    );
    let later = status(&client).await;
    assert!(later.is_ok(), "{later:?}");
}

// Missing discovery file and bad record are different faults
#[tokio::test]
async fn a_missing_discovery_file_and_an_unreadable_record_are_different_faults() {
    let (_dir, run) = pinned::run_folder();
    pinned::write_key(&run, pinned::TOKEN, &pinned::test_key(false).pem);
    let file = run.path().join(opi_protocol::DISCOVERY_FILE);
    let discovered = || {
        timeout(
            CASE_BOUND,
            crate::connect_discovered_pinned(run.path(), options(LONG_READ_TIMEOUT)),
        )
    };
    let missing = discovered().await.expect("connect never ended");
    assert!(
        matches!(
            fault(&missing),
            Some(crate::error::Fault::Discovery { path, .. }) if *path == file
        ),
        "{:?}",
        missing.err()
    );
    pinned::write_json(&run, opi_protocol::DISCOVERY_FILE, &"not a record");
    let unreadable = discovered().await.expect("connect never ended");
    assert!(
        matches!(
            fault(&unreadable),
            Some(crate::error::Fault::DiscoveryRecord { path, .. }) if *path == file
        ),
        "{:?}",
        unreadable.err()
    );
}

// Nothing after opi-hub overflow notice reaches stream
#[tokio::test]
async fn nothing_after_the_hubs_overflow_notice_reaches_the_stream() {
    let overflow = hubs_overflow();
    let client = connected(LONG_READ_TIMEOUT, move |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(6)).await;
        send(&mut socket, overflow).await;
        send(&mut socket, recovered(4201)).await;
        let call = request(&mut socket).await.unwrap();
        reply(&mut socket, &call["id"], status_result("own")).await;
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    assert_eq!(status(&client).await.unwrap().hub_version, "own");
    let first = next_event(&mut events).await;
    assert!(matches!(first, Some(Event::Overflowed(_))), "{first:?}");
    let after = next_event(&mut events).await;
    assert!(after.is_none(), "{after:?}");
}

// Overflowed route takes nothing once room frees
#[tokio::test]
async fn an_overflowed_route_takes_nothing_once_room_frees() {
    const LATE: u64 = 9000;
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(0)).await;
        for event_seq in 1..=OVERFLOW_LAG + 10 {
            send(&mut socket, recovered(event_seq)).await;
        }
        let first = request(&mut socket).await.unwrap();
        reply(&mut socket, &first["id"], status_result("own")).await;
        let second = request(&mut socket).await.unwrap();
        send(&mut socket, recovered(LATE)).await;
        reply(&mut socket, &second["id"], status_result("own")).await;
        answer_all(&mut socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    assert!(status(&client).await.is_ok());
    assert!(matches!(
        next_event(&mut events).await,
        Some(Event::TargetRecovered(params)) if params.event_seq == 1
    ));
    assert!(status(&client).await.is_ok());
    client.close().await;
    let seen = drain(&mut events).await;
    assert!(
        !seen.iter().any(
            |event| matches!(event, Event::TargetRecovered(params) if params.event_seq == LATE)
        ),
        "{seen:?}"
    );
    assert!(
        matches!(
            seen.last(),
            Some(Event::ClientOverflowed {
                first_lost_event_seq: Some(seq)
            }) if *seq == OVERFLOW_LAG + 1
        ),
        "{:?}",
        seen.last()
    );
}

// Call bounds the client takes from its hub

/// Client compiled bounds in the budget tests (none equal a hub's below)
fn own_bounds() -> HubBounds {
    HubBounds {
        deadlines: CommandDeadlines {
            core: Duration::from_millis(250),
            attach: Duration::from_millis(300),
            memory: Duration::from_millis(300),
            short: Duration::from_millis(300),
            flash_idle: None,
        },
        worker_start: Duration::from_millis(50),
        worker_kill: Duration::from_millis(50),
        clock: opi_protocol::TransferClock::NONE,
    }
}

/// opi-hub bounds a fake hub advertises (distinct from the client's)
fn advertised_bounds() -> HubBounds {
    HubBounds {
        deadlines: CommandDeadlines {
            core: Duration::from_secs(3),
            attach: Duration::from_secs(4),
            memory: Duration::from_secs(4),
            short: Duration::from_secs(4),
            flash_idle: None,
        },
        worker_start: Duration::from_secs(1),
        worker_kill: Duration::from_secs(1),
        clock: opi_protocol::TransferClock::NONE,
    }
}

/// Flash steps every flash check samples
const STEPS: [Option<Duration>; 4] = [
    None,
    Some(Duration::from_millis(1)),
    Some(Duration::from_secs(30)),
    Some(Duration::from_millis(u32::MAX as u64)),
];

fn budgets_of(bounds: HubBounds) -> Value {
    serde_json::to_value(bounds.budgets()).unwrap()
}

// Budget entry of a method in an advertised table
fn entry<'a>(budgets: &'a mut Value, method: &str) -> &'a mut Value {
    budgets["methods"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["method"] == method)
        .unwrap_or_else(|| panic!("no {method} entry"))
}

/// Client of a fake hub that answers negotiate with `negotiated`, then
/// sends for each request the frames `answer` gives (none: no answer)
async fn fake_hub<A>(negotiated: Value, mut answer: A) -> Result<Client, ClientError>
where
    A: FnMut(&Value) -> Vec<Value> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let negotiate = request(&mut socket).await.unwrap();
        assert_eq!(negotiate["method"], "hub.negotiate");
        reply(&mut socket, &negotiate["id"], negotiated).await;
        while let Some(request) = request(&mut socket).await {
            for frame in answer(&request) {
                send(&mut socket, frame).await;
            }
        }
    });
    let options = Options {
        bounds: own_bounds(),
        ..options(LONG_READ_TIMEOUT)
    };
    timeout(CASE_BOUND, connect(&format!("ws://{address}"), options))
        .await
        .expect("connect never ended")
}

// Result frame answering a request id
fn result_frame(id: &Value, result: Value) -> Value {
    let mut frame = json!({"jsonrpc": "2.0", "id": id});
    frame["result"] = result;
    frame
}

/// Client of a fake hub that answers negotiate with `negotiated`, then
/// every call (status for hub methods, the contract fixture otherwise)
async fn negotiated_with(negotiated: Value) -> Result<Client, ClientError> {
    fake_hub(negotiated, |request| {
        let result = match request["method"].as_str().unwrap() {
            method if method.starts_with("hub.") => status_result("0"),
            method => any_result(method),
        };
        vec![result_frame(&request["id"], result)]
    })
    .await
}

/// Client of a fake hub whose accepted negotiate carries `budgets`
async fn advertising(budgets: Value) -> Client {
    let mut negotiated = negotiate_result(true, RPC_API_VERSION);
    negotiated["budgets"] = budgets;
    negotiated_with(negotiated).await.unwrap()
}

/// Real hub with these deadlines and start wait (no worker started)
async fn real_hub(deadlines: CommandDeadlines, startup_timeout: Duration) -> HubServerTask {
    spawn_test_hub(hub_config(deadlines, startup_timeout))
        .await
        .unwrap()
}

// Scripted success worker under these bounds
fn hub_config(deadlines: CommandDeadlines, startup_timeout: Duration) -> SupervisorConfig {
    SupervisorConfig {
        program: WorkerProgram::scripted(opi_spawn::scripted_worker(), &["success"]),
        queue_capacity: 4,
        startup_timeout,
        deadlines,
        max_restarts: 0,
        discovery_deadline: startup_timeout,
    }
}

// A hub of this build advertises current bounds, taken for every method
// whatever the compiled bounds of the client are
#[tokio::test]
async fn a_same_build_hubs_budgets_are_todays_bounds_for_every_method() {
    let frozen = HubBounds::FROZEN;
    assert_eq!(frozen.worker_start, WORKER_START_BOUND);
    assert_eq!(frozen.worker_kill, WORKER_KILL_BOUND);
    let hub = real_hub(frozen.deadlines, WORKER_START_BOUND).await;
    let options = Options {
        bounds: own_bounds(),
        ..options(LONG_READ_TIMEOUT)
    };
    let url = format!("wss://{}", hub.local_addr());
    let run_dir = hub.test_run_dir().unwrap();
    let client = timeout(CASE_BOUND, crate::connect_pinned(&url, run_dir, options))
        .await
        .expect("connect never ended")
        .unwrap();
    assert_eq!(client.bounds_source(), &BoundsSource::Hub);
    for method in Method::ALL {
        assert_eq!(
            client.call_bound(method, None, None),
            frozen.call_bound(method),
            "{method:?}"
        );
        // Premise: client bounds differ, so equality comes from the hub
        if frozen.call_bound(method).is_some() {
            assert_ne!(
                own_bounds().call_bound(method),
                frozen.call_bound(method),
                "{method:?}"
            );
        }
    }
    for method in [Method::FlashProgram, Method::FlashErase] {
        for step in STEPS {
            assert_eq!(
                client.call_bound(method, step, None),
                Some(frozen.flash_call_bound(step)),
                "{method:?} at {step:?}"
            );
        }
    }
    assert_eq!(
        client
            .call_bound(Method::FlashProgram, STEPS[3], None)
            .unwrap()
            .limit,
        call_ceiling()
    );
    client.close().await;
}

// A bounded method the hub leaves out keeps its compiled bound
// Every other method takes the hub bound
#[tokio::test]
async fn a_method_the_hub_leaves_out_keeps_its_compiled_bound() {
    let hub = advertised_bounds();
    let mut budgets = budgets_of(hub);
    budgets["methods"]
        .as_array_mut()
        .unwrap()
        .retain(|entry| entry["method"] != "debug.read_memory");
    let client = advertising(budgets).await;
    assert_eq!(client.bounds_source(), &BoundsSource::Hub);
    for method in Method::ALL {
        let expected = if method == Method::DebugReadMemory {
            own_bounds().call_bound(method)
        } else {
            hub.call_bound(method)
        };
        assert_eq!(
            client.call_bound(method, None, None),
            expected,
            "{method:?}"
        );
    }
    assert_ne!(
        own_bounds().call_bound(Method::DebugReadMemory),
        hub.call_bound(Method::DebugReadMemory)
    );
    for step in STEPS {
        assert_eq!(
            client.call_bound(Method::FlashProgram, step, None),
            Some(hub.flash_call_bound(step)),
            "{step:?}"
        );
    }
    client.close().await;
}

// The bounds a client checks against Options.bounds on a fallback
fn assert_compiled(client: &Client) {
    let own = own_bounds();
    for method in [Method::HubStatus, Method::DebugReadMemory] {
        assert_eq!(
            client.call_bound(method, None, None),
            own.call_bound(method),
            "{method:?}"
        );
    }
    let step = Some(Duration::from_secs(1));
    assert_eq!(
        client.call_bound(Method::FlashProgram, step, None),
        Some(own.flash_call_bound(step))
    );
}

// An older hub sends no budgets: the compiled bounds, named once for the
// connection, and every call still completes
#[tokio::test]
async fn a_hub_with_no_budgets_gives_compiled_bounds_named_once() {
    let client = negotiated_with(negotiate_result(true, RPC_API_VERSION))
        .await
        .unwrap();
    assert_compiled(&client);
    let source = client.bounds_source();
    assert_eq!(
        source,
        &BoundsSource::Compiled {
            sent: None,
            why: FallbackWhy::Absent
        }
    );
    status(&client).await.unwrap();
    let session = timeout(CASE_BOUND, attached(&client))
        .await
        .expect("attach never ended");
    timeout(CASE_BOUND, session.read_memory(0x2000_0000, 4, None))
        .await
        .expect("the read never ended")
        .unwrap();
    timeout(
        CASE_BOUND,
        session.program(ImageFormat::Raw, image(), Some(0x0800_0000), None),
    )
    .await
    .expect("the flash never ended")
    .unwrap();
    // Set once per connection: the same value after the calls
    assert!(std::ptr::eq(source, client.bounds_source()));
    assert_compiled(&client);
    let warning = source.warning().unwrap();
    assert!(warning.contains("version none"), "{warning}");
    client.close().await;
}

// A budgets member that does not decode, or names another version, falls
// back the same way, and connect still succeeds
#[tokio::test]
async fn undecodable_budgets_and_an_unknown_version_fall_back_the_same_way() {
    let mut other_version = budgets_of(advertised_bounds());
    other_version["budgets_version"] = 2.into();
    let mut methods_not_array = budgets_of(advertised_bounds());
    methods_not_array["methods"] = json!({"hub.status": 1});
    let cases = [
        (json!("budgets"), None, FallbackWhy::Undecodable),
        (
            json!({"budgets_version": "1", "methods": []}),
            None,
            FallbackWhy::Undecodable,
        ),
        (
            json!({"budgets_version": -1, "methods": []}),
            None,
            FallbackWhy::Undecodable,
        ),
        (
            json!({"budgets_version": u64::from(u32::MAX) + 1, "methods": []}),
            None,
            FallbackWhy::Undecodable,
        ),
        (methods_not_array, Some(1), FallbackWhy::Undecodable),
        (other_version, Some(2), FallbackWhy::UnknownVersion),
    ];
    for (budgets, sent, why) in cases {
        let case = budgets.to_string();
        let client = advertising(budgets).await;
        assert_compiled(&client);
        assert_eq!(
            client.bounds_source(),
            &BoundsSource::Compiled { sent, why },
            "{case}"
        );
        let warning = client.bounds_source().warning().unwrap();
        let sent = sent.map_or_else(|| "none".to_owned(), |sent| sent.to_string());
        for part in [
            format!("version {sent}"),
            format!("version {BUDGETS_VERSION}"),
            "this build's call bounds".to_owned(),
        ] {
            assert!(warning.contains(&part), "{case}: {warning}");
        }
        status(&client).await.unwrap();
        client.close().await;
    }
}

// A refusal stays a refusal whatever its budgets member holds
#[tokio::test]
async fn a_bad_budgets_member_never_hides_a_refusal() {
    let mut refused =
        json!({"accepted": false, "api_version": "9.1.0", "min_client_api_version": "9.0.0"});
    refused["budgets"] = json!("budgets");
    match negotiated_with(refused).await {
        Err(ClientError::Incompatible {
            api_version,
            min_client_api_version,
        }) => assert_eq!(
            (api_version.as_str(), min_client_api_version.as_str()),
            ("9.1.0", "9.0.0")
        ),
        other => panic!("expected Incompatible, got {other:?}"),
    }
}

// Out-of-range entries get the ceiling, the rest keep hub values
#[tokio::test]
async fn an_out_of_range_budget_gets_the_ceiling_and_the_others_keep_theirs() {
    let hub = advertised_bounds();
    let ceiling = call_ceiling();
    let slack = HubBounds::transport_slack();
    let at_ceiling = u64::try_from(ceiling.checked_sub(slack).unwrap().as_millis()).unwrap();
    let mut budgets = budgets_of(hub);
    entry(&mut budgets, "hub.status")["budget_ms"] = 0.into();
    // Taken at the ceiling: its own restarts flag shows it was not refused
    entry(&mut budgets, "hub.stop")["budget_ms"] = at_ceiling.into();
    entry(&mut budgets, "hub.stop")["restarts_on_progress"] = true.into();
    // Refused past it: the compiled restarts flag, not the advertised one
    entry(&mut budgets, "target.list")["budget_ms"] = (at_ceiling + 1).into();
    entry(&mut budgets, "target.list")["restarts_on_progress"] = true.into();
    entry(&mut budgets, "target.search")
        .as_object_mut()
        .unwrap()
        .remove("budget_ms");
    entry(&mut budgets, "session.capabilities")["budget_ms"] = (-5).into();
    entry(&mut budgets, "flash.erase")["flash"]["added_ms"] = (-1).into();
    entry(&mut budgets, "flash.program")
        .as_object_mut()
        .unwrap()
        .remove("flash");
    budgets["methods"]
        .as_array_mut()
        .unwrap()
        .push(json!({"method": "hub.no_such", "budget_ms": 5, "restarts_on_progress": false}));
    // Premises: the unbounded method stays unbounded, the others are bounded
    assert!(entry(&mut budgets, "hub.doctor").get("budget_ms").is_none());
    assert_eq!(hub.call_bound(Method::HubDoctor), None);
    let client = advertising(budgets).await;
    assert_eq!(client.bounds_source(), &BoundsSource::Hub);
    let limit = |method| {
        client
            .call_bound(method, None, None)
            .map(|bound| bound.limit)
    };
    for method in Method::ALL {
        let expected = match method {
            Method::HubStatus
            | Method::HubStop
            | Method::TargetList
            | Method::TargetSearch
            | Method::SessionCapabilities
            | Method::FlashErase
            | Method::FlashProgram => Some(ceiling),
            _ => hub.call_bound(method).map(|bound| bound.limit),
        };
        assert_eq!(limit(method), expected, "{method:?}");
    }
    assert!(
        client
            .call_bound(Method::HubStop, None, None)
            .unwrap()
            .restarts_on_progress
    );
    assert!(
        !client
            .call_bound(Method::TargetList, None, None)
            .unwrap()
            .restarts_on_progress
    );
    // Premise: both compiled flags are the opposite of the advertised ones
    for method in [Method::HubStop, Method::TargetList] {
        assert!(
            !own_bounds()
                .call_bound(method)
                .unwrap()
                .restarts_on_progress,
            "{method:?}"
        );
    }
    for step in STEPS {
        for method in [Method::FlashErase, Method::FlashProgram] {
            assert_eq!(
                client.call_bound(method, step, None).unwrap().limit,
                ceiling,
                "{method:?} at {step:?}"
            );
        }
    }
    client.close().await;
}

// A flash step whose bound passes the ceiling gets the ceiling
// A smaller step keeps the advertised terms
#[tokio::test]
async fn a_flash_step_past_the_ceiling_gets_the_ceiling_for_that_call() {
    let ceiling = call_ceiling();
    let mut budgets = budgets_of(advertised_bounds());
    let near = u64::try_from(
        ceiling
            .checked_sub(Duration::from_mins(1))
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    entry(&mut budgets, "flash.program")["flash"]["added_ms"] = near.into();
    let terms: MethodBudget =
        serde_json::from_value(entry(&mut budgets, "flash.program").clone()).unwrap();
    let client = advertising(budgets).await;
    let past = Some(Duration::from_mins(2));
    let inside = Some(Duration::from_secs(1));
    // Premises: one step bound passes the ceiling, the other stays under
    let slack = HubBounds::transport_slack();
    assert!(terms.flash_limit(past).unwrap() + slack > ceiling);
    assert!(terms.flash_limit(inside).unwrap() + slack < ceiling);
    assert_eq!(
        client
            .call_bound(Method::FlashProgram, past, None)
            .unwrap()
            .limit,
        ceiling
    );
    assert_eq!(
        client
            .call_bound(Method::FlashProgram, inside, None)
            .unwrap()
            .limit,
        terms.flash_limit(inside).unwrap() + slack
    );
    client.close().await;
}

// Flash silent past the method-only bound but inside its step succeeds
// Bounds come from the advertised flash terms
#[tokio::test]
async fn a_flash_silent_past_the_method_bound_inside_its_step_succeeds() {
    let mut budgets = budgets_of(advertised_bounds());
    entry(&mut budgets, "flash.program")["flash"]["added_ms"] = 250.into();
    let terms: MethodBudget =
        serde_json::from_value(entry(&mut budgets, "flash.program").clone()).unwrap();
    let method_only = terms.flash_limit(None).unwrap() + HubBounds::transport_slack();
    let silent = method_only + Duration::from_millis(500);
    let step = silent + Duration::from_secs(1);
    let mut negotiated = negotiate_result(true, RPC_API_VERSION);
    negotiated["budgets"] = budgets;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let negotiate = request(&mut socket).await.unwrap();
        reply(&mut socket, &negotiate["id"], negotiated).await;
        while let Some(request) = request(&mut socket).await {
            let method = request["method"].as_str().unwrap();
            let mut result = any_result(method);
            if method == "session.status" {
                result["flash_step_ms"] = u64::try_from(step.as_millis()).unwrap().into();
            }
            if method == "flash.program" {
                sleep(silent).await;
            }
            reply(&mut socket, &request["id"], result).await;
        }
    });
    let client = connect(&format!("ws://{address}"), options(LONG_READ_TIMEOUT))
        .await
        .unwrap();
    // Premises: client takes these terms, silence outlasts method bound
    // The step bound outlasts the silence
    assert_eq!(client.bounds_source(), &BoundsSource::Hub);
    assert_eq!(
        client
            .call_bound(Method::FlashProgram, None, None)
            .unwrap()
            .limit,
        method_only
    );
    assert!(
        client
            .call_bound(Method::FlashProgram, Some(step), None)
            .unwrap()
            .limit
            > silent
    );
    let session = timeout(CASE_BOUND, attached(&client))
        .await
        .expect("attach never ended");
    let started = tokio::time::Instant::now();
    let programmed = timeout(
        CASE_BOUND,
        session.program(ImageFormat::Raw, image(), Some(0x0800_0000), None),
    )
    .await
    .expect("the flash never ended")
    .unwrap();
    assert!(started.elapsed() >= silent, "{:?}", started.elapsed());
    assert_eq!(programmed.operation_id, OWN_OPERATION);
    client.close().await;
}

fn stopping(params: &Value) -> Value {
    json!({"jsonrpc": "2.0", "method": "hub.stopping", "params": params})
}

fn stop_params() -> Value {
    json!({"stop": {"forced": true,
                    "caller": {"kind": "connection", "connection_id": 7, "client_id": "cli"},
                    "authority": "operator"},
           "sessions": [SESSION]})
}

const STOP_TEXT: &str = "opi-hub stopped: forced=true by connection 7 (cli) authority=operator";

/// Close the server side as a stopping hub does (1001, `hub stopping`)
async fn close_stopping(mut socket: Server) {
    let frame = tungstenite::protocol::CloseFrame {
        code: tungstenite::protocol::frame::coding::CloseCode::Away,
        reason: "hub stopping".into(),
    };
    socket.close(Some(frame)).await.ok();
    while let Some(Ok(_)) = socket.next().await {}
}

fn is_hub_stopped(result: &Result<impl std::fmt::Debug, ClientError>) -> bool {
    match result {
        Err(error @ ClientError::HubStopped(cause)) => {
            assert_eq!(error.to_string(), STOP_TEXT);
            assert_eq!(serde_json::to_value(cause).unwrap(), stop_params()["stop"]);
            true
        }
        _ => false,
    }
}

// Subscriber gets the stop notice as its typed event, then the end
#[tokio::test]
async fn a_subscriber_gets_the_hub_stopping_event_with_its_params() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(0)).await;
        send(&mut socket, stopping(&stop_params())).await;
        close_stopping(socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    match next_event(&mut events).await {
        Some(Event::HubStopping(params)) => {
            assert_eq!(serde_json::to_value(&params).unwrap(), stop_params());
        }
        other => panic!("expected the stop notice, got {other:?}"),
    }
    assert!(next_event(&mut events).await.is_none());
}

// A call in flight at a hub stop and every later call: HubStopped
// The client never subscribed: the notice still names the end
#[tokio::test]
async fn a_call_in_flight_and_every_later_call_fail_hub_stopped_after_a_notice() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        assert_eq!(call["method"], "hub.status");
        send(&mut socket, stopping(&stop_params())).await;
        close_stopping(socket).await;
    })
    .await;
    let in_flight = status(&client).await;
    assert!(is_hub_stopped(&in_flight), "{in_flight:?}");
    let later = status(&client).await;
    assert!(is_hub_stopped(&later), "{later:?}");
}

// A connection that closes with no notice still ends Closed
#[tokio::test]
async fn a_close_with_no_stop_notice_stays_closed() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        request(&mut socket).await.unwrap();
        close_stopping(socket).await;
    })
    .await;
    let in_flight = status(&client).await;
    assert!(is_closed(&in_flight), "{in_flight:?}");
    let later = status(&client).await;
    assert!(is_closed(&later), "{later:?}");
}

// Own close of the caller after a notice stays Closed
#[tokio::test]
async fn the_callers_own_close_after_a_stop_notice_stays_closed() {
    let (noticed, heard) = oneshot::channel();
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        send(&mut socket, stopping(&stop_params())).await;
        reply(&mut socket, &call["id"], status_result("own")).await;
        noticed.send(()).ok();
        answer_all(&mut socket).await;
    })
    .await;
    assert_eq!(status(&client).await.unwrap().hub_version, "own");
    heard.await.unwrap();
    timeout(CASE_BOUND, client.close()).await.unwrap();
    let after = status(&client).await;
    assert!(is_closed(&after), "{after:?}");
}

// Unreadable stop notice: Unreadable event, and the end stays Closed
#[tokio::test]
async fn an_unreadable_stop_notice_gives_unreadable_and_the_end_stays_closed() {
    let bad = json!({"stop": {"forced": "yes"}, "sessions": [SESSION]});
    let sent = bad.clone();
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        let subscribe = request(&mut socket).await.unwrap();
        reply(&mut socket, &subscribe["id"], snapshot(0)).await;
        send(&mut socket, stopping(&sent)).await;
        request(&mut socket).await.unwrap();
        close_stopping(socket).await;
    })
    .await;
    let (_, mut events) = subscribed(&client).await;
    match next_event(&mut events).await {
        Some(Event::Unreadable { method, params, .. }) => {
            assert_eq!(method, "hub.stopping");
            assert_eq!(params, Some(bad));
        }
        other => panic!("expected an unreadable notice, got {other:?}"),
    }
    let in_flight = status(&client).await;
    assert!(is_closed(&in_flight), "{in_flight:?}");
}

// After a notice only a socket end is HubStopped: a silent opi-hub still
// gives Timeout to the waiting call
#[tokio::test]
async fn a_hub_silent_after_a_stop_notice_still_gives_timeout() {
    let client = connected(SHORT_READ_TIMEOUT, |mut socket| async move {
        request(&mut socket).await.unwrap();
        send(&mut socket, stopping(&stop_params())).await;
        sleep(CASE_BOUND).await;
    })
    .await;
    let silent = timeout(SHORT_READ_TIMEOUT * 10, client.call::<HubStatus>(())).await;
    assert!(
        matches!(silent, Ok(Err(ClientError::Timeout))),
        "{silent:?}"
    );
}

// A broken frame after a notice stays a transport error (not HubStopped)
#[tokio::test]
async fn a_broken_frame_after_a_stop_notice_stays_a_transport_error() {
    let client = connected(LONG_READ_TIMEOUT, |mut socket| async move {
        request(&mut socket).await.unwrap();
        send(&mut socket, stopping(&stop_params())).await;
        // Reserved opcode 0x3: a WebSocket protocol error at the client
        tokio::io::AsyncWriteExt::write_all(socket.get_mut(), &[0x83, 0x00])
            .await
            .unwrap();
        sleep(CASE_BOUND).await;
    })
    .await;
    let in_flight = status(&client).await;
    assert!(is_transport(&in_flight), "{in_flight:?}");
}

// Action word no hub sends (read as unknown)
fn unknown_action() -> Lenient<ErrorAction> {
    Lenient::Unknown("power_cycle".to_owned())
}

#[test]
fn a_hub_errors_action_and_flag_read_by_the_missing_and_unknown_rules() {
    let actions = [
        ErrorAction::Retry,
        ErrorAction::RetryLater,
        ErrorAction::CheckTarget,
        ErrorAction::AcquireControl,
        ErrorAction::Reattach,
        ErrorAction::ReplugProbe,
        ErrorAction::FixRequest,
        ErrorAction::FixSetup,
        ErrorAction::Confirm,
        ErrorAction::Stop,
    ];
    let reading = |action: Option<Lenient<ErrorAction>>, uncertain: Option<bool>| {
        crate::error_reading(Some(&RpcErrorData {
            action,
            target_state_uncertain: uncertain,
            ..Default::default()
        }))
    };
    for action in actions {
        for uncertain in [false, true] {
            assert_eq!(
                reading(Some(Lenient::Known(action)), Some(uncertain)),
                (action, uncertain),
                "{action:?} {uncertain}"
            );
        }
        assert_eq!(
            reading(Some(Lenient::Known(action)), None),
            (ErrorAction::Stop, true),
            "{action:?} with no flag"
        );
    }
    for uncertain in [false, true] {
        assert_eq!(
            reading(Some(unknown_action()), Some(uncertain)),
            (ErrorAction::Stop, uncertain)
        );
    }
    assert_eq!(
        reading(Some(unknown_action()), None),
        (ErrorAction::Stop, true)
    );
    assert_eq!(reading(None, Some(false)), (ErrorAction::Stop, true));
    assert_eq!(crate::error_reading(None), (ErrorAction::Stop, true));
}

#[test]
fn a_blank_or_non_text_hub_url_variable_is_unset_and_any_other_value_is_kept_as_given() {
    assert_eq!(crate::HUB_URL_VARIABLE, "OPI_HUB_URL");
    assert_eq!(crate::hub_url_from(None::<&str>), None);
    for blank in ["", "   ", "\t", "\n", "\u{a0}"] {
        assert_eq!(crate::hub_url_from(Some(blank)), None, "{blank:?}");
    }
    assert_eq!(crate::hub_url_from(Some(opi_spawn::not_text())), None);
    for url in ["ws://h:1", " ws://h:1 "] {
        assert_eq!(crate::hub_url_from(Some(url)).as_deref(), Some(url));
    }
    let url = OsString::from("ws://h:1");
    assert_eq!(crate::hub_url_from(Some(&url)).as_deref(), Some("ws://h:1"));
    assert_eq!(crate::hub_url_from(Some(url)).as_deref(), Some("ws://h:1"));
}

#[test]
fn the_accept_failed_checks_is_offered_only_on_confirm_with_the_reason_and_known_checks() {
    type Change = fn(&mut RpcErrorData);
    let offering = RpcErrorData {
        action: Some(Lenient::Known(ErrorAction::Confirm)),
        target_state_uncertain: Some(false),
        code: Some("user_file_check_failed".to_owned()),
        checks: Some(vec![Lenient::Known(UserFileCheck::RegionsOverlap)]),
        ..Default::default()
    };
    let changed = |change: Change| {
        let mut data = offering.clone();
        change(&mut data);
        crate::accept_failed_checks(Some(&data))
    };
    let overlap = Some(vec![UserFileCheck::RegionsOverlap]);
    let offered: [(&str, Change, _); 4] = [
        ("as built", |_| {}, overlap.clone()),
        (
            "with detail",
            |data| data.detail = Some("overlap".to_owned()),
            overlap.clone(),
        ),
        (
            "two checks in order",
            |data| {
                data.checks = Some(vec![
                    Lenient::Known(UserFileCheck::SectorsDoNotTile),
                    Lenient::Known(UserFileCheck::RegionsOverlap),
                ]);
            },
            Some(vec![
                UserFileCheck::SectorsDoNotTile,
                UserFileCheck::RegionsOverlap,
            ]),
        ),
        (
            "check other than the first of checks",
            |data| data.check = Some(Lenient::Known(UserFileCheck::SectorsDoNotTile)),
            overlap,
        ),
    ];
    for (case, change, checks) in offered {
        assert_eq!(changed(change), checks, "{case}");
    }
    let refused: [(&str, Change); 10] = [
        ("an empty list", |data| data.checks = Some(Vec::new())),
        ("checks absent", |data| data.checks = None),
        ("an unknown word beside a known one", |data| {
            data.checks = Some(vec![
                Lenient::Known(UserFileCheck::RegionsOverlap),
                Lenient::Unknown("bad_crc".to_owned()),
            ]);
        }),
        ("erase_token_mismatch", |data| {
            data.code = Some("erase_token_mismatch".to_owned());
        }),
        ("flash_gate_rejected", |data| {
            data.code = Some("flash_gate_rejected".to_owned());
        }),
        ("no reason", |data| data.code = None),
        ("an unknown action", |data| {
            data.action = Some(unknown_action());
        }),
        ("no action", |data| data.action = None),
        ("confirm with no flag", |data| {
            data.target_state_uncertain = None;
        }),
        ("stop", |data| {
            data.action = Some(Lenient::Known(ErrorAction::Stop));
        }),
    ];
    for (case, change) in refused {
        assert_eq!(changed(change), None, "{case}");
    }
    assert_eq!(crate::accept_failed_checks(None), None);
}

// Probe clock of session status budgets in the clock cases
const STATUS_KHZ: u32 = 10;

// Bounds a session status advertises (advertised bounds at 10 kHz)
fn session_bounds() -> HubBounds {
    advertised_bounds().at_clock(opi_protocol::TransferClock {
        speed_khz: Some(STATUS_KHZ),
        scan_bytes: 0,
    })
}

fn clocked_session() -> SessionId {
    serde_json::from_value(json!(SESSION)).unwrap()
}

/// Client of a fake hub advertising `advertised_bounds` that logs each
/// request and sends the frames `answer` gives for it
async fn clock_rig<A>(mut answer: A) -> (Client, mpsc::UnboundedReceiver<Value>)
where
    A: FnMut(&Value) -> Vec<Value> + Send + 'static,
{
    let (log, requests) = mpsc::unbounded_channel();
    let mut negotiated = negotiate_result(true, RPC_API_VERSION);
    negotiated["budgets"] = budgets_of(advertised_bounds());
    let client = fake_hub(negotiated, move |request| {
        log.send(request.clone()).ok();
        answer(request)
    })
    .await
    .unwrap();
    (client, requests)
}

// Status of the clocked session, with call budgets when given
fn clocked_status(call_budgets: Option<&Value>) -> Value {
    let mut status = any_result("session.status");
    status["session_id"] = json!(SESSION);
    if let Some(budgets) = call_budgets {
        status["call_budgets"] = budgets.clone();
    }
    status
}

/// Fake hub client advertising `advertised_bounds` (clocked status)
///
/// Status carries `call_budgets` when given, else leaves the member out
/// Memory reads answered only when `answers_reads`
async fn clock_hub(
    call_budgets: Option<Value>,
    answers_reads: bool,
) -> (Client, mpsc::UnboundedReceiver<Value>) {
    clock_rig(move |request| {
        let method = request["method"].as_str().unwrap();
        let result = match method {
            "debug.read_memory" if !answers_reads => return Vec::new(),
            "session.status" => clocked_status(call_budgets.as_ref()),
            method => any_result(method),
        };
        vec![result_frame(&request["id"], result)]
    })
    .await
}

fn read_word_params() -> opi_protocol::DebugReadMemoryParams {
    opi_protocol::DebugReadMemoryParams {
        session_id: clocked_session(),
        address: 0x2000_0000,
        length: 4,
        access_width: None,
    }
}

async fn read_word(client: &Client) {
    client
        .call::<opi_protocol::DebugReadMemory>(read_word_params())
        .await
        .unwrap();
}

async fn read_status(client: &Client) {
    let params = opi_protocol::SessionReadParams {
        session_id: clocked_session(),
    };
    client
        .call::<opi_protocol::GetSessionStatus>(params)
        .await
        .unwrap();
}

// Status budgets bound that session, other sessions keep negotiate ones
#[tokio::test]
async fn a_status_with_budgets_bounds_that_sessions_calls() {
    let (client, _) = clock_hub(Some(budgets_of(session_bounds())), true).await;
    let session = clocked_session();
    let other: SessionId = serde_json::from_value(json!(OTHER_SESSION)).unwrap();
    read_status(&client).await;
    for method in [
        Method::DebugReadMemory,
        Method::DebugWriteMemory,
        Method::RttSubscribe,
    ] {
        let negotiated = advertised_bounds().call_bound(method);
        assert_ne!(
            session_bounds().call_bound(method),
            negotiated,
            "{method:?}"
        );
        assert_eq!(
            client.call_bound(method, None, Some(session)),
            session_bounds().call_bound(method),
            "{method:?}"
        );
        assert_eq!(
            client.call_bound(method, None, Some(other)),
            negotiated,
            "{method:?}"
        );
        assert_eq!(
            client.call_bound(method, None, None),
            negotiated,
            "{method:?}"
        );
    }
    client.close().await;
}

// Clocked call on an unseen session reads its status once, first
#[tokio::test]
async fn a_session_never_seen_reads_its_status_once_before_a_memory_call() {
    let (client, requests) = clock_hub(Some(budgets_of(session_bounds())), true).await;
    read_word(&client).await;
    read_word(&client).await;
    assert_eq!(
        methods(&client, requests).await,
        ["session.status", "debug.read_memory", "debug.read_memory"]
    );
}

// Status without budgets keeps negotiate bounds, not read again
#[tokio::test]
async fn a_status_without_budgets_keeps_the_negotiate_bounds() {
    let (client, requests) = clock_hub(None, true).await;
    read_word(&client).await;
    read_word(&client).await;
    let session = Some(clocked_session());
    for method in [Method::DebugReadMemory, Method::RttSubscribe] {
        assert_eq!(
            client.call_bound(method, None, session),
            advertised_bounds().call_bound(method),
            "{method:?}"
        );
    }
    assert_eq!(
        methods(&client, requests).await,
        ["session.status", "debug.read_memory", "debug.read_memory"]
    );
}

// Memory call on a session with budgets ends at the session bound
#[tokio::test]
async fn a_memory_call_ends_at_its_sessions_bound() {
    // Session read budget, far below the negotiate one
    const SESSION_READ_BUDGET_MS: u64 = 200;
    let mut budgets = budgets_of(advertised_bounds());
    entry(&mut budgets, "debug.read_memory")["budget_ms"] = SESSION_READ_BUDGET_MS.into();
    let (client, _) = clock_hub(Some(budgets), false).await;
    read_status(&client).await;
    let method = Method::DebugReadMemory;
    let own = client
        .call_bound(method, None, Some(clocked_session()))
        .unwrap()
        .limit;
    let negotiated = advertised_bounds().call_bound(method).unwrap().limit;
    assert!(own + BOUND_SLACK < negotiated, "{own:?}");
    let started = tokio::time::Instant::now();
    let read = client.call::<opi_protocol::DebugReadMemory>(read_word_params());
    let ended = timeout(CASE_BOUND, read).await;
    assert!(matches!(ended, Ok(Err(ClientError::Timeout))), "{ended:?}");
    assert!(
        started.elapsed() < own + BOUND_SLACK,
        "{:?}",
        started.elapsed()
    );
}

// Detached session leaves budget map (negotiate bound, status reread)
#[tokio::test]
async fn a_detached_session_leaves_the_budget_map() {
    let (client, requests) = clock_hub(Some(budgets_of(session_bounds())), true).await;
    let session = clocked_session();
    read_word(&client).await;
    let detach = opi_protocol::SessionParams {
        session_id: session,
        client_id: None,
    };
    client
        .call::<opi_protocol::SessionDetach>(detach)
        .await
        .unwrap();
    let method = Method::DebugReadMemory;
    assert_eq!(
        client.call_bound(method, None, Some(session)),
        advertised_bounds().call_bound(method)
    );
    read_word(&client).await;
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.status",
            "debug.read_memory",
            "session.detach",
            "session.status",
            "debug.read_memory"
        ]
    );
}

// An attach result with budgets bounds the session with no status read
#[tokio::test]
async fn an_attach_result_with_budgets_bounds_the_session_without_a_status_read() {
    let budgets = budgets_of(session_bounds());
    let (client, requests) = clock_rig(move |request| {
        let method = request["method"].as_str().unwrap();
        let mut result = any_result(method);
        if method == "session.attach" {
            result["status"] = clocked_status(Some(&budgets));
        }
        vec![result_frame(&request["id"], result)]
    })
    .await;
    attached(&client).await;
    read_word(&client).await;
    let method = Method::DebugReadMemory;
    assert_eq!(
        client.call_bound(method, None, Some(clocked_session())),
        session_bounds().call_bound(method)
    );
    let sent = methods(&client, requests).await;
    assert!(
        !sent.iter().any(|sent| sent == "session.status"),
        "{sent:?}"
    );
}

// Session list without the session drops its budgets (status reread)
#[tokio::test]
async fn a_session_list_without_the_session_drops_its_budgets() {
    let (client, requests) = clock_hub(Some(budgets_of(session_bounds())), true).await;
    read_word(&client).await;
    let listed = client.call::<opi_protocol::SessionList>(()).await.unwrap();
    assert!(listed.sessions.is_empty());
    let method = Method::DebugReadMemory;
    assert_eq!(
        client.call_bound(method, None, Some(clocked_session())),
        advertised_bounds().call_bound(method)
    );
    read_word(&client).await;
    assert_eq!(
        methods(&client, requests).await,
        [
            "session.status",
            "debug.read_memory",
            "session.list",
            "session.status",
            "debug.read_memory"
        ]
    );
}

// State notice with budgets sets them, detached one drops the session
#[tokio::test]
async fn a_state_notice_sets_a_sessions_budgets_and_a_detached_one_drops_them() {
    let budgets = budgets_of(session_bounds());
    let mut notices = vec![clocked_status(Some(&budgets)), {
        let mut detached = clocked_status(Some(&budgets));
        detached["run_state"] = json!("detached");
        detached
    }]
    .into_iter();
    // Each hub.status call is preceded by the next notice
    let (client, requests) = clock_rig(move |request| {
        let method = request["method"].as_str().unwrap();
        let mut frames = Vec::new();
        if method == "hub.status"
            && let Some(status) = notices.next()
        {
            frames.push(json!({"jsonrpc": "2.0", "method": "session.state_changed",
                               "params": {"event_seq": 1, "session_id": SESSION,
                                          "status": status, "time_ms": 0}}));
            frames.push(result_frame(&request["id"], status_result("0")));
        } else {
            frames.push(result_frame(&request["id"], any_result(method)));
        }
        frames
    })
    .await;
    let session = Some(clocked_session());
    let method = Method::DebugReadMemory;
    client.call::<HubStatus>(()).await.unwrap();
    assert_eq!(
        client.call_bound(method, None, session),
        session_bounds().call_bound(method)
    );
    read_word(&client).await;
    client.call::<HubStatus>(()).await.unwrap();
    assert_eq!(
        client.call_bound(method, None, session),
        advertised_bounds().call_bound(method)
    );
    assert_eq!(
        methods(&client, requests).await,
        ["hub.status", "debug.read_memory", "hub.status"]
    );
}

/// Negotiate result of a hub that honours `start_within_ms`
fn negotiate_with_start_within() -> Value {
    let mut result = negotiate_result(true, RPC_API_VERSION);
    result["start_within"] = json!(true);
    result
}

/// Scripted hub with the capability, tiny bounds, request log
async fn honouring_hub<F, Fut>(script: F) -> (Client, mpsc::UnboundedReceiver<Value>)
where
    F: FnOnce(Hub) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let options = with_bounds(tiny_bounds());
    bounded_hub_negotiating(options, negotiate_with_start_within(), script).await
}

/// Hold every request of this method, answer the rest
async fn hold_method(hub: Hub, method: &str) {
    hub.rest_holding(|request| (request["method"] == method).then(Vec::new))
        .await;
}

/// Requests of this method logged so far
fn sent_of(requests: &mut mpsc::UnboundedReceiver<Value>, method: &str) -> Vec<Value> {
    let mut sent = Vec::new();
    while let Ok(request) = requests.try_recv() {
        if request["method"] == method {
            sent.push(request);
        }
    }
    sent
}

/// Start deadline (W) a request carried
fn start_within_of(request: &Value) -> Duration {
    Duration::from_millis(
        request["start_within_ms"]
            .as_u64()
            .unwrap_or_else(|| panic!("{request}")),
    )
}

/// Memory read of the attached session and its time to its end
async fn timed_read(
    session: &crate::Session<'_>,
) -> (Result<opi_protocol::MemoryBlock, ClientError>, Duration) {
    let started = std::time::Instant::now();
    let read = timeout(CASE_BOUND, session.read_memory(0x2000_0000, 4, None))
        .await
        .expect("the read never ended");
    (read, started.elapsed())
}

// Each honouring call carries W (its bound limit) and times out at W
// plus its bound from its own send, the queued one too
#[tokio::test]
async fn each_bounded_call_sends_its_start_deadline_and_times_out_from_its_send() {
    let (client, mut requests) = honouring_hub(|hub| hold_method(hub, "debug.read_memory")).await;
    let session = attached(&client).await;
    let ((first, first_took), (second, second_took)) =
        tokio::join!(timed_read(&session), timed_read(&session));
    assert!(is_timeout(&first), "{first:?}");
    assert!(is_timeout(&second), "{second:?}");
    let reads = sent_of(&mut requests, "debug.read_memory");
    assert_eq!(reads.len(), 2, "{reads:?}");
    let within = start_within_of(&reads[0]);
    assert_eq!(start_within_of(&reads[1]), within);
    ended_at(first_took, within * 2, BOUND_SLACK);
    ended_at(second_took, within * 2, BOUND_SLACK);
}

// A status queued behind a held read carries no member and does not
// time out before it is the oldest call
#[tokio::test]
async fn a_status_queued_behind_a_held_honouring_call_carries_no_member_and_waits_to_be_oldest() {
    let (client, mut requests) = honouring_hub(|hub| async move {
        let mut held = 0;
        hub.rest_holding(|request| {
            let holds = request["method"] == "debug.read_memory"
                || request["method"] == "session.status" && held > 0;
            held += usize::from(holds);
            holds.then(Vec::new)
        })
        .await;
    })
    .await;
    let session = attached(&client).await;
    let started = std::time::Instant::now();
    let status_after = async {
        sleep(QUIET_WINDOW).await;
        let status = timeout(CASE_BOUND, session.status())
            .await
            .expect("the status never ended");
        (status, started.elapsed())
    };
    let ((read, read_took), (status, status_took)) =
        tokio::join!(timed_read(&session), status_after);
    assert!(is_timeout(&read), "{read:?}");
    assert!(is_timeout(&status), "{status:?}");
    let status_bound = limit(tiny_bounds(), opi_protocol::Method::SessionStatus);
    assert!(
        status_took <= read_took + status_bound + BOUND_SLACK,
        "{status_took:?} past {read_took:?} plus {status_bound:?}"
    );
    assert!(
        status_took >= read_took,
        "{status_took:?} before {read_took:?}"
    );
    let statuses = sent_of(&mut requests, "session.status");
    let queued = statuses.last().unwrap();
    assert!(queued.get("start_within_ms").is_none(), "{queued}");
}

// A lone call to a silent opi-hub waits W plus its bound, not less
#[tokio::test]
async fn a_lone_call_to_a_silent_hub_times_out_at_its_start_deadline_plus_its_bound() {
    let (client, mut requests) = honouring_hub(|hub| hold_method(hub, "debug.read_memory")).await;
    let session = attached(&client).await;
    let (read, took) = timed_read(&session).await;
    assert!(is_timeout(&read), "{read:?}");
    let reads = sent_of(&mut requests, "debug.read_memory");
    ended_at(took, start_within_of(&reads[0]) * 2, BOUND_SLACK);
}

// Two flashes on one session, second queued: early progress never
// brings in the deadline of either flash
#[tokio::test]
async fn progress_never_shortens_a_queued_flashs_own_deadline() {
    let (client, mut requests) = honouring_hub(|hub| async move {
        let mut flashes = 0;
        hub.rest_holding(|request| {
            if request["method"] != "flash.program" {
                return None;
            }
            flashes += 1;
            Some(if flashes == 2 {
                vec![progress("program", OWN_OPERATION, SESSION)]
            } else {
                Vec::new()
            })
        })
        .await;
    })
    .await;
    let session = attached(&client).await;
    let started = std::time::Instant::now();
    let timed = || async {
        let programmed = program(&session).await;
        (programmed, started.elapsed())
    };
    let ((first, first_took), (second, second_took)) = tokio::join!(timed(), timed());
    assert!(is_timeout(&first), "{first:?}");
    assert!(is_timeout(&second), "{second:?}");
    let flashes = sent_of(&mut requests, "flash.program");
    assert_eq!(flashes.len(), 2, "{flashes:?}");
    ended_at(first_took, start_within_of(&flashes[0]) * 2, BOUND_SLACK);
    ended_at(second_took, start_within_of(&flashes[1]) * 2, BOUND_SLACK);
}

// After an overflow and a wait past the bound, a resubscribe gives a
// running flash its bound from the subscribe answer, never less
#[tokio::test]
async fn a_resubscribe_after_overflow_gives_a_flash_its_bound_from_then() {
    let bound = limit(tiny_bounds(), opi_protocol::Method::FlashProgram);
    let (client, _) = honouring_hub(|hub| async move {
        hub.rest_holding(|request| {
            (request["method"] == "flash.program").then(|| vec![hubs_overflow()])
        })
        .await;
    })
    .await;
    let session = attached(&client).await;
    let flashing = async {
        let programmed = program(&session).await;
        (programmed, std::time::Instant::now())
    };
    let resubscribing = async {
        sleep(bound * 2 + bound / 2).await;
        let _events = client.subscribe().await.unwrap();
        std::time::Instant::now()
    };
    let ((programmed, ended), subscribed) = tokio::join!(flashing, resubscribing);
    assert!(is_timeout(&programmed), "{programmed:?}");
    let after = ended.saturating_duration_since(subscribed);
    ended_at(after, bound, BOUND_SLACK);
}

// A hub that does not advertise start_within gets no member
#[tokio::test]
async fn a_hub_without_start_within_gets_no_member() {
    let (client, mut requests) = bounded_hub(with_bounds(tiny_bounds()), Hub::rest).await;
    let session = attached(&client).await;
    let (read, _) = timed_read(&session).await;
    read.unwrap();
    let reads = sent_of(&mut requests, "debug.read_memory");
    assert_eq!(reads.len(), 1, "{reads:?}");
    assert!(reads[0].get("start_within_ms").is_none(), "{}", reads[0]);
}

// Fault status block of other than 20 bytes is a transport error; hub error unchanged
#[tokio::test]
async fn a_fault_status_reply_of_another_length_is_invalid_data_and_a_hub_error_comes_back() {
    // Reads get the scripted blocks, then an error; any other call its contract result
    async fn next_read(socket: &mut Server) -> Value {
        loop {
            let call = request(socket).await.unwrap();
            let method = call["method"].as_str().unwrap();
            if method == "debug.read_memory" {
                return call;
            }
            reply(socket, &call["id"], any_result(method)).await;
        }
    }
    // 16 and 24 zero bytes
    let blocks = [
        "AAAAAAAAAAAAAAAAAAAAAA==",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ];
    let client = connected(LONG_READ_TIMEOUT, move |mut socket| async move {
        for data in blocks {
            let read = next_read(&mut socket).await;
            let block = json!({"address": 0xE000_ED28_u64, "data": data, "truncated": false});
            reply(&mut socket, &read["id"], block).await;
        }
        let read = next_read(&mut socket).await;
        let error = json!({"code": -32602, "message": "bad params"});
        send(
            &mut socket,
            json!({"jsonrpc": "2.0", "id": read["id"], "error": error}),
        )
        .await;
        answer_all(&mut socket).await;
    })
    .await;
    let session = client.session(SESSION.parse().unwrap());
    for length in [16, 24] {
        let result = timeout(CASE_BOUND, session.read_fault_status())
            .await
            .expect("the call never ended");
        let Err(ClientError::Transport(cause)) = &result else {
            panic!("expected Transport, got {result:?}");
        };
        let error = cause
            .downcast_ref::<std::io::Error>()
            .expect("the cause is an io::Error");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        // The plan fixes both lengths in the text, not its wording
        let text = error.to_string();
        assert!(
            text.contains(&length.to_string()) && text.contains("20"),
            "{text}"
        );
    }
    let result = timeout(CASE_BOUND, session.read_fault_status())
        .await
        .expect("the call never ended");
    assert!(
        matches!(&result, Err(ClientError::Hub { code: ErrorCode::InvalidParams, message, .. }) if message == "bad params"),
        "{result:?}"
    );
    client.close().await;
}

// Each program option is sent only when given
#[tokio::test]
async fn program_options_are_sent_only_when_given() {
    let (client, mut requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    for options in [
        crate::ProgramOptions::default(),
        crate::ProgramOptions {
            preverify: Some(true),
            disable_double_buffering: Some(false),
            skip_sections: vec![".a".into(), ".b".into()],
            reset: Some(opi_protocol::ResetAfterProgram::Halt),
            ..Default::default()
        },
    ] {
        session
            .program_with_options(ImageFormat::Raw, image(), Some(0x0800_0000), options)
            .await
            .unwrap();
    }
    client.close().await;
    let mut sent = Vec::new();
    while let Some(request) = requests.recv().await {
        if request["method"] == "flash.program" {
            sent.push(request["params"].clone());
        }
    }
    let members = [
        "preverify",
        "disable_double_buffering",
        "skip_sections",
        "reset",
    ];
    assert_eq!(sent.len(), 2, "{sent:?}");
    for member in members {
        assert_eq!(sent[0].get(member), None, "{member}: {}", sent[0]);
    }
    let given: Vec<Value> = members
        .iter()
        .map(|member| sent[1][*member].clone())
        .collect();
    assert_eq!(
        given,
        [
            json!(true),
            json!(false),
            json!([".a", ".b"]),
            json!("halt")
        ]
    );
}

// erase_range names main flash, the range and restore
// A plain erase names no range
#[tokio::test]
async fn erase_range_sends_its_range_and_erase_sends_none() {
    let (client, mut requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    let range = opi_protocol::FlashRange {
        start: 0x0801_0000,
        end: 0x0801_0800,
    };
    let token = opi_protocol::EraseToken {
        target: "STM32F072RB".into(),
        region: opi_protocol::FlashRegion::Main,
        identity_unverified: false,
        range: Some(range),
        erase_all: None,
        erase_sequence: false,
    };
    session
        .erase_range(range, true, Some(token), None)
        .await
        .unwrap();
    session
        .erase(opi_protocol::FlashRegion::Main, None)
        .await
        .unwrap();
    client.close().await;
    let mut sent = Vec::new();
    while let Some(request) = requests.recv().await {
        if request["method"] == "flash.erase" {
            sent.push(request["params"].clone());
        }
    }
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0]["region"], "main");
    assert_eq!(sent[0]["start"], 0x0801_0000);
    assert_eq!(sent[0]["end"], 0x0801_0800);
    assert_eq!(sent[0]["restore_unwritten"], true);
    assert_eq!(
        sent[0]["erase_token"],
        json!({"target": "STM32F072RB", "region": "main",
               "range": {"start": 0x0801_0000, "end": 0x0801_0800}})
    );
    for member in ["start", "end", "restore_unwritten", "erase_token"] {
        assert_eq!(sent[1].get(member), None, "{member}: {}", sent[1]);
    }
}

fn full_token() -> EraseToken {
    EraseToken {
        target: "STM32F072RB".into(),
        region: FlashRegion::Main,
        identity_unverified: false,
        range: None,
        erase_all: Some(vec![opi_protocol::EraseRegion {
            start: 0x0800_0000,
            end: 0x0802_0000,
            name: Some("BANK_1".into()),
            erasable: true,
        }]),
        erase_sequence: false,
    }
}

fn chip_erase_options() -> crate::ProgramOptions {
    crate::ProgramOptions {
        chip_erase: Some(true),
        erase_token: Some(full_token()),
        ..Default::default()
    }
}

// erase_all and chip_erase go out with the region list in the token
// A plain erase and program send neither
#[tokio::test]
async fn a_full_and_a_chip_erase_send_their_token_and_plain_ones_none() {
    let (client, mut requests) = hub(Hub::rest).await;
    let session = attached(&client).await;
    session.erase_all(Some(full_token()), None).await.unwrap();
    session.erase(FlashRegion::Main, None).await.unwrap();
    for options in [chip_erase_options(), crate::ProgramOptions::default()] {
        session
            .program_with_options(ImageFormat::Raw, image(), Some(0x0800_0000), options)
            .await
            .unwrap();
    }
    client.close().await;
    let mut sent = Vec::new();
    while let Some(request) = requests.recv().await {
        let method = request["method"].as_str().unwrap();
        if method == "flash.erase" || method == "flash.program" {
            sent.push(request["params"].clone());
        }
    }
    let token = json!({"target": "STM32F072RB", "region": "main", "erase_all": [
        {"start": 0x0800_0000, "end": 0x0802_0000, "name": "BANK_1", "erasable": true}]});
    assert_eq!(sent.len(), 4, "{sent:?}");
    assert_eq!(sent[0]["region"], "main");
    for (asked, plain, member) in [(0, 1, "erase_all"), (2, 3, "chip_erase")] {
        assert_eq!(sent[asked][member], true, "{}", sent[asked]);
        assert_eq!(sent[asked]["erase_token"], token);
        assert_eq!(sent[plain].get(member), None, "{}", sent[plain]);
        assert_eq!(sent[plain].get("erase_token"), None, "{}", sent[plain]);
    }
}

// A full and a chip erase silent past the flash step wait the chip step
// A plain erase and program as silent end at the flash step's bound
#[tokio::test]
async fn only_a_full_or_chip_erase_waits_the_chip_erase_step() {
    const FLASH_STEP_MS: u32 = 1;
    let mut budgets = budgets_of(advertised_bounds());
    for method in ["flash.program", "flash.erase"] {
        entry(&mut budgets, method)["flash"]["added_ms"] = 250.into();
    }
    let flash_step = Some(Duration::from_millis(FLASH_STEP_MS.into()));
    let bound = ["flash.program", "flash.erase"]
        .map(|method| {
            let terms: MethodBudget =
                serde_json::from_value(entry(&mut budgets, method).clone()).unwrap();
            terms.flash_limit(flash_step).unwrap()
        })
        .into_iter()
        .max()
        .unwrap()
        + HubBounds::transport_slack();
    let silent = bound + Duration::from_millis(500);
    let chip_step = silent + Duration::from_secs(1);
    let mut negotiated = negotiate_result(true, RPC_API_VERSION);
    negotiated["budgets"] = budgets;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let negotiated = negotiated.clone();
            tokio::spawn(async move {
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                let negotiate = request(&mut socket).await.unwrap();
                reply(&mut socket, &negotiate["id"], negotiated).await;
                while let Some(request) = request(&mut socket).await {
                    let method = request["method"].as_str().unwrap();
                    let mut result = any_result(method);
                    if method == "session.status" {
                        result["flash_step_ms"] = FLASH_STEP_MS.into();
                        result["chip_erase_step_ms"] =
                            u64::try_from(chip_step.as_millis()).unwrap().into();
                    }
                    if method == "flash.program" || method == "flash.erase" {
                        sleep(silent).await;
                    }
                    reply(&mut socket, &request["id"], result).await;
                }
            });
        }
    });
    for case in ["erase_all", "chip_erase", "erase", "program"] {
        let client = connect(&format!("ws://{address}"), options(LONG_READ_TIMEOUT))
            .await
            .unwrap();
        let session = attached(&client).await;
        let program = |options| {
            session.program_with_options(ImageFormat::Raw, image(), Some(0x0800_0000), options)
        };
        let ended = match case {
            "erase_all" => session.erase_all(Some(full_token()), None).await,
            "chip_erase" => program(chip_erase_options()).await,
            "erase" => session.erase(FlashRegion::Main, None).await,
            _ => program(crate::ProgramOptions::default()).await,
        };
        let waits = case == "erase_all" || case == "chip_erase";
        assert_eq!(ended.is_ok(), waits, "{case}: {ended:?}");
        client.close().await;
    }
}

// Data and raw data of a hub error reply carrying data
async fn hub_error_with(data: Value) -> (Option<Box<RpcErrorData>>, Option<Value>) {
    let client = connected(LONG_READ_TIMEOUT, move |mut socket| async move {
        let call = request(&mut socket).await.unwrap();
        let error = json!({"code": -32014, "message": "refused", "data": data});
        send(
            &mut socket,
            json!({"jsonrpc": "2.0", "id": call["id"], "error": error}),
        )
        .await;
        answer_all(&mut socket).await;
    })
    .await;
    match status(&client).await {
        Err(ClientError::Hub { data, raw_data, .. }) => (data, raw_data),
        other => panic!("expected Hub, got {other:?}"),
    }
}

// An error data member that does not read drops only itself; raw data
// keeps what was sent when a member was dropped or the data is no object
#[tokio::test]
async fn an_error_data_member_that_does_not_read_drops_only_itself() {
    let good = json!({"code": "x", "action": "stop", "target_state_uncertain": false});
    let mut bad = good.clone();
    bad["address"] = json!("bad");
    for (sent, raw_kept) in [(good, false), (bad, true)] {
        let (data, raw_data) = hub_error_with(sent.clone()).await;
        let data = data.expect("the data reads");
        assert_eq!(data.code.as_deref(), Some("x"), "{sent}");
        assert_eq!(
            data.action,
            Some(Lenient::Known(ErrorAction::Stop)),
            "{sent}"
        );
        assert_eq!(data.target_state_uncertain, Some(false), "{sent}");
        assert_eq!(data.address, None, "{sent}");
        assert_eq!(raw_data, raw_kept.then_some(sent.clone()), "{sent}");
    }
    for sent in [json!("text"), json!([1])] {
        let (data, raw_data) = hub_error_with(sent.clone()).await;
        assert!(data.is_none(), "{sent}");
        assert_eq!(raw_data, Some(sent));
    }
}
