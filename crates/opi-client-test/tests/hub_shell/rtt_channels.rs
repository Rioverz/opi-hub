//! Channel lists of `rtt.subscribe`

use super::*;

async fn subscribed_to(
    socket: &mut Socket,
    session: &serde_json::Value,
    channel: u32,
) -> serde_json::Value {
    let params = serde_json::json!({"session_id": session, "channel": channel});
    let reply = rpc(socket, "rtt.subscribe", params).await;
    reply
        .result
        .unwrap_or_else(|| panic!("channel {channel}: {:?}", reply.error))
}

// Subscribe names the down channels the worker read, beside the up ones
// The same for every channel, client, and a subscribe after an unsubscribe
#[tokio::test]
async fn a_subscribe_names_the_down_channels_of_the_target() {
    let log = command_log("rtt-down-channels");
    let task = scripted_server("rtt", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let down = serde_json::json!([{"number": 0, "name": "Terminal", "size": 16}]);
    let up = serde_json::json!([
        {"number": 0, "name": "Terminal", "size": 1024, "mode": "skip"},
        {"number": 1, "name": "Echo", "size": 64, "mode": "block"},
    ]);
    let first = subscribed_to(&mut owner, &session, 0).await;
    assert_eq!(first["down_channels"], down, "{first}");
    assert_eq!(first["channels"], up, "{first}");
    assert_eq!(first["channel"], 0, "{first}");

    let mut observer = negotiated(&task).await;
    let second = subscribed_to(&mut observer, &session, 1).await;
    assert_eq!(second["down_channels"], down, "{second}");
    assert_eq!(second["channels"], up, "{second}");
    assert_eq!(second["channel"], 1, "{second}");

    let left = rpc(
        &mut owner,
        "rtt.unsubscribe",
        serde_json::json!({"session_id": session, "channel": 0}),
    )
    .await;
    assert!(left.result.is_some(), "{left:?}");
    let again = subscribed_to(&mut owner, &session, 0).await;
    assert_eq!(again["down_channels"], down, "{again}");
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}

// Channel the target lacks is refused as before, with no list
#[tokio::test]
async fn a_subscribe_to_a_missing_channel_is_still_refused() {
    let log = command_log("rtt-missing-channel");
    let task = scripted_server("rtt", &[], &log).await;
    let mut owner = negotiated(&task).await;
    let attached = attach(&mut owner, serde_json::json!({"under_reset": true})).await;
    let session = attached.result.unwrap()["status"]["session_id"].clone();
    let params = serde_json::json!({"session_id": session, "channel": 7});
    let refused = rpc(&mut owner, "rtt.subscribe", params)
        .await
        .error
        .unwrap();
    assert_eq!(
        refused.data.as_ref().unwrap()["code"],
        "rtt_channel_missing",
        "{refused:?}"
    );
    task.shutdown().await;
    let _ = std::fs::remove_file(log);
}
