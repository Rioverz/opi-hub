//! Test-only pinned TLS dial and reply helpers, never in a shipped build
//! Only opi-hub depends on it (its test-support feature and its tests)

use std::path::Path;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use opi_identity::{PinnedKey, pin_of_pem, pinned_config};
use opi_protocol::AccessKeyRecord;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::AUTHORIZATION;
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue};

/// Error of a test hub start or a test dial
pub type TestDialError = Box<dyn std::error::Error + Send + Sync>;

/// WebSocket of a pinned TLS dial to a test hub
pub type TestSocket = WebSocketStream<TlsStream<TcpStream>>;

/// Pinned TLS over a connected socket and the token of the key file
pub async fn pinned_tls(
    tcp: TcpStream,
    key_file: &Path,
) -> Result<(TlsStream<TcpStream>, AccessKeyRecord), TestDialError> {
    let record: AccessKeyRecord = serde_json::from_slice(&std::fs::read(key_file)?)?;
    let pin = pin_of_pem(record.cert.as_bytes()).ok_or("the key file holds no one certificate")?;
    let name = ServerName::IpAddress(tcp.peer_addr()?.ip().into());
    let config = pinned_config(Arc::new(PinnedKey::new(pin)))?;
    // Boxed, so a test that awaits a dial keeps a small future
    let tls = Box::pin(TlsConnector::from(Arc::new(config)).connect(name, tcp)).await?;
    Ok((tls, record))
}

/// Pinned TLS and upgrade over a connected socket with more headers
pub async fn dial_over(
    tcp: TcpStream,
    endpoint: &str,
    key_file: &Path,
    headers: HeaderMap,
) -> Result<TestSocket, TestDialError> {
    let (tls, record) = pinned_tls(tcp, key_file).await?;
    let mut request = endpoint.into_client_request()?;
    let bearer = HeaderValue::from_str(&format!("Bearer {}", record.token))?;
    request.headers_mut().extend(headers);
    request.headers_mut().insert(AUTHORIZATION, bearer);
    let (socket, _) = Box::pin(tokio_tungstenite::client_async(request, tls)).await?;
    Ok(socket)
}

/// Pinned TLS dial and upgrade with the key in a named file
///
///   endpoint: wss URL of the hub
///   `key_file`: access.key of that hub
pub async fn dial_key_file(endpoint: &str, key_file: &Path) -> Result<TestSocket, TestDialError> {
    let address = endpoint
        .strip_prefix("wss://")
        .ok_or("a test opi-hub endpoint is wss")?
        .trim_end_matches('/');
    let tcp = TcpStream::connect(address).await?;
    dial_over(tcp, endpoint, key_file, HeaderMap::new()).await
}

/// Send one request and wait for its reply (skips other messages)
pub async fn reply_to(
    client: &mut TestSocket,
    id: u64,
    method: &str,
    params: Option<Value>,
) -> Value {
    let mut request = json!({"jsonrpc": "2.0", "id": id, "method": method});
    if let Some(params) = params {
        request["params"] = params;
    }
    client
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    reply_with_id(client, id).await
}

/// Wait for the reply with this id (skips other messages)
pub async fn reply_with_id(client: &mut TestSocket, id: u64) -> Value {
    loop {
        let message = client.next().await.unwrap().unwrap();
        if let Message::Text(text) = message {
            let reply: Value = serde_json::from_str(&text).unwrap();
            if reply["id"] == id {
                return reply;
            }
        }
    }
}
