//! Connection admission (TLS, then the Origin, Host and token checks)

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use opi_identity::HubIdentity;
use opi_protocol::{CONNECT_BOUND, MAX_REQUEST_MESSAGE_BYTES};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use super::transport::OriginPolicy;
use super::*;
use crate::action_log::{ActionLine, ActionLog, Reason};
use crate::lifecycle::{HubAccess, OwnerKey};

// Longest refused Host value shown back (any local program sets it)
const SHOWN_BYTES: usize = 64;
// Bytes of a refused value kept in the reply (printable ASCII)
const SHOWN_RANGE: std::ops::RangeInclusive<u8> = 0x20..=0x7e;

/// What a connection must pass before its first frame
pub(super) struct Admission {
    origins: OriginPolicy,
    host: HostRule,
    tls: Option<(TlsAcceptor, Arc<HubAccess>)>,
    actions: ActionLog,
}

impl Admission {
    /// Admission of a listener at its bound address
    ///
    ///   access: TLS identity and owner token, none for plain ws
    pub(super) fn new(
        origins: OriginPolicy,
        bound: SocketAddr,
        access: Option<Arc<HubAccess>>,
        actions: ActionLog,
    ) -> Result<Admission, rustls::Error> {
        let tls = match access {
            Some(access) => {
                let config = server_config(access.identity())?;
                actions.set_principal();
                Some((TlsAcceptor::from(Arc::new(config)), access))
            }
            None => None,
        };
        Ok(Admission {
            origins,
            host: HostRule {
                port: bound.port(),
                bound: bound.ip(),
            },
            tls,
            actions,
        })
    }
}

/// opi-hub connection, plain or TLS
pub(super) enum HubStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

/// Accepted WebSocket, none for a refused or slow connection
///
/// Refusals go to the action log, rate limited per reason
pub(super) async fn admit(
    stream: TcpStream,
    admission: &Admission,
) -> Option<WebSocketStream<HubStream>> {
    let accepted = tokio::time::timeout(CONNECT_BOUND, upgrade(stream, admission)).await;
    accepted.ok().flatten()
}

// TLS when set, then the WebSocket upgrade with its checks
#[allow(clippy::result_large_err)]
async fn upgrade(stream: TcpStream, admission: &Admission) -> Option<WebSocketStream<HubStream>> {
    let (stream, owner) = match &admission.tls {
        Some((acceptor, access)) => {
            let tls = acceptor.accept(stream).await.ok()?;
            (HubStream::Tls(Box::new(tls)), Some(access.owner()))
        }
        None => (HubStream::Plain(stream), None),
    };
    let mut refused = None;
    let callback = |request: &Request, response: Response| {
        checked(admission, owner, request, response).map_err(|(reason, error)| {
            refused = Some(reason);
            error
        })
    };
    // Longer frame or message ends its connection unread
    let limits = WebSocketConfig::default()
        .max_frame_size(Some(MAX_REQUEST_MESSAGE_BYTES))
        .max_message_size(Some(MAX_REQUEST_MESSAGE_BYTES));
    let accepted = accept_hdr_async_with_config(stream, callback, Some(limits))
        .await
        .ok();
    if let Some(reason) = refused {
        admission
            .actions
            .send(ActionLine::refused_connection(reason));
    }
    accepted
}

// Origin, Host then token check, the refusal with its reason word
#[allow(clippy::result_large_err)]
fn checked(
    admission: &Admission,
    owner: Option<&OwnerKey>,
    request: &Request,
    response: Response,
) -> Result<Response, (Reason, ErrorResponse)> {
    let response = check_origin(&admission.origins, request, response)
        .map_err(|error| (Reason::Origin, error))?;
    admission
        .host
        .check(request)
        .map_err(|error| (Reason::Host, error))?;
    if let Some(owner) = owner {
        check_token(request, owner).map_err(|error| (Reason::Token, error))?;
    }
    Ok(response)
}

// TLS 1.3 only with the ring provider, no early data
pub(crate) fn server_config(identity: &HubIdentity) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert_der()], identity.key_der())?;
    // Pinned here, not left to the rustls default
    config.max_early_data_size = 0;
    Ok(config)
}

// Refuse WebSocket handshake from browser Origin not allowed
#[allow(clippy::result_large_err)]
fn check_origin(
    origins: &OriginPolicy,
    request: &Request,
    response: Response,
) -> Result<Response, ErrorResponse> {
    let origin = request
        .headers()
        .get(http::header::ORIGIN)
        .and_then(|value| value.to_str().ok());
    if origins.allows(origin) {
        Ok(response)
    } else {
        Err(refusal(
            http::StatusCode::FORBIDDEN,
            "browser Origin is not allowlisted".into(),
        ))
    }
}

// Host names this hub answers to, with its own port
struct HostRule {
    port: u16,
    bound: IpAddr,
}

impl HostRule {
    // The large Err is the handshake refusal, sent back as is
    #[allow(clippy::result_large_err)]
    fn check(&self, request: &Request) -> Result<(), ErrorResponse> {
        let sent = request.headers().get(http::header::HOST);
        if sent
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| self.allows(value))
        {
            return Ok(());
        }
        let sent = sent.map_or_else(
            || "no Host".to_owned(),
            |value| format!("Host {}", shown(value.as_bytes())),
        );
        Err(refusal(
            http::StatusCode::FORBIDDEN,
            format!(
                "opi-hub: Host must be {} (this request sent {sent}).",
                self.accepted()
            ),
        ))
    }

    fn allows(&self, value: &str) -> bool {
        let Some((host, port)) = value.rsplit_once(':') else {
            return false;
        };
        if port.parse::<u16>().ok() != Some(self.port) {
            return false;
        }
        let bound = bracketed(self.bound);
        ["127.0.0.1", "localhost", bound.as_str()]
            .iter()
            .any(|name| host.eq_ignore_ascii_case(name))
    }

    // Accepted values for the refusal text
    fn accepted(&self) -> String {
        let port = self.port;
        if self.bound == IpAddr::V4(Ipv4Addr::LOCALHOST) {
            format!("127.0.0.1:{port} or localhost:{port}")
        } else {
            let bound = bracketed(self.bound);
            format!("127.0.0.1:{port}, localhost:{port} or {bound}:{port}")
        }
    }
}

// Address as a Host value has it (IPv6 in brackets)
fn bracketed(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("[{address}]"),
    }
}

// Printable ASCII of a refused value, cut to SHOWN_BYTES
fn shown(value: &[u8]) -> String {
    let mut text: String = value
        .iter()
        .filter(|byte| SHOWN_RANGE.contains(byte))
        .map(|&byte| char::from(byte))
        .collect();
    text.truncate(SHOWN_BYTES);
    text
}

// Owner token as Authorization Bearer, else 401, the no-token text
#[allow(clippy::result_large_err)]
fn check_token(request: &Request, owner: &OwnerKey) -> Result<(), ErrorResponse> {
    let token = request
        .headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if token.is_some_and(|token| owner.admits(token)) {
        return Ok(());
    }
    Err(refusal(
        http::StatusCode::UNAUTHORIZED,
        "opi-hub: no valid token. Send the token from access.key in the hub's run folder \
         as `Authorization: Bearer`."
            .to_string(),
    ))
}

// Refusal reply before the upgrade
fn refusal(status: http::StatusCode, text: String) -> ErrorResponse {
    let mut response = http::Response::new(Some(text));
    *response.status_mut() = status;
    response
}

impl AsyncRead for HubStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            HubStream::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            HubStream::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for HubStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            HubStream::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            HubStream::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            HubStream::Plain(stream) => Pin::new(stream).poll_flush(cx),
            HubStream::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            HubStream::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            HubStream::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests;
