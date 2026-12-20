//! Real opi-hub for tests (shipped catalog on a free loopback port)

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use opi_crash::private::{FolderKind, PrivateFolder};
use opi_identity::HubIdentity;
use opi_protocol::ACCESS_KEY_FILE;
pub use opi_test_dial::{TestDialError, TestSocket, dial_key_file as dial_hub_key};
use opi_test_dial::{dial_over, pinned_tls};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::client::TlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::http::HeaderMap;

pub(crate) use super::upgrade::server_config;
use super::{HubServer, HubServerTask, OriginPolicy, RpcState};
use crate::{
    CatalogConfig, EndpointConfig, HubAccess, HubTargetCatalog, LifecycleError, SupervisorConfig,
};

const ANY_FREE_PORT: u16 = 0;

/// Shipped catalog with user targets read from `user_target_dir`
pub(crate) fn load_shipped_catalog(
    user_target_dir: &Path,
) -> Result<HubTargetCatalog, Box<dyn std::error::Error + Send + Sync>> {
    Ok(HubTargetCatalog::load(&CatalogConfig {
        user_target_dir: user_target_dir.to_path_buf(),
    })?)
}

/// Shipped catalog with a fixed user folder that holds no records
// Writes nothing (no caller reads it)
pub(crate) fn load_shipped_catalog_alone()
-> Result<HubTargetCatalog, Box<dyn std::error::Error + Send + Sync>> {
    // Fixed path since a fresh dir is not always deletable on Windows
    load_shipped_catalog(&std::env::temp_dir().join("opi-hub-rpc-no-user-targets"))
}

/// Real hub on a free loopback port with the shipped catalog
#[doc(hidden)]
pub async fn spawn_test_hub(config: SupervisorConfig) -> Result<HubServerTask, TestDialError> {
    let (endpoint, state) = test_parts(config)?;
    Ok(
        HubServer::for_test(endpoint, OriginPolicy::default(), state)?
            .spawn()
            .await?,
    )
}

/// Real hub on a free loopback port serving TLS with this access
#[doc(hidden)]
pub async fn spawn_tls_test_hub(
    config: SupervisorConfig,
    access: HubAccess,
) -> Result<HubServerTask, TestDialError> {
    Ok(test_server(config, access)?.spawn().await?)
}

// Test hub server before spawn (shipped catalog, free loopback port)
fn test_server(config: SupervisorConfig, access: HubAccess) -> Result<HubServer, TestDialError> {
    let (endpoint, state) = test_parts(config)?;
    Ok(HubServer::new(
        endpoint,
        OriginPolicy::default(),
        state,
        access,
    ))
}

// Free loopback endpoint and the shipped catalog state
fn test_parts(config: SupervisorConfig) -> Result<(EndpointConfig, RpcState), TestDialError> {
    // Catalog reads user folder only during load
    let user_targets = tempfile::tempdir()?;
    let catalog = load_shipped_catalog(user_targets.path())?;
    drop(user_targets);
    let endpoint = EndpointConfig::exact(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        ANY_FREE_PORT,
    ))?;
    Ok((
        endpoint,
        RpcState::with_supervisor(config, Arc::new(catalog)),
    ))
}

/// State and run folders of one test hub, its access written there
#[derive(Debug)]
pub struct TestAccess {
    _dirs: Vec<TempDir>,
    state: PrivateFolder,
    run: PrivateFolder,
}

impl TestAccess {
    /// Access written to a temp state folder and a run folder
    ///
    ///   `run_dir`: run folder to write to, a temp one when none
    pub fn new(run_dir: Option<&Path>) -> Result<(TestAccess, HubAccess), LifecycleError> {
        let state_dir = tempfile::tempdir()?;
        let state = PrivateFolder::check(state_dir.path(), FolderKind::State)?;
        let mut dirs = vec![state_dir];
        let run = if let Some(run_dir) = run_dir {
            PrivateFolder::check(run_dir, FolderKind::Run)?
        } else {
            let run_dir = tempfile::tempdir()?;
            let run = PrivateFolder::check(run_dir.path(), FolderKind::Run)?;
            dirs.push(run_dir);
            run
        };
        let access = HubAccess::write(&state, &run)?;
        let folders = TestAccess {
            _dirs: dirs,
            state,
            run,
        };
        Ok((folders, access))
    }

    /// Run folder that holds access.key
    pub fn run_dir(&self) -> &Path {
        self.run.path()
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> &PrivateFolder {
        &self.state
    }

    #[cfg(test)]
    pub(crate) fn run(&self) -> &PrivateFolder {
        &self.run
    }

    // TLS 1.3 acceptor that presents the key this access wrote
    fn acceptor(&self) -> Result<TlsAcceptor, TestDialError> {
        let identity = HubIdentity::load_or_make(&self.state)?;
        Ok(TlsAcceptor::from(Arc::new(server_config(&identity)?)))
    }
}

/// URL and access key file of a hub task or a TLS stand-in
#[derive(Debug, Clone)]
pub struct TestHubAt {
    pub url: String,
    pub key_file: PathBuf,
}

impl TestHubAt {
    /// opi-hub task started with test access, an error on one without
    pub fn of(task: &HubServerTask) -> Result<Self, TestDialError> {
        let run_dir = task
            .test_run_dir()
            .ok_or("the opi-hub task has no test access")?;
        Ok(Self {
            url: format!("wss://{}", task.local_addr()),
            key_file: run_dir.join(ACCESS_KEY_FILE),
        })
    }
}

impl fmt::Display for TestHubAt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.url)
    }
}

/// Loopback TLS listener with test access of its own, a stand-in opi-hub
pub struct TlsStandIn {
    /// URL and key file a pinned dial reaches it with
    pub at: TestHubAt,
    acceptor: TlsAcceptor,
    listener: TcpListener,
    // Key folders live as long as the listener
    _access: TestAccess,
}

// The acceptor has no Debug, the address is what a failure needs
impl fmt::Debug for TlsStandIn {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsStandIn")
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

impl TlsStandIn {
    /// Stand-in on a free loopback port
    pub async fn bind() -> Result<Self, TestDialError> {
        let (access, _) = TestAccess::new(None)?;
        let acceptor = access.acceptor()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let at = TestHubAt {
            url: format!("wss://{}", listener.local_addr()?),
            key_file: access.run_dir().join(ACCESS_KEY_FILE),
        };
        Ok(Self {
            at,
            acceptor,
            listener,
            _access: access,
        })
    }

    /// Next client after its TLS handshake
    pub async fn accept_tls(&self) -> Result<ServerTlsStream<TcpStream>, TestDialError> {
        let (stream, _) = self.listener.accept().await?;
        Ok(self.acceptor.accept(stream).await?)
    }

    /// Next client after TLS and its WebSocket upgrade
    pub async fn accept(
        &self,
    ) -> Result<WebSocketStream<ServerTlsStream<TcpStream>>, TestDialError> {
        Ok(tokio_tungstenite::accept_async(self.accept_tls().await?).await?)
    }
}

/// Pinned TLS dial and upgrade with the key in a run folder
pub async fn dial_test_hub(endpoint: &str, run_dir: &Path) -> Result<TestSocket, TestDialError> {
    dial_hub_key(endpoint, &run_dir.join(ACCESS_KEY_FILE)).await
}

/// Pinned TLS and upgrade over a connected socket, key in a run folder
pub async fn dial_test_hub_over(
    tcp: TcpStream,
    endpoint: &str,
    run_dir: &Path,
) -> Result<TestSocket, TestDialError> {
    dial_over(
        tcp,
        endpoint,
        &run_dir.join(ACCESS_KEY_FILE),
        HeaderMap::new(),
    )
    .await
}

/// Pinned dial of a hub task started with test access
pub async fn dial_task(task: &HubServerTask) -> Result<TestSocket, TestDialError> {
    dial_task_with(task, HeaderMap::new()).await
}

/// Pinned TLS to a hub task with no upgrade, for a peer that stalls
pub async fn tls_to_task(task: &HubServerTask) -> Result<TlsStream<TcpStream>, TestDialError> {
    let at = TestHubAt::of(task)?;
    let tcp = TcpStream::connect(task.local_addr()).await?;
    let (tls, _) = pinned_tls(tcp, &at.key_file).await?;
    Ok(tls)
}

/// Same dial with more upgrade headers, such as a browser Origin
pub async fn dial_task_with(
    task: &HubServerTask,
    headers: HeaderMap,
) -> Result<TestSocket, TestDialError> {
    let at = TestHubAt::of(task)?;
    let tcp = TcpStream::connect(task.local_addr()).await?;
    dial_over(tcp, &at.url, &at.key_file, headers).await
}
