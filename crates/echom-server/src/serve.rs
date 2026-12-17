use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use echom_proto::{tune_tcp, AgentEndpoint, ALPN_AGENT, ALPN_PEER};

use crate::cluster::Cluster;
use crate::config::{AcmeConfig, Config};
use crate::router::Router;
use crate::store::Store;
use crate::tcp::TcpPorts;
use crate::tls::CertSet;
use crate::{agent, public, tls};

const MAX_CONNECTIONS: usize = 4096;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct App {
    pub base_domain: String,
    pub public_port: u16,
    pub grace: Duration,
    pub store: Store,
    pub router: Router,
    pub admin_token: Option<String>,
    pub public_ips: Vec<IpAddr>,
    pub acme: Option<AcmeConfig>,
    pub data_dir: PathBuf,
    pub certs: CertSet,
    pub tcp: TcpPorts,
    pub cluster: Cluster,
    pub(crate) issuing: Arc<tokio::sync::Mutex<()>>,
    pub shutdown: CancellationToken,
    permits: Arc<Semaphore>,
}

impl App {
    pub(crate) fn try_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.permits.clone().try_acquire_owned().ok()
    }
}

pub struct ServerHandle {
    pub local_addr: std::net::SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<anyhow::Result<()>>,
}

impl App {
    /// In-memory app used by the admin API tests.
    #[cfg(test)]
    pub(crate) fn for_admin_tests(store: Store, router: Router) -> Self {
        Self {
            base_domain: "echom.test".to_string(),
            public_port: 443,
            grace: Duration::from_secs(20),
            store,
            router,
            admin_token: Some("secret".to_string()),
            public_ips: Vec::new(),
            acme: None,
            data_dir: std::env::temp_dir(),
            certs: test_certs(),
            tcp: TcpPorts::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), None),
            cluster: Cluster::disabled(),
            issuing: Arc::new(tokio::sync::Mutex::new(())),
            shutdown: CancellationToken::new(),
            permits: Arc::new(Semaphore::new(1)),
        }
    }
}

#[cfg(test)]
fn test_certs() -> CertSet {
    let dir = std::env::temp_dir().join(format!("echom-admin-test-{}", uuid::Uuid::new_v4()));
    let issued = crate::cert::write_dev_cert("echom.test", &dir).expect("dev cert");
    CertSet::open(&issued.cert_pem, &issued.key_pem).expect("cert set")
}

impl ServerHandle {
    pub async fn shutdown(self) -> anyhow::Result<()> {
        self.shutdown.cancel();
        match self.task.await {
            Ok(result) => result,
            Err(err) => Err(anyhow::anyhow!("server task stopped: {err}")),
        }
    }
}

pub async fn start(mut config: Config) -> anyhow::Result<ServerHandle> {
    tokio::fs::create_dir_all(&config.data_dir)
        .await
        .with_context(|| format!("failed to create {}", config.data_dir.display()))?;
    let store = Store::open(&config.database_url).await?;
    store.migrate().await?;
    // ACME runs before the listener. A public connection never waits on it.
    crate::acme::ensure(&config).await?;
    let certs = tls::CertSet::open(&config.cert_file, &config.key_file)?;
    certs.load_cached(&config.data_dir.join("custom-certs"))?;
    config.ensure_node_id()?;
    let cluster = if config.peers.is_empty() {
        Cluster::disabled()
    } else {
        let token = config
            .cluster_token
            .as_ref()
            .context("cluster_token is required when peers is set")?
            .as_str()
            .to_string();
        Cluster::open(
            config.node_id.clone(),
            token,
            config.peers.clone(),
            config.base_domain.clone(),
            certs.peer_client_config()?,
        )
    };
    let acceptor = certs.acceptor()?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("failed to listen on {}", config.listen))?;
    let local_addr = listener.local_addr()?;
    let quic = if config.quic {
        Some(
            AgentEndpoint::bind(local_addr, certs.agent_server_config()?)
                .context("failed to bind the quic listener")?,
        )
    } else {
        None
    };
    let shutdown = CancellationToken::new();
    let app = App {
        base_domain: config.base_domain.clone(),
        public_port: local_addr.port(),
        grace: config.grace,
        store,
        router: Router::default(),
        admin_token: config.admin_token.clone(),
        public_ips: config.public_ips.clone(),
        acme: config.acme.clone(),
        data_dir: config.data_dir.clone(),
        certs,
        tcp: TcpPorts::new(config.listen.ip(), config.tcp_ports),
        cluster: cluster.clone(),
        issuing: Arc::new(tokio::sync::Mutex::new(())),
        shutdown: shutdown.clone(),
        permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
    };
    info!(
        listen = %local_addr,
        quic = config.quic,
        tcp_ports = config
            .tcp_ports
            .map(|(start, end)| format!("{start}-{end}"))
            .unwrap_or_else(|| "off".to_string()),
        peers = cluster.peer_count(),
        base_domain = %config.base_domain,
        database = config.database_kind(),
        "echom server listening"
    );
    let task = tokio::spawn(async move { run(listener, acceptor, quic, app).await });
    Ok(ServerHandle {
        local_addr,
        shutdown,
        task,
    })
}

async fn run(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    quic: Option<AgentEndpoint>,
    app: App,
) -> anyhow::Result<()> {
    let peers = if app.cluster.enabled() {
        let cluster = app.cluster.clone();
        let dial_app = app.clone();
        Some(tokio::spawn(async move { cluster.run(dial_app).await }))
    } else {
        None
    };
    loop {
        tokio::select! {
            _ = app.shutdown.cancelled() => {
                if let Some(peers) = peers {
                    peers.abort();
                }
                app.cluster.close();
                return Ok(());
            }
            incoming = accept_quic(&quic) => {
                if let Some(session) = incoming {
                    let app = app.clone();
                    let permit = match app.permits.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            warn!("connection limit reached; dropping a quic agent");
                            continue;
                        }
                    };
                    tokio::spawn(async move {
                        let _permit: OwnedSemaphorePermit = permit;
                        if let Err(err) = agent::handle_quic(session, app).await {
                            debug!(%err, "quic agent ended");
                        }
                    });
                }
            }
            accepted = listener.accept() => {
                let (socket, peer) = accepted.context("accept failed")?;
                if let Err(err) = tune_tcp(&socket) {
                    debug!(%err, "failed to tune accepted socket");
                }
                let permit = match app.permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        warn!("connection limit reached; dropping a connection");
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let _permit: OwnedSemaphorePermit = permit;
                    if let Err(err) = accept_one(acceptor, socket, app).await {
                        debug!(%peer, %err, "connection ended");
                    }
                });
            }
        }
    }
}

async fn accept_quic(quic: &Option<AgentEndpoint>) -> Option<echom_proto::AgentSession> {
    match quic {
        Some(endpoint) => match endpoint.accept().await {
            Some(session) => Some(session),
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

async fn accept_one(
    acceptor: tokio_rustls::TlsAcceptor,
    socket: tokio::net::TcpStream,
    app: App,
) -> anyhow::Result<()> {
    let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket))
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake failed")?;
    let alpn = tls.get_ref().1.alpn_protocol().map(|value| value.to_vec());
    if alpn.as_deref() == Some(ALPN_AGENT) {
        agent::handle(tls, app).await
    } else if alpn.as_deref() == Some(ALPN_PEER) {
        if !app.cluster.enabled() {
            anyhow::bail!("cluster is not configured");
        }
        let cluster = app.cluster.clone();
        cluster.accept(tls, app).await
    } else {
        public::handle(tls, app).await
    }
}
