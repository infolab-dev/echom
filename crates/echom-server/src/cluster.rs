//! A second server shares the hostname map.
//!
//! Each process keeps one Yamux session to every configured peer. Binding a
//! name, releasing it, or losing the agent is sent on that session. A public
//! connection still looks the name up in memory. When the agent is attached to
//! the other server, this process opens one stream there, and that server opens
//! the agent stream. Neither step reads the database.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use echom_proto::{
    read_ack, read_msg, write_ack, write_msg, write_preamble, Link, LinkStream, Mux, PeerStreams,
};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{debug, info};

use crate::router::{Route, Router, SharedMember};
use crate::serve::App;

const PEER_VERSION: u32 = 1;
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_PAUSE: Duration = Duration::from_millis(300);
const MAX_ID: usize = 64;

#[derive(Clone)]
pub struct Cluster {
    inner: Arc<Inner>,
}

struct Inner {
    node_id: String,
    token: Option<String>,
    peers: Vec<SocketAddr>,
    sni: String,
    client: Option<Arc<rustls::ClientConfig>>,
    /// Held across a snapshot and across every update so a peer applies them in order.
    announce: Mutex<()>,
    links: Mutex<HashMap<String, PeerConn>>,
    next_gen: AtomicU64,
}

struct PeerConn {
    gen: u64,
    tx: mpsc::UnboundedSender<PeerMsg>,
    session: Link,
    driver: JoinHandle<()>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum PeerMsg {
    Hello {
        version: u32,
        node_id: String,
        token: String,
    },
    HelloOk {
        node_id: String,
    },
    HelloErr {
        message: String,
    },
    Snapshot {
        routes: Vec<WireRoute>,
    },
    Upsert {
        route: WireRoute,
    },
    Release {
        session_id: String,
        tunnel_id: String,
    },
    Drain {
        session_id: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
struct WireRoute {
    hostname: String,
    user_id: String,
    session_id: String,
    tunnel_id: String,
    local_display: String,
    allow: Vec<String>,
    /// Milliseconds of grace left. Absent means the agent is live.
    #[serde(default)]
    remaining_ms: Option<u64>,
}

impl Cluster {
    pub fn disabled() -> Self {
        Self::build(String::new(), None, Vec::new(), String::new(), None)
    }

    pub fn open(
        node_id: String,
        token: String,
        peers: Vec<SocketAddr>,
        sni: String,
        client: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self::build(node_id, Some(token), peers, sni, Some(client))
    }

    fn build(
        node_id: String,
        token: Option<String>,
        peers: Vec<SocketAddr>,
        sni: String,
        client: Option<Arc<rustls::ClientConfig>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                node_id,
                token,
                peers,
                sni,
                client,
                announce: Mutex::new(()),
                links: Mutex::new(HashMap::new()),
                next_gen: AtomicU64::new(1),
            }),
        }
    }

    pub fn node_id(&self) -> String {
        self.inner.node_id.clone()
    }

    pub fn enabled(&self) -> bool {
        !self.inner.peers.is_empty()
    }

    pub fn peer_count(&self) -> usize {
        self.inner.peers.len()
    }

    /// True when a hostname may be bound. No peers means yes. Otherwise every
    /// configured peer is connected, so the two servers cannot hand one name
    /// to two users.
    pub fn allows_bind(&self) -> bool {
        if self.inner.peers.is_empty() {
            return true;
        }
        self.inner.links.lock().expect("peer links").len() >= self.inner.peers.len()
    }

    pub fn is_local(&self, node_id: &str) -> bool {
        node_id.is_empty() || node_id == self.inner.node_id
    }

    pub fn publish_upsert(&self, hostname: &str, route: &Route) {
        self.publish(PeerMsg::Upsert {
            route: WireRoute::live(hostname, route),
        });
    }

    pub fn publish_release(&self, session_id: &str, tunnel_id: &str) {
        self.publish(PeerMsg::Release {
            session_id: session_id.to_string(),
            tunnel_id: tunnel_id.to_string(),
        });
    }

    pub fn publish_drain(&self, session_id: &str) {
        self.publish(PeerMsg::Drain {
            session_id: session_id.to_string(),
        });
    }

    fn publish(&self, msg: PeerMsg) {
        if self.inner.peers.is_empty() {
            return;
        }
        let _order = self.inner.announce.lock().expect("peer announce");
        let links = self.inner.links.lock().expect("peer links");
        for link in links.values() {
            let _ = link.tx.send(msg.clone());
        }
    }

    /// Dial peers until shutdown. One loop per configured address.
    pub async fn run(&self, app: App) {
        let mut tasks = tokio::task::JoinSet::new();
        for addr in self.inner.peers.clone() {
            let cluster = self.clone();
            let app = app.clone();
            tasks.spawn(async move {
                loop {
                    if app.shutdown.is_cancelled() {
                        return;
                    }
                    if cluster.allows_bind() {
                        tokio::select! {
                            _ = app.shutdown.cancelled() => return,
                            _ = tokio::time::sleep(DIAL_PAUSE) => continue,
                        }
                    }
                    cluster.dial_once(&app, addr).await;
                    tokio::select! {
                        _ = app.shutdown.cancelled() => return,
                        _ = tokio::time::sleep(DIAL_PAUSE) => {}
                    }
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }

    pub fn close(&self) {
        let mut links = self.inner.links.lock().expect("peer links");
        for (_, link) in links.drain() {
            link.driver.abort();
        }
    }

    pub async fn accept(
        &self,
        tls: tokio_rustls::server::TlsStream<TcpStream>,
        app: App,
    ) -> anyhow::Result<()> {
        let parts = Mux::start(tls.compat(), echom_proto::Mode::Server);
        let session = Link::tcp(parts.mux);
        let driver = parts.driver;
        let mut incoming = PeerStreams::tcp(parts.incoming);
        let stream = match timeout(HELLO_TIMEOUT, incoming.recv()).await {
            Ok(Some(stream)) => stream,
            Ok(None) => {
                driver.abort();
                anyhow::bail!("peer closed before hello");
            }
            Err(_) => {
                driver.abort();
                anyhow::bail!("timed out waiting for the peer control stream");
            }
        };
        self.accepted(stream, incoming, session, driver, app).await
    }

    async fn accepted(
        &self,
        mut stream: LinkStream,
        incoming: PeerStreams,
        session: Link,
        driver: JoinHandle<()>,
        app: App,
    ) -> anyhow::Result<()> {
        let hello = match timeout(HELLO_TIMEOUT, read_msg::<_, PeerMsg>(&mut stream)).await {
            Ok(Ok(hello)) => hello,
            Ok(Err(err)) => {
                driver.abort();
                return Err(err.into());
            }
            Err(_) => {
                driver.abort();
                anyhow::bail!("timed out waiting for peer hello");
            }
        };
        let PeerMsg::Hello {
            version,
            node_id,
            token,
        } = hello
        else {
            let _ = write_err(&mut stream, "expected hello").await;
            driver.abort();
            anyhow::bail!("peer did not send hello");
        };
        if let Err(message) = self.check_hello(version, &node_id, &token) {
            let _ = write_err(&mut stream, message).await;
            driver.abort();
            anyhow::bail!("rejected a peer hello");
        }
        // The smaller id is the dialer. A larger id dialing in is closed.
        if node_id.as_str() > self.inner.node_id.as_str() {
            let _ = write_err(&mut stream, "peer id rejected").await;
            driver.abort();
            return Ok(());
        }
        if write_msg(
            &mut stream,
            &PeerMsg::HelloOk {
                node_id: self.inner.node_id.clone(),
            },
        )
        .await
        .is_err()
        {
            driver.abort();
            anyhow::bail!("failed to accept the peer");
        }
        let (reader, writer) = tokio::io::split(stream);
        self.serve(
            LivePeer {
                node_id,
                reader,
                writer,
                incoming,
                session,
                driver,
            },
            app,
        )
        .await
    }

    async fn dial_once(&self, app: &App, addr: SocketAddr) {
        match self.connect(addr).await {
            Ok(dialed) => {
                let (reader, writer) = tokio::io::split(dialed.control);
                let _ = self
                    .serve(
                        LivePeer {
                            node_id: dialed.node_id,
                            reader,
                            writer,
                            incoming: dialed.incoming,
                            session: dialed.session,
                            driver: dialed.driver,
                        },
                        app.clone(),
                    )
                    .await;
            }
            Err(err) => debug!(%addr, %err, "peer dial failed"),
        }
    }

    async fn connect(&self, addr: SocketAddr) -> anyhow::Result<Dialed> {
        let client = self
            .inner
            .client
            .as_ref()
            .context("cluster client is not configured")?;
        let tcp = timeout(HELLO_TIMEOUT, TcpStream::connect(addr))
            .await
            .context("timed out connecting to a peer")?
            .with_context(|| format!("failed to connect to peer {addr}"))?;
        echom_proto::tune_tcp(&tcp)?;
        let name = ServerName::try_from(self.inner.sni.clone())
            .map_err(|_| anyhow::anyhow!("invalid peer SNI"))?;
        let tls = timeout(
            HELLO_TIMEOUT,
            TlsConnector::from(client.clone()).connect(name, tcp),
        )
        .await
        .context("timed out during the peer TLS handshake")?
        .context("peer TLS handshake failed")?;
        let parts = Mux::start(tls.compat(), echom_proto::Mode::Client);
        let session = Link::tcp(parts.mux);
        let mut control = session
            .open_stream()
            .await
            .context("failed to open the peer control stream")?;
        if let Err(err) = write_msg(
            &mut control,
            &PeerMsg::Hello {
                version: PEER_VERSION,
                node_id: self.inner.node_id.clone(),
                token: self.inner.token.clone().unwrap_or_default(),
            },
        )
        .await
        {
            parts.driver.abort();
            return Err(err.into());
        }
        let reply = match timeout(HELLO_TIMEOUT, read_msg::<_, PeerMsg>(&mut control)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => {
                parts.driver.abort();
                return Err(err.into());
            }
            Err(_) => {
                parts.driver.abort();
                anyhow::bail!("timed out waiting for peer hello");
            }
        };
        match reply {
            PeerMsg::HelloOk { node_id } => {
                if node_id.as_str() <= self.inner.node_id.as_str() {
                    parts.driver.abort();
                    anyhow::bail!("peer id rejected");
                }
                Ok(Dialed {
                    node_id,
                    control,
                    incoming: PeerStreams::tcp(parts.incoming),
                    session,
                    driver: parts.driver,
                })
            }
            PeerMsg::HelloErr { .. } => {
                parts.driver.abort();
                anyhow::bail!("peer rejected the session");
            }
            _ => {
                parts.driver.abort();
                anyhow::bail!("unexpected peer hello reply");
            }
        }
    }

    async fn serve(&self, peer: LivePeer, app: App) -> anyhow::Result<()> {
        let node_id = peer.node_id.clone();
        let (tx, rx) = mpsc::unbounded_channel();
        let Some(gen) = self.install(&node_id, &app.router, tx, peer.session, peer.driver) else {
            return Ok(());
        };
        info!(peer = %node_id, "peer connected");
        let write_task = tokio::spawn(write_loop(peer.writer, rx));
        let forwarding = app.clone();
        let mut incoming = peer.incoming;
        let forward_task = tokio::spawn(async move {
            while let Some(stream) = incoming.recv().await {
                let app = forwarding.clone();
                tokio::spawn(serve_forward(stream, app));
            }
        });
        let ended = read_loop(peer.reader, app.clone(), node_id.clone()).await;
        forward_task.abort();
        write_task.abort();
        if self.remove_if(&node_id, gen) {
            info!(peer = %node_id, "peer disconnected");
            app.router.drain_node(&node_id, Instant::now(), app.grace);
        }
        ended
    }

    /// Queue the current routes, then make the writer visible to later updates.
    fn install(
        &self,
        node_id: &str,
        router: &Router,
        tx: mpsc::UnboundedSender<PeerMsg>,
        session: Link,
        driver: JoinHandle<()>,
    ) -> Option<u64> {
        let _order = self.inner.announce.lock().expect("peer announce");
        let routes = export_wire(router, &self.inner.node_id, Instant::now());
        let gen = self.inner.next_gen.fetch_add(1, Ordering::Relaxed);
        {
            let mut links = self.inner.links.lock().expect("peer links");
            if links.contains_key(node_id) {
                driver.abort();
                return None;
            }
            links.insert(
                node_id.to_string(),
                PeerConn {
                    gen,
                    tx: tx.clone(),
                    session,
                    driver,
                },
            );
        }
        let _ = tx.send(PeerMsg::Snapshot { routes });
        Some(gen)
    }

    fn remove_if(&self, node_id: &str, gen: u64) -> bool {
        let mut links = self.inner.links.lock().expect("peer links");
        match links.get(node_id) {
            Some(link) if link.gen == gen => {
                if let Some(link) = links.remove(node_id) {
                    link.driver.abort();
                }
                true
            }
            _ => false,
        }
    }

    fn check_hello(&self, version: u32, node_id: &str, token: &str) -> Result<(), &'static str> {
        if version != PEER_VERSION {
            return Err("unsupported peer version");
        }
        if node_id.is_empty() || node_id == self.inner.node_id {
            return Err("peer id rejected");
        }
        let Some(expected) = self.inner.token.as_deref() else {
            return Err("cluster is not configured");
        };
        if !token_eq(expected, token) {
            return Err("authentication failed");
        }
        Ok(())
    }

    pub async fn forward(
        &self,
        node_id: &str,
        session_id: &str,
        tunnel_id: &str,
    ) -> anyhow::Result<LinkStream> {
        let session = {
            let links = self.inner.links.lock().expect("peer links");
            links.get(node_id).map(|link| link.session.clone())
        };
        let session = session.context("peer is not connected")?;
        let mut stream = session
            .open_stream()
            .await
            .context("failed to open a peer stream")?;
        write_forward(&mut stream, session_id, tunnel_id).await?;
        let ack = timeout(HELLO_TIMEOUT, read_ack(&mut stream)).await;
        if !matches!(ack, Ok(Ok(true))) {
            anyhow::bail!("peer did not accept the tunnel");
        }
        Ok(stream)
    }
}

struct LivePeer {
    node_id: String,
    reader: tokio::io::ReadHalf<LinkStream>,
    writer: tokio::io::WriteHalf<LinkStream>,
    incoming: PeerStreams,
    session: Link,
    driver: JoinHandle<()>,
}

struct Dialed {
    node_id: String,
    control: LinkStream,
    incoming: PeerStreams,
    session: Link,
    driver: JoinHandle<()>,
}

fn token_eq(expected: &str, got: &str) -> bool {
    let left = Sha256::digest(expected.as_bytes());
    let right = Sha256::digest(got.as_bytes());
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn export_wire(router: &Router, node_id: &str, now: Instant) -> Vec<WireRoute> {
    router
        .export_local(node_id, now)
        .into_iter()
        .map(WireRoute::from_shared)
        .collect()
}

impl WireRoute {
    fn live(hostname: &str, route: &Route) -> Self {
        Self {
            hostname: hostname.to_string(),
            user_id: route.user_id.clone(),
            session_id: route.session_id.clone(),
            tunnel_id: route.tunnel_id.clone(),
            local_display: route.local_display.clone(),
            allow: route.allow.iter().copied().map(|net| net.cidr()).collect(),
            remaining_ms: None,
        }
    }

    fn from_shared(member: SharedMember) -> Self {
        Self {
            hostname: member.hostname,
            user_id: member.user_id,
            session_id: member.session_id,
            tunnel_id: member.tunnel_id,
            local_display: member.local_display,
            allow: member.allow.iter().copied().map(|net| net.cidr()).collect(),
            remaining_ms: member
                .remaining
                .map(|left| u64::try_from(left.as_millis()).unwrap_or(u64::MAX)),
        }
    }

    fn into_shared(self) -> Option<SharedMember> {
        let mut allow = Vec::with_capacity(self.allow.len());
        for text in &self.allow {
            allow.push(echom_proto::parse_allow(text).ok()?);
        }
        Some(SharedMember {
            hostname: self.hostname,
            user_id: self.user_id,
            session_id: self.session_id,
            tunnel_id: self.tunnel_id,
            local_display: self.local_display,
            allow,
            remaining: self.remaining_ms.map(Duration::from_millis),
        })
    }
}

async fn write_err(stream: &mut LinkStream, message: &str) -> anyhow::Result<()> {
    write_msg(
        stream,
        &PeerMsg::HelloErr {
            message: message.to_string(),
        },
    )
    .await?;
    Ok(())
}

async fn write_loop(
    mut writer: tokio::io::WriteHalf<LinkStream>,
    mut rx: mpsc::UnboundedReceiver<PeerMsg>,
) {
    while let Some(msg) = rx.recv().await {
        if write_msg(&mut writer, &msg).await.is_err() {
            break;
        }
    }
}

async fn read_loop(
    mut reader: tokio::io::ReadHalf<LinkStream>,
    app: App,
    node_id: String,
) -> anyhow::Result<()> {
    loop {
        let msg = match read_msg::<_, PeerMsg>(&mut reader).await {
            Ok(msg) => msg,
            Err(echom_proto::ProtoError::Closed) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        apply(&app, &node_id, msg);
    }
}

fn apply(app: &App, node_id: &str, msg: PeerMsg) {
    let now = Instant::now();
    match msg {
        PeerMsg::Snapshot { routes } => {
            let members = routes
                .into_iter()
                .filter_map(WireRoute::into_shared)
                .collect();
            app.router.import_node(node_id, members, now);
        }
        PeerMsg::Upsert { route } => {
            let Some(member) = route.into_shared() else {
                return;
            };
            app.router.import_one(node_id, member, now);
        }
        PeerMsg::Release {
            session_id,
            tunnel_id,
        } => app.router.release(&session_id, &tunnel_id),
        PeerMsg::Drain { session_id } => app.router.drain_session(&session_id, now, app.grace),
        PeerMsg::Hello { .. } | PeerMsg::HelloOk { .. } | PeerMsg::HelloErr { .. } => {}
    }
}

async fn serve_forward(mut stream: LinkStream, app: App) {
    let Ok((session_id, tunnel_id)) = read_forward(&mut stream).await else {
        return;
    };
    let Some(link) = app
        .router
        .local_link(&app.cluster.node_id(), &session_id, &tunnel_id)
    else {
        let _ = write_ack(&mut stream, false).await;
        return;
    };
    let Ok(mut agent) = link.open_stream().await else {
        let _ = write_ack(&mut stream, false).await;
        return;
    };
    if write_preamble(&mut agent, &tunnel_id).await.is_err() {
        let _ = write_ack(&mut stream, false).await;
        return;
    }
    let ack = timeout(HELLO_TIMEOUT, read_ack(&mut agent)).await;
    if !matches!(ack, Ok(Ok(true))) {
        let _ = write_ack(&mut stream, false).await;
        return;
    }
    if write_ack(&mut stream, true).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut agent).await;
}

async fn write_forward<W: AsyncWrite + Unpin>(
    writer: &mut W,
    session_id: &str,
    tunnel_id: &str,
) -> anyhow::Result<()> {
    if !fits_id(session_id) || !fits_id(tunnel_id) {
        anyhow::bail!("invalid forward id");
    }
    writer.write_all(&[1, session_id.len() as u8]).await?;
    writer.write_all(session_id.as_bytes()).await?;
    writer.write_all(&[tunnel_id.len() as u8]).await?;
    writer.write_all(tunnel_id.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_forward<R: AsyncRead + Unpin>(reader: &mut R) -> anyhow::Result<(String, String)> {
    let mut version = [0u8; 2];
    reader.read_exact(&mut version).await?;
    if version[0] != 1 || version[1] == 0 || version[1] as usize > MAX_ID {
        anyhow::bail!("bad forward header");
    }
    let mut session = vec![0u8; version[1] as usize];
    reader.read_exact(&mut session).await?;
    let mut tunnel_len = [0u8; 1];
    reader.read_exact(&mut tunnel_len).await?;
    if tunnel_len[0] == 0 || tunnel_len[0] as usize > MAX_ID {
        anyhow::bail!("bad forward header");
    }
    let mut tunnel = vec![0u8; tunnel_len[0] as usize];
    reader.read_exact(&mut tunnel).await?;
    let session_id = String::from_utf8(session).context("forward session id")?;
    let tunnel_id = String::from_utf8(tunnel).context("forward tunnel id")?;
    if !fits_id(&session_id) || !fits_id(&tunnel_id) {
        anyhow::bail!("invalid forward id");
    }
    Ok((session_id, tunnel_id))
}

fn fits_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_ID && value.bytes().all(|byte| byte.is_ascii_graphic())
}
