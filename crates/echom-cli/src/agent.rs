use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context};
use base64::Engine;
use echom_proto::{
    connect_agent, read_msg, read_preamble, tune_tcp, write_ack, write_msg, ClientMsg, Link, Mode,
    Mux, PeerStreams, ServerMsg, TunnelKind, ALPN_AGENT, ALPN_HTTP, PROTOCOL_VERSION,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use uuid::Uuid;

use crate::inspect::{Capture, Inspector, Store};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Transport {
    /// Try QUIC, then TLS.
    Auto,
    /// QUIC only.
    Quic,
    /// TLS only.
    Tcp,
}

pub struct TunnelOptions {
    pub server: String,
    pub tls_name: String,
    pub token: String,
    pub local_host: String,
    pub local_port: u16,
    pub hostname: Option<String>,
    pub ca_pem: Option<Vec<u8>>,
    pub insecure: bool,
    /// Loopback address for the local request inspector. `None` disables it.
    pub inspect: Option<std::net::SocketAddr>,
    pub transport: Transport,
    pub kind: TunnelKind,
    /// Public port to request for a TCP tunnel. `None` lets the server choose.
    pub remote_port: Option<u16>,
    /// Visitor addresses allowed to open this endpoint. Empty allows all.
    pub allow_ips: Vec<String>,
    /// HTTP basic credentials. Checked here, so the password is not sent to the server.
    pub basic_auth: Vec<(String, String)>,
    pub shutdown: CancellationToken,
}

pub struct Tunnel {
    pub public_url: String,
    pub hostname: String,
    pub inspect_url: Option<String>,
    task: Option<JoinHandle<anyhow::Result<()>>>,
}

impl Tunnel {
    pub async fn until_closed(mut self) -> anyhow::Result<()> {
        let task = self.task.take().context("tunnel task missing")?;
        match task.await {
            Ok(result) => result,
            Err(err) if err.is_cancelled() => Ok(()),
            Err(err) => Err(anyhow::anyhow!("tunnel task stopped: {err}")),
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub async fn open_tunnel(opts: TunnelOptions) -> anyhow::Result<Tunnel> {
    let inspector = match opts.inspect {
        Some(addr) => Some(Inspector::bind(addr).await?),
        None => None,
    };
    let inspect_url = inspector.as_ref().map(|inspector| inspector.url.clone());
    let captures = inspector.as_ref().map(|inspector| inspector.store_handle());
    let connected = connect_session(&opts).await?;
    let mut control = connected
        .link
        .open_stream()
        .await
        .context("failed to open the control stream")?;
    write_msg(
        &mut control,
        &ClientMsg::Hello {
            version: PROTOCOL_VERSION,
            token: opts.token.clone(),
            agent_id: Uuid::new_v4().to_string(),
        },
    )
    .await?;
    match read_msg::<_, ServerMsg>(&mut control).await? {
        ServerMsg::HelloOk { .. } => {}
        ServerMsg::HelloErr { message } => bail!("{message}"),
        other => bail!("unexpected server message: {other:?}"),
    }

    let tunnel_id = Uuid::new_v4().to_string();
    let request_id = Uuid::new_v4().to_string();
    let targets = Arc::new(Mutex::new(HashMap::from([(
        tunnel_id.clone(),
        (opts.local_host.clone(), opts.local_port),
    )])));
    write_msg(
        &mut control,
        &ClientMsg::Bind {
            request_id: request_id.clone(),
            tunnel_id,
            hostname: opts.hostname.clone(),
            local_host: opts.local_host.clone(),
            local_port: opts.local_port,
            kind: opts.kind,
            remote_port: opts.remote_port,
            allow_ips: opts.allow_ips.clone(),
        },
    )
    .await?;
    let (public_url, hostname) = match read_msg::<_, ServerMsg>(&mut control).await? {
        ServerMsg::BindOk {
            public_url,
            hostname,
            ..
        } => (public_url, hostname),
        ServerMsg::BindErr { message, .. } => bail!("{message}"),
        other => bail!("unexpected server message: {other:?}"),
    };

    let shutdown = opts.shutdown.clone();
    let basic_auth = opts.basic_auth.clone();
    let link = connected.link;
    let mut incoming = connected.incoming;
    let driver = connected.driver;
    let task = tokio::spawn(async move {
        let _inspector = inspector;
        let _link = link;
        let _control = control;
        let mut joins = JoinSet::new();
        let result = loop {
            tokio::select! {
                _ = shutdown.cancelled() => break Ok(()),
                next = incoming.recv() => {
                    match next {
                        Some(stream) => {
                            let targets = targets.clone();
                            let captures = captures.clone();
                            let basic_auth = basic_auth.clone();
                            joins.spawn(async move {
                                if let Err(err) =
                                    proxy_stream(stream, targets, captures, basic_auth).await
                                {
                                    debug!(%err, "tunnel stream ended");
                                }
                            });
                        }
                        None => break Err(anyhow::anyhow!("session closed")),
                    }
                }
            }
        };
        joins.abort_all();
        if let Some(driver) = driver {
            driver.abort();
        }
        result
    });
    Ok(Tunnel {
        public_url,
        hostname,
        inspect_url,
        task: Some(task),
    })
}

async fn proxy_stream(
    mut stream: echom_proto::LinkStream,
    targets: Arc<Mutex<HashMap<String, (String, u16)>>>,
    captures: Option<Store>,
    basic_auth: Vec<(String, String)>,
) -> anyhow::Result<()> {
    let tunnel_id = read_preamble(&mut stream).await?;
    let target = targets
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .get(&tunnel_id)
        .cloned();
    let Some((host, port)) = target else {
        write_ack(&mut stream, false).await?;
        return Ok(());
    };
    if basic_auth.is_empty() {
        return dial_and_splice(&mut stream, &host, port, captures, None).await;
    }
    // The server copies visitor bytes only after the ack, so the password check
    // happens on this side and the expected password never leaves the process.
    write_ack(&mut stream, true).await?;
    let head = read_http_head(&mut stream).await?;
    if !basic_allows(&head, &basic_auth) {
        let response = http_response(401, "Unauthorized", "unauthorized\n", true);
        let _ = stream.write_all(response.as_bytes()).await;
        if let Some(store) = captures {
            let mut capture = Capture::new(store);
            capture.observe_visitor(&head);
            capture.observe_local(response.as_bytes());
            capture.finish();
        }
        let _ = stream.shutdown().await;
        return Ok(());
    }
    dial_and_splice(&mut stream, &host, port, captures, Some(head)).await
}

async fn dial_and_splice(
    stream: &mut echom_proto::LinkStream,
    host: &str,
    port: u16,
    captures: Option<Store>,
    head: Option<Vec<u8>>,
) -> anyhow::Result<()> {
    match TcpStream::connect((host, port)).await {
        Ok(mut local) => {
            let _ = tune_tcp(&local);
            if head.is_none() {
                write_ack(stream, true).await?;
            }
            let mut capture = captures.map(Capture::new);
            if let Some(head) = &head {
                if local.write_all(head).await.is_err() {
                    return Ok(());
                }
                if let Some(capture) = capture.as_mut() {
                    capture.observe_visitor(head);
                }
            }
            let _ = splice(stream, &mut local, capture).await;
            Ok(())
        }
        Err(_) => {
            if head.is_none() {
                write_ack(stream, false).await?;
            } else {
                let response = http_response(502, "Bad Gateway", "upstream unavailable\n", false);
                let _ = stream.write_all(response.as_bytes()).await;
            }
            Ok(())
        }
    }
}

const HEADER_CAP: usize = 16 * 1024;

async fn read_http_head(stream: &mut echom_proto::LinkStream) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        if buf.windows(4).any(|window| window == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() >= HEADER_CAP {
            return Ok(buf);
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(buf);
        }
        let room = HEADER_CAP - buf.len();
        buf.extend_from_slice(&tmp[..n.min(room)]);
    }
}

fn basic_allows(head: &[u8], creds: &[(String, String)]) -> bool {
    if !head.windows(4).any(|window| window == b"\r\n\r\n") {
        return false;
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = request.parse(head) else {
        return false;
    };
    let Some(value) = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("authorization"))
        .map(|header| header.value)
    else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(value) else {
        return false;
    };
    let mut parts = text.split_whitespace();
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(token) else {
        return false;
    };
    let Some(split) = decoded.iter().position(|byte| *byte == b':') else {
        return false;
    };
    let user = &decoded[..split];
    let password = &decoded[split + 1..];
    creds.iter().any(|(want_user, want_password)| {
        ct_eq(want_user.as_bytes(), user) && ct_eq(want_password.as_bytes(), password)
    })
}

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in left.iter().zip(right) {
        diff |= left ^ right;
    }
    diff == 0
}

fn http_response(status: u16, reason: &str, body: &str, authenticate: bool) -> String {
    let challenge = if authenticate {
        "WWW-Authenticate: Basic realm=\"echom\"\r\n"
    } else {
        ""
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nServer: echom\r\n{challenge}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn splice(
    visitor: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin),
    local: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin),
    mut capture: Option<Capture>,
) -> anyhow::Result<()> {
    let mut visitor_buf = [0u8; 8192];
    let mut local_buf = [0u8; 8192];
    let mut visitor_open = true;
    let mut local_open = true;
    while visitor_open || local_open {
        tokio::select! {
            result = visitor.read(&mut visitor_buf), if visitor_open => {
                match result {
                    Ok(0) | Err(_) => {
                        visitor_open = false;
                        let _ = local.shutdown().await;
                    }
                    Ok(n) => {
                        if local.write_all(&visitor_buf[..n]).await.is_err() {
                            break;
                        }
                        if let Some(capture) = capture.as_mut() {
                            capture.observe_visitor(&visitor_buf[..n]);
                        }
                    }
                }
            }
            result = local.read(&mut local_buf), if local_open => {
                match result {
                    Ok(0) | Err(_) => {
                        local_open = false;
                        let _ = visitor.shutdown().await;
                    }
                    Ok(n) => {
                        if visitor.write_all(&local_buf[..n]).await.is_err() {
                            break;
                        }
                        if let Some(capture) = capture.as_mut() {
                            capture.observe_local(&local_buf[..n]);
                        }
                    }
                }
            }
        }
    }
    if let Some(capture) = capture.take() {
        capture.finish();
    }
    Ok(())
}

struct Connected {
    link: Link,
    incoming: PeerStreams,
    driver: Option<JoinHandle<()>>,
}

async fn connect_session(opts: &TunnelOptions) -> anyhow::Result<Connected> {
    if opts.transport == Transport::Tcp {
        return connect_tcp(opts).await;
    }
    let limit = if opts.transport == Transport::Quic {
        Duration::from_secs(10)
    } else {
        Duration::from_millis(700)
    };
    match timeout(limit, connect_quic(opts)).await {
        Ok(Ok(connected)) => Ok(connected),
        Ok(Err(err)) if opts.transport == Transport::Auto => {
            debug!(%err, "quic failed, using tls");
            connect_tcp(opts).await
        }
        Ok(Err(err)) => Err(err),
        Err(_) if opts.transport == Transport::Auto => {
            debug!("quic timed out, using tls");
            connect_tcp(opts).await
        }
        Err(_) => bail!("timed out connecting with quic"),
    }
}

async fn connect_quic(opts: &TunnelOptions) -> anyhow::Result<Connected> {
    let server = tokio::net::lookup_host(&opts.server)
        .await
        .with_context(|| format!("failed to resolve {}", opts.server))?
        .next()
        .with_context(|| format!("no address for {}", opts.server))?;
    let crypto = rustls_config(ALPN_AGENT, opts.ca_pem.as_deref(), opts.insecure, true)?;
    let session = connect_agent(server, &opts.tls_name, (*crypto).clone())
        .await
        .context("quic handshake failed")?;
    Ok(Connected {
        link: session.link,
        incoming: session.incoming,
        driver: None,
    })
}

async fn connect_tcp(opts: &TunnelOptions) -> anyhow::Result<Connected> {
    let config = rustls_config(ALPN_AGENT, opts.ca_pem.as_deref(), opts.insecure, false)?;
    let tcp = TcpStream::connect(&opts.server)
        .await
        .with_context(|| format!("failed to connect to {}", opts.server))?;
    tune_tcp(&tcp)?;
    let name = ServerName::try_from(opts.tls_name.clone())
        .map_err(|_| anyhow::anyhow!("invalid tls name {}", opts.tls_name))?;
    let tls = TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .context("TLS handshake with the echom server failed")?;
    let parts = Mux::start(tls.compat(), Mode::Client);
    Ok(Connected {
        link: Link::tcp(parts.mux),
        incoming: PeerStreams::tcp(parts.incoming),
        driver: Some(parts.driver),
    })
}

pub fn rustls_config(
    alpn: &[u8],
    ca_pem: Option<&[u8]>,
    insecure: bool,
    tls13_only: bool,
) -> anyhow::Result<Arc<ClientConfig>> {
    let provider = ring_provider();
    let versions = ClientConfig::builder_with_provider(provider);
    let builder = if tls13_only {
        versions
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("TLS provider does not support TLS 1.3")?
    } else {
        versions
            .with_safe_default_protocol_versions()
            .context("TLS provider does not support the default protocol versions")?
    };
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = ca_pem {
            let mut cursor = Cursor::new(pem);
            for cert in rustls_pemfile::certs(&mut cursor) {
                roots.add(cert.context("invalid CA certificate")?)?;
            }
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // ring has no post-quantum key exchange. It keeps the client build free of aws-lc.
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Public HTTP client helper so tests speak HTTP/1.1 with the same trust store.
pub async fn connect_http(
    server: &str,
    tls_name: &str,
    ca_pem: Option<&[u8]>,
    insecure: bool,
) -> anyhow::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let config = rustls_config(ALPN_HTTP, ca_pem, insecure, false)?;
    let tcp = TcpStream::connect(server).await?;
    tune_tcp(&tcp)?;
    let name = ServerName::try_from(tls_name.to_string())
        .map_err(|_| anyhow::anyhow!("invalid tls name {tls_name}"))?;
    Ok(TlsConnector::from(config).connect(name, tcp).await?)
}

#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
