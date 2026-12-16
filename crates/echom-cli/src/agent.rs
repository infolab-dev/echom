use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context};
use echom_proto::{
    read_msg, read_preamble, tune_tcp, write_ack, write_msg, ClientMsg, Mode, MuxStream, ServerMsg,
    ALPN_AGENT, ALPN_HTTP, PROTOCOL_VERSION,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsConnector;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::sync::CancellationToken;
use tracing::debug;
use uuid::Uuid;

pub struct TunnelOptions {
    pub server: String,
    pub tls_name: String,
    pub token: String,
    pub local_host: String,
    pub local_port: u16,
    pub hostname: Option<String>,
    pub ca_pem: Option<Vec<u8>>,
    pub insecure: bool,
    pub shutdown: CancellationToken,
}

pub struct Tunnel {
    pub public_url: String,
    pub hostname: String,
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
    let config = rustls_config(ALPN_AGENT, opts.ca_pem.as_deref(), opts.insecure)?;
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

    let parts = echom_proto::Mux::start(tls.compat(), Mode::Client);
    let mut control = parts
        .mux
        .open_stream()
        .await
        .context("failed to open the control stream")?
        .compat();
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
    let mut incoming = parts.incoming;
    let driver = parts.driver;
    let task = tokio::spawn(async move {
        let _control = control;
        let mut joins = JoinSet::new();
        let result = loop {
            tokio::select! {
                _ = shutdown.cancelled() => break Ok(()),
                next = incoming.recv() => {
                    match next {
                        Some(stream) => {
                            let targets = targets.clone();
                            joins.spawn(async move {
                                if let Err(err) = proxy_stream(stream, targets).await {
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
        driver.abort();
        result
    });
    Ok(Tunnel {
        public_url,
        hostname,
        task: Some(task),
    })
}

async fn proxy_stream(
    stream: MuxStream,
    targets: Arc<Mutex<HashMap<String, (String, u16)>>>,
) -> anyhow::Result<()> {
    let mut stream = stream.compat();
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
    match TcpStream::connect((host.as_str(), port)).await {
        Ok(mut local) => {
            let _ = tune_tcp(&local);
            write_ack(&mut stream, true).await?;
            let _ = copy_bidirectional(&mut stream, &mut local).await;
            Ok(())
        }
        Err(_) => {
            write_ack(&mut stream, false).await?;
            Ok(())
        }
    }
}

pub fn rustls_config(
    alpn: &[u8],
    ca_pem: Option<&[u8]>,
    insecure: bool,
) -> anyhow::Result<Arc<ClientConfig>> {
    let provider = ring_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("TLS provider does not support the default protocol versions")?;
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
    let config = rustls_config(ALPN_HTTP, ca_pem, insecure)?;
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
