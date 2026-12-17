//! Obtain a certificate from an ACME directory.
//!
//! DNS-01 is used for names that start with `*.`. HTTP-01 is used for every
//! other name on the base certificate, on a separate plain HTTP listener.
//! An exact custom hostname uses TLS-ALPN-01 on the public TLS port. The
//! visitor splice does not read either challenge.

use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};
use x509_parser::prelude::FromDer;

use crate::cert::write_secret;
use crate::config::{AcmeConfig, AcmeDns, Config};

const RENEW_WITHIN: Duration = Duration::from_secs(14 * 24 * 60 * 60);

pub(crate) trait Dns01: Send + Sync {
    fn set_txt(
        &self,
        fqdn: &str,
        value: &str,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
}

impl Dns01 for AcmeDns {
    async fn set_txt(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        let subdomain = self
            .fulldomain
            .split('.')
            .next()
            .context("acme.dns.fulldomain is empty")?;
        let url = format!("{}/update", self.api);
        let body = serde_json::json!({
            "subdomain": subdomain,
            "txt": value,
        })
        .to_string();
        let status = post_json(
            &url,
            &[
                ("X-Api-User", self.username.as_str()),
                ("X-Api-Key", self.password.as_str()),
            ],
            body.as_bytes(),
        )
        .await
        .with_context(|| format!("acme-dns update failed for {fqdn}"))?;
        if !(200..300).contains(&status) {
            bail!("acme-dns update for {fqdn} returned HTTP {status}");
        }
        Ok(())
    }
}

struct NoDns;

impl Dns01 for NoDns {
    async fn set_txt(&self, fqdn: &str, _value: &str) -> anyhow::Result<()> {
        bail!("DNS-01 for {fqdn} needs acme.dns");
    }
}

#[derive(Default)]
pub(crate) struct Http01 {
    values: Mutex<HashMap<String, HashMap<String, String>>>,
    hits: Mutex<Vec<(String, String)>>,
}

pub(crate) struct HttpGuard {
    #[cfg_attr(not(test), allow(dead_code))]
    pub addr: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for HttpGuard {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.task.abort();
    }
}

impl Http01 {
    pub(crate) fn insert(&self, host: &str, token: &str, body: &str) {
        self.values
            .lock()
            .expect("http-01 map")
            .entry(host_name(host))
            .or_default()
            .insert(token.to_string(), body.to_string());
    }

    #[cfg(test)]
    pub(crate) fn hits(&self) -> Vec<(String, String)> {
        self.hits.lock().expect("http-01 hits").clone()
    }

    pub(crate) async fn serve(self: &Arc<Self>, addr: SocketAddr) -> anyhow::Result<HttpGuard> {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to listen for HTTP-01 on {addr}"))?;
        let bound = listener.local_addr()?;
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let challenges = Arc::clone(self);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => return,
                    accepted = listener.accept() => {
                        let Ok((mut socket, _)) = accepted else {
                            continue;
                        };
                        let challenges = Arc::clone(&challenges);
                        tokio::spawn(async move {
                            if let Err(err) = challenges.respond(&mut socket).await {
                                debug!(%err, "http-01 connection ended");
                            }
                        });
                    }
                }
            }
        });
        Ok(HttpGuard {
            addr: bound,
            shutdown,
            task,
        })
    }

    async fn respond(&self, socket: &mut TcpStream) -> anyhow::Result<()> {
        let request = read_http(socket).await?;
        let host = request
            .headers
            .iter()
            .find(|(name, _)| name == "host")
            .map(|(_, value)| host_name(value))
            .unwrap_or_default();
        let path = request.path.split('?').next().unwrap_or("/");
        let token = path
            .strip_prefix("/.well-known/acme-challenge/")
            .unwrap_or("");
        self.hits
            .lock()
            .expect("http-01 hits")
            .push((host.clone(), token.to_string()));
        let body = self
            .values
            .lock()
            .expect("http-01 map")
            .get(&host)
            .and_then(|tokens| tokens.get(token))
            .cloned();
        match body {
            Some(body) if request.method == "GET" => {
                write_http(socket, 200, "OK", "text/plain", &[], body.as_bytes()).await?;
            }
            _ => {
                write_http(socket, 404, "Not Found", "text/plain", &[], b"not found\n").await?;
            }
        }
        Ok(())
    }
}

pub(crate) struct RawHttp {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    #[cfg_attr(not(test), allow(dead_code))]
    pub body: Vec<u8>,
}

pub(crate) async fn read_http(stream: &mut (impl AsyncRead + Unpin)) -> anyhow::Result<RawHttp> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_len = loop {
        if buf.len() > 16 * 1024 {
            bail!("HTTP headers are too large");
        }
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut parsed = httparse::Request::new(&mut headers);
        match parsed.parse(&buf)? {
            httparse::Status::Partial => {}
            httparse::Status::Complete(len) => break len,
        }
        let read = stream.read(&mut tmp).await?;
        if read == 0 {
            bail!("connection closed before the HTTP headers");
        }
        buf.extend_from_slice(&tmp[..read]);
    };
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut parsed = httparse::Request::new(&mut headers);
    parsed
        .parse(&buf)
        .context("failed to parse the HTTP request")?;
    let method = parsed.method.unwrap_or("").to_string();
    let path = parsed.path.unwrap_or("/").to_string();
    let headers = parsed
        .headers
        .iter()
        .map(|header| {
            (
                header.name.to_ascii_lowercase(),
                String::from_utf8_lossy(header.value).into_owned(),
            )
        })
        .collect::<Vec<_>>();
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if length > 256 * 1024 {
        bail!("HTTP body is too large");
    }
    let mut body = buf[header_len..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut tmp).await?;
        if read == 0 {
            bail!("connection closed before the HTTP body");
        }
        body.extend_from_slice(&tmp[..read]);
    }
    body.truncate(length);
    Ok(RawHttp {
        method,
        path,
        headers,
        body,
    })
}

pub(crate) async fn write_http(
    stream: &mut (impl AsyncWrite + Unpin),
    status: u16,
    reason: &str,
    content_type: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> anyhow::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    Ok(())
}

/// Issue or keep the configured certificate. Does nothing when ACME is unset.
pub async fn ensure(config: &Config) -> anyhow::Result<()> {
    let Some(acme) = &config.acme else {
        return Ok(());
    };
    if certificate_is_current(&config.cert_file, &config.key_file) {
        info!("acme certificate is still valid");
        return Ok(());
    }
    if acme.names.is_empty() {
        if !config.cert_file.is_file() {
            bail!("acme.names is required when cert_file is missing");
        }
        info!("acme.names is empty; leaving the certificate on disk");
        return Ok(());
    }
    info!(directory = %acme.directory, names = ?acme.names, "requesting an acme certificate");
    let http = Arc::new(Http01::default());
    let _guard = match acme.http_listen {
        Some(addr) => Some(http.serve(addr).await?),
        None => None,
    };
    let account = config.data_dir.join("acme").join("account.json");
    match &acme.dns {
        Some(dns) => {
            issue(
                acme,
                &acme.names,
                &account,
                dns,
                &http,
                &config.cert_file,
                &config.key_file,
            )
            .await
        }
        None => {
            issue(
                acme,
                &acme.names,
                &account,
                &NoDns,
                &http,
                &config.cert_file,
                &config.key_file,
            )
            .await
        }
    }
}

async fn issue(
    acme: &AcmeConfig,
    names: &[String],
    account_path: &Path,
    dns: &impl Dns01,
    http: &Http01,
    cert_file: &Path,
    key_file: &Path,
) -> anyhow::Result<()> {
    let mut order = open_account(&acme.directory, &acme.contact, account_path)
        .await?
        .new_order(&NewOrder::new(
            &names
                .iter()
                .map(|name| Identifier::Dns(name.clone()))
                .collect::<Vec<_>>(),
        ))
        .await
        .context("acme order was rejected")?;

    {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.context("acme authorization failed")?;
            if authorization.status == AuthorizationStatus::Valid {
                continue;
            }
            let name = authorization.identifier().to_string();
            if name.starts_with("*.") {
                let mut challenge = authorization
                    .challenge(ChallengeType::Dns01)
                    .context(format!("no DNS-01 challenge for {name}"))?;
                let record = txt_name(&name);
                dns.set_txt(&record, &challenge.key_authorization().dns_value())
                    .await?;
                challenge
                    .set_ready()
                    .await
                    .with_context(|| format!("DNS-01 for {name} was rejected"))?;
            } else {
                let mut challenge = authorization
                    .challenge(ChallengeType::Http01)
                    .context(format!("no HTTP-01 challenge for {name}"))?;
                let token = challenge.token.clone();
                let body = challenge.key_authorization().as_str().to_string();
                http.insert(&name, &token, &body);
                challenge
                    .set_ready()
                    .await
                    .with_context(|| format!("HTTP-01 for {name} was rejected"))?;
            }
        }
    }

    save_certificate(&mut order, &acme.directory, cert_file, key_file).await
}

/// Issue one exact hostname with TLS-ALPN-01 on the server's public TLS port.
pub(crate) async fn issue_tls_alpn(
    acme: &AcmeConfig,
    hostname: &str,
    account_path: &Path,
    cert_file: &Path,
    key_file: &Path,
    tls: &impl AcmeTls,
) -> anyhow::Result<()> {
    let mut order = open_account(&acme.directory, &acme.contact, account_path)
        .await?
        .new_order(&NewOrder::new(&[Identifier::Dns(hostname.to_string())]))
        .await
        .context("acme order was rejected")?;

    let _presented = {
        let mut authorizations = order.authorizations();
        let mut presented = None;
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.context("acme authorization failed")?;
            if authorization.status == AuthorizationStatus::Valid {
                continue;
            }
            let name = authorization.identifier().to_string();
            let mut challenge = authorization
                .challenge(ChallengeType::TlsAlpn01)
                .with_context(|| format!("no TLS-ALPN-01 challenge for {name}"))?;
            let digest = challenge.key_authorization().digest();
            tls.present(&name, digest.as_ref())
                .with_context(|| format!("could not present TLS-ALPN-01 for {name}"))?;
            presented = Some(Presented {
                tls,
                host: name.clone(),
            });
            challenge
                .set_ready()
                .await
                .with_context(|| format!("TLS-ALPN-01 for {name} was rejected"))?;
        }
        presented
    };
    save_certificate(&mut order, &acme.directory, cert_file, key_file).await
}

pub(crate) trait AcmeTls: Send + Sync {
    fn present(&self, hostname: &str, digest: &[u8]) -> anyhow::Result<()>;
    fn clear(&self, hostname: &str);
}

impl AcmeTls for crate::tls::CertSet {
    fn present(&self, hostname: &str, digest: &[u8]) -> anyhow::Result<()> {
        self.present_acme_challenge(hostname, digest)
    }

    fn clear(&self, hostname: &str) {
        self.clear_acme_challenge(hostname);
    }
}

struct Presented<'a, T: AcmeTls> {
    tls: &'a T,
    host: String,
}

impl<T: AcmeTls> Drop for Presented<'_, T> {
    fn drop(&mut self) {
        self.tls.clear(&self.host);
    }
}

async fn save_certificate(
    order: &mut instant_acme::Order,
    directory: &str,
    cert_file: &Path,
    key_file: &Path,
) -> anyhow::Result<()> {
    let retries = retry_policy(directory);
    let status = order
        .poll_ready(&retries)
        .await
        .context("acme order did not become ready")?;
    if status != OrderStatus::Ready {
        bail!("acme order is {status:?}");
    }
    let key_pem = order.finalize().await.context("acme finalize failed")?;
    let cert_pem = order
        .poll_certificate(&retries)
        .await
        .context("acme certificate download failed")?;
    if let Some(parent) = cert_file.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if let Some(parent) = key_file.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    write_secret(key_file, key_pem.as_bytes())?;
    tokio::fs::write(cert_file, cert_pem.as_bytes())
        .await
        .with_context(|| format!("failed to write {}", cert_file.display()))?;
    info!(certificate = %cert_file.display(), "wrote the acme certificate");
    Ok(())
}

async fn open_account(
    directory: &str,
    contact: &str,
    account_path: &Path,
) -> anyhow::Result<Account> {
    let builder = if directory.starts_with("https://") {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        Account::builder().context("failed to build the acme http client")?
    } else if directory.starts_with("http://") {
        Account::builder_with_http(Box::new(plain_client()))
    } else {
        bail!("acme directory must start with http:// or https://");
    };
    if account_path.is_file() {
        let text = tokio::fs::read_to_string(account_path)
            .await
            .with_context(|| format!("failed to read {}", account_path.display()))?;
        let credentials: AccountCredentials =
            serde_json::from_str(&text).context("stored acme account is not valid json")?;
        return builder
            .from_credentials(credentials)
            .await
            .context("failed to restore the acme account");
    }
    let (account, credentials) = builder
        .create(
            &NewAccount {
                contact: &[contact],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_string(),
            None,
        )
        .await
        .context("failed to create the acme account")?;
    if let Some(parent) = account_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    write_secret(account_path, &serde_json::to_vec(&credentials)?)?;
    Ok(account)
}

fn plain_client() -> hyper_util::client::legacy::Client<
    hyper_util::client::legacy::connect::HttpConnector,
    instant_acme::BodyWrapper<hyper::body::Bytes>,
> {
    hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build(hyper_util::client::legacy::connect::HttpConnector::new())
}

fn retry_policy(directory: &str) -> RetryPolicy {
    if directory.contains("127.0.0.1") || directory.contains("localhost") {
        RetryPolicy::new()
            .initial_delay(Duration::from_millis(20))
            .timeout(Duration::from_secs(10))
    } else {
        RetryPolicy::new()
            .initial_delay(Duration::from_secs(2))
            .timeout(Duration::from_secs(180))
    }
}

fn txt_name(identifier: &str) -> String {
    let host = identifier.strip_prefix("*.").unwrap_or(identifier);
    format!("_acme-challenge.{host}")
}

fn host_name(value: &str) -> String {
    let trimmed = value.trim();
    let without_port = if let Some(host) = trimmed.strip_prefix('[') {
        host.split(']').next().unwrap_or(host)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    };
    without_port.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn certificate_is_current(cert_file: &Path, key_file: &Path) -> bool {
    if !key_file.is_file() {
        return false;
    }
    let Ok(bytes) = std::fs::read(cert_file) else {
        return false;
    };
    let Ok(certs) = rustls_pemfile::certs(&mut Cursor::new(bytes)).collect::<Result<Vec<_>, _>>()
    else {
        return false;
    };
    let Some(der) = certs.first() else {
        return false;
    };
    let Ok((_, cert)) = x509_parser::certificate::X509Certificate::from_der(der.as_ref()) else {
        return false;
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return false;
    };
    let renew_at = now.as_secs().saturating_add(RENEW_WITHIN.as_secs()) as i64;
    cert.validity().not_after.timestamp() > renew_at
}

async fn post_json(url: &str, headers: &[(&str, &str)], body: &[u8]) -> anyhow::Result<u16> {
    let (status, _) = exchange(url, "POST", headers, body).await?;
    Ok(status)
}

async fn exchange(
    url: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> anyhow::Result<(u16, Vec<u8>)> {
    if let Some(rest) = url.strip_prefix("https://") {
        let (host, path) = split_host_path(rest);
        let server = ServerName::try_from(sni_name(&host).to_string())
            .map_err(|_| anyhow::anyhow!("invalid TLS name for {host}"))?;
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .context("TLS provider does not support the default protocol versions")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(std::sync::Arc::new(config));
        let tcp = TcpStream::connect(socket_addr(&host, 443)).await?;
        let mut tls = connector.connect(server, tcp).await?;
        http_roundtrip(&mut tls, method, &host, &path, headers, body).await
    } else if let Some(rest) = url.strip_prefix("http://") {
        let (host, path) = split_host_path(rest);
        let mut tcp = TcpStream::connect(socket_addr(&host, 80)).await?;
        http_roundtrip(&mut tcp, method, &host, &path, headers, body).await
    } else {
        bail!("unsupported URL {url}");
    }
}

async fn http_roundtrip(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    method: &str,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> anyhow::Result<(u16, Vec<u8>)> {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("Content-Type: application/json\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(body).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .context("acme-dns response had no status")?;
    Ok((status, buf))
}

fn split_host_path(rest: &str) -> (String, String) {
    match rest.split_once('/') {
        Some((host, path)) => (host.to_string(), format!("/{path}")),
        None => (rest.to_string(), "/".to_string()),
    }
}

fn socket_addr(host: &str, default_port: u16) -> String {
    if host.starts_with('[') {
        if host.contains("]:") {
            host.to_string()
        } else {
            format!("{host}:{default_port}")
        }
    } else if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:{default_port}")
    }
}

fn sni_name(host: &str) -> String {
    host.split(':').next().unwrap_or(host).to_string()
}

#[allow(deprecated)]
fn ring_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::ring::default_provider())
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemoryDns {
    txt: Mutex<HashMap<String, Vec<String>>>,
}

#[cfg(test)]
impl MemoryDns {
    pub(crate) fn lookup(&self, name: &str) -> Vec<String> {
        self.txt
            .lock()
            .expect("dns")
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
impl Dns01 for MemoryDns {
    async fn set_txt(&self, fqdn: &str, value: &str) -> anyhow::Result<()> {
        self.txt
            .lock()
            .expect("dns")
            .entry(fqdn.to_ascii_lowercase())
            .or_default()
            .push(value.to_string());
        Ok(())
    }
}

#[cfg(test)]
#[path = "testca.rs"]
mod testca;
