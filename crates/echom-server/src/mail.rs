//! Outbound SMTP for account email.
//!
//! The password stays in the database so the process can send mail. It is not
//! written to the log. A public tunnel never calls this.

use std::sync::Arc;

use anyhow::{bail, Context};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::accounts::SmtpSettings;

/// Open the configured server and finish the greeting, including STARTTLS and AUTH.
pub async fn probe(settings: &SmtpSettings) -> anyhow::Result<()> {
    let mut io = handshake(settings).await?;
    let _ = write_line(&mut io, "QUIT").await;
    Ok(())
}

pub async fn send(
    settings: &SmtpSettings,
    to: &str,
    subject: &str,
    body: &str,
) -> anyhow::Result<()> {
    if to.bytes().any(|byte| byte.is_ascii_whitespace()) || subject.contains(['\r', '\n']) {
        bail!("email header is invalid");
    }
    if settings.from.bytes().any(|byte| byte.is_ascii_whitespace()) {
        bail!("smtp from is invalid");
    }
    let mut io = handshake(settings).await?;
    write_line(&mut io, &format!("MAIL FROM:<{}>", settings.from)).await?;
    read_code(&mut io, 250).await?;
    write_line(&mut io, &format!("RCPT TO:<{to}>")).await?;
    read_code(&mut io, 250).await?;
    write_line(&mut io, "DATA").await?;
    read_code(&mut io, 354).await?;
    let message = format!(
        "From: {}\r\nTo: {to}\r\nSubject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n.\r\n",
        settings.from
    );
    io.write_all(message.as_bytes()).await?;
    io.flush().await?;
    read_code(&mut io, 250).await?;
    let _ = write_line(&mut io, "QUIT").await;
    Ok(())
}

async fn handshake(settings: &SmtpSettings) -> anyhow::Result<SmtpIo> {
    let stream = TcpStream::connect((settings.host.as_str(), settings.port))
        .await
        .with_context(|| format!("failed to connect to smtp {}", settings.host))?;
    let mut io = SmtpIo::Plain(BufReader::new(stream));
    read_code(&mut io, 220).await?;
    write_line(&mut io, &format!("EHLO {}", ehlo_name())).await?;
    read_ehlo(&mut io).await?;
    if settings.tls == "starttls" {
        if settings.host.parse::<std::net::IpAddr>().is_ok() {
            bail!("starttls needs a hostname, not an ip address");
        }
        write_line(&mut io, "STARTTLS").await?;
        read_code(&mut io, 220).await?;
        let plain = match io {
            SmtpIo::Plain(reader) => reader.into_inner(),
            SmtpIo::Tls(_) => bail!("smtp is already encrypted"),
        };
        let name = ServerName::try_from(settings.host.clone())
            .map_err(|_| anyhow::anyhow!("invalid smtp hostname"))?;
        let tls = TlsConnector::from(client_config())
            .connect(name, plain)
            .await?;
        io = SmtpIo::Tls(Box::new(BufReader::new(tls)));
        write_line(&mut io, &format!("EHLO {}", ehlo_name())).await?;
        read_ehlo(&mut io).await?;
    }
    if !settings.username.is_empty() {
        let raw = format!("\0{}\0{}", settings.username, settings.password);
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
        write_line(&mut io, &format!("AUTH PLAIN {encoded}")).await?;
        read_code(&mut io, 235).await?;
    }
    Ok(io)
}

enum SmtpIo {
    Plain(BufReader<TcpStream>),
    Tls(Box<BufReader<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl SmtpIo {
    async fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(io) => io.write_all(bytes).await,
            Self::Tls(io) => io.write_all(bytes).await,
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(io) => io.flush().await,
            Self::Tls(io) => io.flush().await,
        }
    }

    async fn read_line(&mut self, buf: &mut String) -> std::io::Result<usize> {
        match self {
            Self::Plain(io) => io.read_line(buf).await,
            Self::Tls(io) => io.read_line(buf).await,
        }
    }
}

async fn write_line(io: &mut SmtpIo, line: &str) -> anyhow::Result<()> {
    io.write_all(line.as_bytes()).await?;
    io.write_all(b"\r\n").await?;
    io.flush().await?;
    Ok(())
}

async fn read_code(io: &mut SmtpIo, expected: u16) -> anyhow::Result<()> {
    let line = read_reply(io).await?;
    let code: u16 = line.get(..3).unwrap_or("").parse().unwrap_or(0);
    if code != expected {
        bail!("smtp refused the message ({code})");
    }
    Ok(())
}

async fn read_ehlo(io: &mut SmtpIo) -> anyhow::Result<()> {
    loop {
        let line = read_reply(io).await?;
        let code: u16 = line.get(..3).unwrap_or("").parse().unwrap_or(0);
        if code != 250 {
            bail!("smtp refused the greeting");
        }
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(());
        }
    }
}

async fn read_reply(io: &mut SmtpIo) -> anyhow::Result<String> {
    let mut line = String::new();
    let n = io.read_line(&mut line).await?;
    if n == 0 {
        bail!("smtp closed the connection");
    }
    Ok(line.trim().to_string())
}

fn ehlo_name() -> String {
    "echom".to_string()
}

fn client_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(
        ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls provider")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
