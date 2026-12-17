//! One process is the server. This process is the agent and the visitors.
//!
//! `echom-measure` prints idle RSS, the p99 of small requests, and the p99 of
//! those requests while a download is in progress. `echom-measure serve` is
//! the child and is not a public command.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::Context;
use echom_cli::{connect_http, open_tunnel, Transport, TunnelKind, TunnelOptions};
use echom_server::cert::write_dev_cert;
use echom_server::config::sqlite_url;
use echom_server::serve::start;
use echom_server::store::Store;
use echom_server::Config;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command as TokioCommand;
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("serve") {
        return serve().await;
    }
    measure().await
}

async fn serve() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let certs = write_dev_cert("echom.test", &dir.path().join("certs"))?;
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse()?,
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: true,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await?;
    store.migrate().await?;
    store.create_user("measure", true).await?;
    let token = store.create_token("measure", "bench").await?;
    drop(store);
    let server = start(config).await?;
    println!("{} {} {token}", server.local_addr, certs.ca_pem.display());
    let mut stdin = tokio::io::stdin();
    let mut buf = [0u8; 16];
    loop {
        if stdin.read(&mut buf).await? == 0 {
            break;
        }
    }
    server.shutdown().await?;
    Ok(())
}

async fn measure() -> anyhow::Result<()> {
    for transport in [Transport::Tcp, Transport::Quic] {
        let report = sample(transport).await?;
        println!(
            "transport={} idle_rss_kib={} api_p99_ms={:.3} api_p99_during_download_ms={:.3}",
            name(transport),
            report.idle_rss_kib,
            report.api_p99_ms,
            report.during_p99_ms
        );
    }
    Ok(())
}

struct Report {
    idle_rss_kib: u64,
    api_p99_ms: f64,
    during_p99_ms: f64,
}

async fn sample(transport: Transport) -> anyhow::Result<Report> {
    let exe = std::env::current_exe().context("current executable")?;
    let mut child = TokioCommand::new(exe)
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to start the server process")?;
    let stdout = child.stdout.take().context("server stdout")?;
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let line = lines
        .next_line()
        .await?
        .context("server did not print its address")?;
    let mut parts = line.split_whitespace();
    let addr = parts.next().context("server address")?.to_string();
    let ca_path = parts.next().context("ca path")?;
    let token = parts.next().context("token")?.to_string();
    let ca_pem = std::fs::read(ca_path)?;

    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    tokio::spawn(serve_upstream(upstream));
    let shutdown = CancellationToken::new();
    let tunnel = open_tunnel(TunnelOptions {
        server: addr.clone(),
        tls_name: "echom.test".to_string(),
        token,
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: shutdown.clone(),
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let idle_rss_kib = rss_kib(child.id().context("server process id")?).await?;
    let api_p99_ms = p99_ms(&timed_gets(&addr, &tunnel.hostname, &ca_pem, 30).await?);
    let download = tokio::spawn(slow_download(
        addr.clone(),
        tunnel.hostname.clone(),
        ca_pem.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let during_p99_ms = p99_ms(&timed_gets(&addr, &tunnel.hostname, &ca_pem, 30).await?);
    download.abort();
    shutdown.cancel();
    drop(tunnel);
    drop(child.stdin.take());
    let _ = child.wait().await;
    Ok(Report {
        idle_rss_kib,
        api_p99_ms,
        during_p99_ms,
    })
}

async fn serve_upstream(listener: TcpListener) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            break;
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let Ok(n) = socket.read(&mut buf).await else {
                return;
            };
            let request = String::from_utf8_lossy(&buf[..n]);
            if request.contains("GET /blob ") {
                let size = 2 * 1024 * 1024;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
                );
                if socket.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = vec![b'x'; 16 * 1024];
                let mut left = size;
                while left > 0 {
                    let n = left.min(chunk.len());
                    if socket.write_all(&chunk[..n]).await.is_err() {
                        return;
                    }
                    left -= n;
                }
            } else {
                let body = b"ok";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body).await;
            }
        });
    }
}

async fn timed_gets(
    server: &str,
    hostname: &str,
    ca_pem: &[u8],
    count: usize,
) -> anyhow::Result<Vec<Duration>> {
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let started = Instant::now();
        let mut tls = connect_http(server, hostname, Some(ca_pem), false).await?;
        let request = format!("GET /api HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
        tls.write_all(request.as_bytes()).await?;
        let mut body = Vec::new();
        tls.read_to_end(&mut body).await?;
        if !body.windows(2).any(|window| window == b"ok") {
            anyhow::bail!("api response was {}", String::from_utf8_lossy(&body));
        }
        samples.push(started.elapsed());
    }
    Ok(samples)
}

async fn slow_download(server: String, hostname: String, ca_pem: Vec<u8>) {
    let Ok(mut tls) = connect_http(&server, &hostname, Some(&ca_pem), false).await else {
        return;
    };
    let request = format!("GET /blob HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
    if tls.write_all(request.as_bytes()).await.is_err() {
        return;
    }
    let mut buf = [0u8; 8192];
    loop {
        match tls.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
}

fn p99_ms(samples: &[Duration]) -> f64 {
    let mut samples = samples.to_vec();
    samples.sort();
    let index = samples.len().saturating_sub(1) * 99 / 100;
    samples[index].as_secs_f64() * 1000.0
}

async fn rss_kib(pid: u32) -> anyhow::Result<u64> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .context("ps")?;
    let text = String::from_utf8(output.stdout).context("ps output")?;
    text.trim()
        .parse()
        .with_context(|| format!("unexpected rss value {text:?}"))
}

fn name(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "tcp",
        Transport::Quic => "quic",
        Transport::Auto => "auto",
    }
}
