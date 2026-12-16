use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use echom_cli::{open_tunnel, ClientConfig, ConfigOverrides, TunnelOptions};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    name = "echom",
    version,
    about = "Expose a local port through an echom server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Forward a local HTTP port to a public HTTPS url.
    Http(HttpArgs),
}

#[derive(Parser)]
struct HttpArgs {
    /// Local TCP port to forward.
    port: u16,
    /// Local address to dial. Defaults to 127.0.0.1.
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    /// Hostname to request. Omit it for a random subdomain.
    #[arg(long)]
    domain: Option<String>,
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    token: Option<String>,
    /// DNS name checked against the server certificate. Required when --server is an IP.
    #[arg(long)]
    tls_name: Option<String>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    ca_file: Option<PathBuf>,
    /// Skip certificate verification. Use a CA file instead when you can.
    #[arg(long)]
    insecure: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "echom_cli=info".into()),
        )
        .init();
    let Command::Http(args) = Cli::parse().command;
    let config = ClientConfig::load(ConfigOverrides {
        path: args.config,
        server: args.server,
        token: args.token,
        tls_name: args.tls_name,
        insecure: args.insecure,
        ca_file: args.ca_file,
    })?;
    let shutdown = CancellationToken::new();
    let cancel = shutdown.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel.cancel();
        }
    });
    let tunnel = open_tunnel(TunnelOptions {
        server: config.server,
        tls_name: config.tls_name,
        token: config.token,
        local_host: args.host.clone(),
        local_port: args.port,
        hostname: args.domain,
        ca_pem: config.ca_pem,
        insecure: config.insecure,
        shutdown,
    })
    .await?;
    println!(
        "https forwarding {} -> http://{}:{}",
        tunnel.public_url, args.host, args.port
    );
    tunnel.until_closed().await.context("tunnel closed")
}
