use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use echom_cli::{open_tunnel, ClientConfig, ConfigOverrides, Transport, TunnelOptions};
use echom_proto::{parse_allow, TunnelKind};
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
    /// Forward a local TCP port to a public TCP port.
    Tcp(TcpArgs),
}

#[derive(Parser)]
struct HttpArgs {
    /// Local TCP port to forward.
    port: u16,
    #[command(flatten)]
    common: CommonArgs,
    /// Hostname to request. `*.example.com` is one endpoint for that zone when a wildcard certificate is loaded. Omit it for a random subdomain.
    #[arg(long)]
    domain: Option<String>,
    /// Loopback address of the request inspector.
    #[arg(long, default_value = "127.0.0.1:4040")]
    inspect: SocketAddr,
    /// Do not capture requests.
    #[arg(long)]
    no_inspect: bool,
    /// Require HTTP basic auth. Repeat for more than one `user:password`.
    #[arg(long = "basic-auth")]
    basic_auth: Vec<String>,
    /// Visitor address or CIDR allowed to open the endpoint. Repeat to allow more.
    #[arg(long = "allow-ip")]
    allow_ip: Vec<String>,
}

#[derive(Parser)]
struct TcpArgs {
    /// Local TCP port to forward.
    port: u16,
    #[command(flatten)]
    common: CommonArgs,
    /// Public port to request. Omit it and the server picks one from `tcp_ports`.
    #[arg(long)]
    remote_port: Option<u16>,
    /// Visitor address or CIDR allowed to open the endpoint. Repeat to allow more.
    #[arg(long = "allow-ip")]
    allow_ip: Vec<String>,
}

#[derive(Parser)]
struct CommonArgs {
    /// Local address to dial. Defaults to 127.0.0.1.
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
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
    /// How the agent reaches the server. `auto` tries QUIC, then TLS.
    #[arg(long, value_enum, default_value = "auto")]
    transport: Transport,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "echom_cli=info".into()),
        )
        .init();
    let cli = Cli::parse();
    match cli.command {
        Command::Http(args) => {
            let basic_auth = args
                .basic_auth
                .iter()
                .map(|value| parse_basic(value))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let allow_ips = parse_allow_ips(&args.allow_ip)?;
            let config = load_config(&args.common)?;
            let shutdown = listen_for_ctrl_c();
            let tunnel = open_tunnel(TunnelOptions {
                server: config.server,
                tls_name: config.tls_name,
                token: config.token,
                local_host: args.common.host.clone(),
                local_port: args.port,
                hostname: args.domain,
                ca_pem: config.ca_pem,
                insecure: config.insecure,
                inspect: if args.no_inspect {
                    None
                } else {
                    Some(args.inspect)
                },
                transport: args.common.transport,
                kind: TunnelKind::Http,
                remote_port: None,
                allow_ips,
                basic_auth,
                shutdown,
            })
            .await?;
            println!(
                "https forwarding {} -> http://{}:{}",
                tunnel.public_url, args.common.host, args.port
            );
            if let Some(url) = &tunnel.inspect_url {
                println!("inspector {url}");
            }
            tunnel.until_closed().await.context("tunnel closed")
        }
        Command::Tcp(args) => {
            let allow_ips = parse_allow_ips(&args.allow_ip)?;
            let config = load_config(&args.common)?;
            let shutdown = listen_for_ctrl_c();
            let tunnel = open_tunnel(TunnelOptions {
                server: config.server,
                tls_name: config.tls_name,
                token: config.token,
                local_host: args.common.host.clone(),
                local_port: args.port,
                hostname: None,
                ca_pem: config.ca_pem,
                insecure: config.insecure,
                inspect: None,
                transport: args.common.transport,
                kind: TunnelKind::Tcp,
                remote_port: args.remote_port,
                allow_ips,
                basic_auth: Vec::new(),
                shutdown,
            })
            .await?;
            println!(
                "tcp forwarding {} -> {}:{}",
                tunnel.public_url, args.common.host, args.port
            );
            tunnel.until_closed().await.context("tunnel closed")
        }
    }
}

fn load_config(args: &CommonArgs) -> anyhow::Result<ClientConfig> {
    ClientConfig::load(ConfigOverrides {
        path: args.config.clone(),
        server: args.server.clone(),
        token: args.token.clone(),
        tls_name: args.tls_name.clone(),
        insecure: args.insecure,
        ca_file: args.ca_file.clone(),
    })
}

fn listen_for_ctrl_c() -> CancellationToken {
    let shutdown = CancellationToken::new();
    let cancel = shutdown.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel.cancel();
        }
    });
    shutdown
}

fn parse_basic(value: &str) -> anyhow::Result<(String, String)> {
    let (user, password) = value
        .split_once(':')
        .context("basic auth must be user:password")?;
    if user.is_empty() {
        bail!("basic auth user is empty");
    }
    Ok((user.to_string(), password.to_string()))
}

fn parse_allow_ips(values: &[String]) -> anyhow::Result<Vec<String>> {
    for value in values {
        if parse_allow(value).is_err() {
            bail!("invalid allow ip {value}");
        }
    }
    Ok(values.to_vec())
}
