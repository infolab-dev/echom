use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use serde::Deserialize;

use crate::access::{parse_grant_pattern, require_base_domain};

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub base_domain: String,
    pub data_dir: PathBuf,
    pub database_url: String,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub grace: Duration,
    /// Addresses a custom hostname must resolve to before it can be bound.
    /// Empty skips the check.
    pub public_ips: Vec<IpAddr>,
    /// When set, the base-domain apex serves the admin UI instead of a tunnel.
    pub admin_token: Option<String>,
    /// When set, `serve` obtains `cert_file` from this ACME directory if it is missing or near expiry.
    pub acme: Option<AcmeConfig>,
    /// Listen for agent sessions on UDP at the same address as `listen`.
    pub quic: bool,
    /// Inclusive public port range for `echom tcp`. `None` refuses TCP tunnels.
    pub tcp_ports: Option<(u16, u16)>,
    /// Stable id of this process. Empty until `serve` assigns one when `peers` is set.
    pub node_id: String,
    /// Other echom servers that share the hostname map. Empty runs one process.
    pub peers: Vec<SocketAddr>,
    /// Shared secret for `peers`. Compared as a hash and never logged.
    pub cluster_token: Option<ClusterToken>,
}

/// Secret that [`fmt::Debug`] does not print.
#[derive(Clone)]
pub struct ClusterToken(String);

impl ClusterToken {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ClusterToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// ACME account and the names to put on the certificate.
///
/// A name that starts with `*.` is authorized with DNS-01. Any other name in
/// `names` is authorized with HTTP-01 on `http_listen`. An empty `names` list
/// leaves `cert_file` alone. Exact custom hostnames are authorized with
/// TLS-ALPN-01 when the panel asks for a certificate.
#[derive(Clone)]
pub struct AcmeConfig {
    pub directory: String,
    pub contact: String,
    pub http_listen: Option<SocketAddr>,
    pub names: Vec<String>,
    pub dns: Option<AcmeDns>,
    /// Command run with the hostname before a custom certificate is requested.
    pub prepare: Option<String>,
}

/// acme-dns registration used for DNS-01.
///
/// The API keeps the TXT records. `_acme-challenge` for each DNS name must be a
/// CNAME to `fulldomain`.
#[derive(Clone)]
pub struct AcmeDns {
    pub api: String,
    pub username: String,
    pub password: String,
    pub fulldomain: String,
}

impl fmt::Debug for AcmeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcmeConfig")
            .field("directory", &self.directory)
            .field("contact", &self.contact)
            .field("http_listen", &self.http_listen)
            .field("names", &self.names)
            .field("dns", &self.dns.as_ref().map(|dns| dns.fulldomain.as_str()))
            .field("prepare", &self.prepare)
            .finish()
    }
}

#[derive(Deserialize)]
struct FileConfig {
    listen: String,
    base_domain: String,
    data_dir: String,
    #[serde(default)]
    database_url: Option<String>,
    cert_file: String,
    key_file: String,
    #[serde(default)]
    grace_secs: Option<u64>,
    #[serde(default)]
    public_ips: Vec<String>,
    #[serde(default)]
    admin_token: Option<String>,
    #[serde(default = "default_quic")]
    quic: bool,
    /// Inclusive range, `10000-10020`. Absent refuses `echom tcp`.
    #[serde(default)]
    tcp_ports: Option<String>,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    peers: Vec<String>,
    #[serde(default)]
    cluster_token: Option<String>,
    #[serde(default)]
    acme: Option<FileAcme>,
}

#[derive(Deserialize)]
struct FileAcme {
    directory: String,
    contact: String,
    #[serde(default)]
    http_listen: Option<String>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    dns: Option<FileAcmeDns>,
    #[serde(default)]
    prepare: Option<String>,
}

#[derive(Deserialize)]
struct FileAcmeDns {
    api: String,
    username: String,
    password: String,
    fulldomain: String,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let file: FileConfig = toml::from_str(&text).context("invalid server config")?;
        let base = path
            .parent()
            .context("config path has no parent directory")?
            .to_path_buf();
        let absolute_base = if base.is_absolute() {
            base
        } else {
            std::env::current_dir()?.join(base)
        };

        let listen: SocketAddr = file
            .listen
            .parse()
            .with_context(|| format!("invalid listen address {}", file.listen))?;
        let base_domain = require_base_domain(&file.base_domain).map_err(anyhow::Error::msg)?;
        let data_dir = resolve(&absolute_base, &file.data_dir);
        let cert_file = resolve(&absolute_base, &file.cert_file);
        let key_file = resolve(&absolute_base, &file.key_file);
        let database_url = match file.database_url {
            Some(url) if !url.is_empty() => url,
            _ => sqlite_url(&data_dir.join("echom.db")),
        };
        if !is_supported_database(&database_url) {
            bail!("database_url must start with sqlite: or postgres:// or postgresql://");
        }
        let mut public_ips = Vec::with_capacity(file.public_ips.len());
        for ip in &file.public_ips {
            public_ips.push(
                ip.parse::<IpAddr>()
                    .with_context(|| format!("invalid public_ips entry {ip}"))?,
            );
        }
        let admin_token = file.admin_token.filter(|token| !token.is_empty());
        let mut peers = Vec::with_capacity(file.peers.len());
        for peer in &file.peers {
            peers.push(
                peer.parse::<SocketAddr>()
                    .with_context(|| format!("invalid peers entry {peer}"))?,
            );
        }
        let cluster_token = file
            .cluster_token
            .filter(|token| !token.is_empty())
            .map(ClusterToken::new);
        if !peers.is_empty() && cluster_token.is_none() {
            bail!("cluster_token is required when peers is set");
        }
        let node_id = file.node_id.trim().to_string();
        if !node_id.is_empty() && !valid_node_id(&node_id) {
            bail!("node_id must be 1-64 letters, digits, hyphens, or underscores");
        }
        let acme = match file.acme {
            Some(acme) => Some(parse_acme(acme)?),
            None => None,
        };
        Ok(Self {
            listen,
            base_domain,
            data_dir,
            database_url,
            cert_file,
            key_file,
            grace: Duration::from_secs(file.grace_secs.unwrap_or(20)),
            public_ips,
            admin_token,
            acme,
            quic: file.quic,
            tcp_ports: file.tcp_ports.as_deref().map(parse_tcp_ports).transpose()?,
            node_id,
            peers,
            cluster_token,
        })
    }

    /// Fill `node_id` from `{data_dir}/node-id` when peers are configured.
    pub fn ensure_node_id(&mut self) -> anyhow::Result<()> {
        if self.peers.is_empty() {
            return Ok(());
        }
        if self.node_id.is_empty() {
            let path = self.data_dir.join("node-id");
            if let Ok(text) = fs::read_to_string(&path) {
                let id = text.trim();
                if valid_node_id(id) {
                    self.node_id = id.to_string();
                    return Ok(());
                }
            }
            self.node_id = uuid::Uuid::new_v4().to_string();
            fs::write(&path, &self.node_id)
                .with_context(|| format!("failed to write {}", path.display()))?;
        }
        Ok(())
    }

    pub fn database_kind(&self) -> &'static str {
        database_kind(&self.database_url)
    }
}

pub fn database_kind(url: &str) -> &'static str {
    if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        "postgres"
    } else {
        "sqlite"
    }
}

pub fn is_supported_database(url: &str) -> bool {
    url.starts_with("sqlite:") || url.starts_with("postgres://") || url.starts_with("postgresql://")
}

fn default_quic() -> bool {
    true
}

fn valid_node_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn parse_tcp_ports(value: &str) -> anyhow::Result<(u16, u16)> {
    let (start, end) = value
        .split_once('-')
        .context("tcp_ports must be START-END, for example 10000-10020")?;
    let start: u16 = start
        .trim()
        .parse()
        .context("tcp_ports start is not a port")?;
    let end: u16 = end.trim().parse().context("tcp_ports end is not a port")?;
    if start == 0 || end < start {
        bail!("tcp_ports must be a range of ports from 1 to 65535");
    }
    Ok((start, end))
}

pub fn sqlite_url(path: &Path) -> String {
    format!("sqlite://{}", path.display())
}

fn parse_acme(file: FileAcme) -> anyhow::Result<AcmeConfig> {
    let directory = file.directory.trim().to_string();
    if !(directory.starts_with("https://") || directory.starts_with("http://")) {
        bail!("acme.directory must start with https:// or http://");
    }
    let contact = file.contact.trim().to_string();
    if !contact.starts_with("mailto:") || !contact.contains('@') {
        bail!("acme.contact must be a mailto: address");
    }
    let prepare = file.prepare.and_then(|text| {
        let text = text.trim().to_string();
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    });
    if file.names.is_empty() {
        return Ok(AcmeConfig {
            directory,
            contact,
            http_listen: None,
            names: Vec::new(),
            dns: None,
            prepare,
        });
    }
    let mut names = Vec::with_capacity(file.names.len());
    let mut needs_http = false;
    let mut needs_dns = false;
    for name in &file.names {
        let pattern = parse_grant_pattern(name).map_err(anyhow::Error::msg)?;
        if pattern.starts_with("*.") {
            needs_dns = true;
        } else {
            needs_http = true;
        }
        if !names.contains(&pattern) {
            names.push(pattern);
        }
    }
    let dns = match file.dns {
        Some(dns) => {
            let api = dns.api.trim().trim_end_matches('/').to_string();
            if !api.starts_with("http://") && !api.starts_with("https://") {
                bail!("acme.dns.api must be an http:// or https:// URL");
            }
            if dns.username.is_empty() || dns.password.is_empty() || dns.fulldomain.is_empty() {
                bail!("acme.dns needs username, password, and fulldomain");
            }
            Some(AcmeDns {
                api,
                username: dns.username,
                password: dns.password,
                fulldomain: dns
                    .fulldomain
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
            })
        }
        None if needs_dns => bail!("acme.dns is required when a name starts with *."),
        None => None,
    };
    let http_listen = if needs_http {
        let listen = file.http_listen.as_deref().unwrap_or("0.0.0.0:80");
        Some(
            listen
                .parse()
                .with_context(|| format!("invalid acme.http_listen {listen}"))?,
        )
    } else {
        None
    };
    Ok(AcmeConfig {
        directory,
        contact,
        http_listen,
        names,
        dns,
        prepare,
    })
}

fn resolve(base: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}
