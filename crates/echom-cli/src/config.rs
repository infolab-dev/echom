use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::Deserialize;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub server: String,
    pub tls_name: String,
    pub token: String,
    pub insecure: bool,
    pub ca_pem: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
struct FileConfig {
    server: String,
    token: String,
    #[serde(default)]
    tls_name: Option<String>,
    #[serde(default)]
    insecure: bool,
    #[serde(default)]
    ca_file: Option<String>,
}

pub struct ConfigOverrides {
    pub path: Option<PathBuf>,
    pub server: Option<String>,
    pub token: Option<String>,
    pub tls_name: Option<String>,
    pub insecure: bool,
    pub ca_file: Option<PathBuf>,
}

impl ClientConfig {
    pub fn load(overrides: ConfigOverrides) -> anyhow::Result<Self> {
        let path = overrides
            .path
            .clone()
            .or_else(|| default_config_path().filter(|candidate| candidate.is_file()));
        let file = path.as_ref().map(|path| read_file(path)).transpose()?;
        let server = overrides
            .server
            .clone()
            .or_else(|| file.as_ref().map(|file| file.server.clone()))
            .context("set --server or server in the config file")?;
        let server = normalize_server_addr(&server);
        let token = overrides
            .token
            .or_else(|| file.as_ref().map(|file| file.token.clone()))
            .context("set --token or token in the config file")?;
        let tls_name = overrides
            .tls_name
            .or_else(|| file.as_ref().and_then(|file| file.tls_name.clone()))
            .or_else(|| default_tls_name(&server))
            .context("set --tls-name when server is an IP address")?;
        let insecure = overrides.insecure || file.as_ref().is_some_and(|file| file.insecure);
        let ca_pem = if let Some(path) = &overrides.ca_file {
            Some(fs::read(path).with_context(|| format!("failed to read {}", path.display()))?)
        } else if let (Some(config_path), Some(ca_file)) = (
            path.as_ref(),
            file.as_ref().and_then(|file| file.ca_file.as_deref()),
        ) {
            let ca_path = resolve(config_path.parent().unwrap_or(Path::new(".")), ca_file);
            Some(
                fs::read(&ca_path)
                    .with_context(|| format!("failed to read {}", ca_path.display()))?,
            )
        } else {
            None
        };
        Ok(Self {
            server,
            tls_name,
            token,
            insecure,
            ca_pem,
        })
    }
}

fn read_file(path: &Path) -> anyhow::Result<FileConfig> {
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    toml::from_str(&text).context("invalid client config")
}

pub fn normalize_server_addr(input: &str) -> String {
    if input.parse::<SocketAddr>().is_ok() {
        return input.to_string();
    }
    if let Some((host, port)) = input.rsplit_once(':') {
        if !host.is_empty() && port.parse::<u16>().is_ok() {
            return input.to_string();
        }
    }
    format!("{input}:443")
}

pub fn default_tls_name(server: &str) -> Option<String> {
    let host = server
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(server);
    let host = host.trim_matches(['[', ']']);
    if host.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(host.to_string())
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".config/echom/config.toml"))
}

fn resolve(base: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_the_default_port_and_keeps_an_ip() {
        assert_eq!(normalize_server_addr("echom.sh"), "echom.sh:443");
        assert_eq!(normalize_server_addr("127.0.0.1:8443"), "127.0.0.1:8443");
        assert_eq!(
            default_tls_name("echom.sh:443").as_deref(),
            Some("echom.sh")
        );
        assert!(default_tls_name("127.0.0.1:8443").is_none());
    }
}
