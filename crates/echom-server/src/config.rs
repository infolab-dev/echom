use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use serde::Deserialize;

use crate::access::require_base_domain;

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub base_domain: String,
    pub data_dir: PathBuf,
    pub database_url: String,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub grace: Duration,
}

#[derive(Debug, Deserialize)]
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
        Ok(Self {
            listen,
            base_domain,
            data_dir,
            database_url,
            cert_file,
            key_file,
            grace: Duration::from_secs(file.grace_secs.unwrap_or(20)),
        })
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

pub fn sqlite_url(path: &Path) -> String {
    format!("sqlite://{}", path.display())
}

fn resolve(base: &Path, value: &str) -> PathBuf {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        path
    } else {
        base.join(path)
    }
}
