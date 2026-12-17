use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};

use crate::access::normalize_hostname;

pub struct IssuedCerts {
    pub ca_pem: PathBuf,
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
}

/// Write a private CA and a server certificate covering `domain` and `*.domain`.
///
/// The agent trusts `ca.pem`. The server uses `cert.pem` and `key.pem`.
/// Production installs should replace these with a publicly trusted wildcard.
pub fn write_dev_cert(domain: &str, out_dir: &Path) -> anyhow::Result<IssuedCerts> {
    write_dev_cert_with(domain, &[], out_dir)
}

/// Like [`write_dev_cert`], and also puts `extra` names on the leaf.
pub fn write_dev_cert_with(
    domain: &str,
    extra: &[&str],
    out_dir: &Path,
) -> anyhow::Result<IssuedCerts> {
    let domain = normalize_hostname(domain).map_err(anyhow::Error::msg)?;
    if !domain.contains('.') {
        anyhow::bail!("domain needs at least two labels");
    }
    let mut names = vec![domain.clone(), format!("*.{domain}")];
    for name in extra {
        names.push(certificate_name(name)?);
    }
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create {}", out_dir.display()))?;

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, format!("{domain} echom ca"));
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let server_key = KeyPair::generate()?;
    let mut server_params = CertificateParams::new(names)?;
    server_params.is_ca = IsCa::NoCa;
    server_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server_params
        .distinguished_name
        .push(DnType::CommonName, &domain);
    let server_cert = server_params.signed_by(&server_key, &ca_cert, &ca_key)?;

    let ca_pem = out_dir.join("ca.pem");
    let cert_pem = out_dir.join("cert.pem");
    let key_pem = out_dir.join("key.pem");
    fs::write(&ca_pem, ca_cert.pem())?;
    fs::write(&cert_pem, server_cert.pem())?;
    write_secret(&key_pem, server_key.serialize_pem().as_bytes())?;
    Ok(IssuedCerts {
        ca_pem,
        cert_pem,
        key_pem,
    })
}

fn certificate_name(input: &str) -> anyhow::Result<String> {
    let raw = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("*.") {
        let zone = normalize_hostname(rest).map_err(anyhow::Error::msg)?;
        if !zone.contains('.') {
            anyhow::bail!("wildcard needs a domain");
        }
        return Ok(format!("*.{zone}"));
    }
    normalize_hostname(&raw).map_err(anyhow::Error::msg)
}

pub(crate) fn write_secret(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    Ok(())
}
