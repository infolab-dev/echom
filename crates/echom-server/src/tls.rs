use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::Context;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme,
};
use tokio_rustls::TlsAcceptor;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use echom_proto::{ALPN_AGENT, ALPN_HTTP, ALPN_PEER};

const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Default certificate plus exact certificates for custom hostnames.
///
/// The handshake only reads this map. Issuing or loading a certificate happens
/// before a name is bound, not while a visitor is connecting.
#[derive(Clone)]
pub struct CertSet {
    inner: Arc<CertInner>,
}

struct CertInner {
    default: Arc<CertifiedKey>,
    /// DNS names on the default certificate, including a loaded `*.zone`.
    default_names: HashSet<String>,
    custom: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    /// Short-lived TLS-ALPN-01 certificates, served only when the client offers `acme-tls/1`.
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for CertInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertInner")
            .field(
                "custom",
                &self.custom.read().map(|map| map.len()).unwrap_or(0),
            )
            .field(
                "challenges",
                &self.challenges.read().map(|map| map.len()).unwrap_or(0),
            )
            .finish()
    }
}

impl CertSet {
    pub fn open(cert_file: &Path, key_file: &Path) -> anyhow::Result<Self> {
        let default = certified(cert_file, key_file)?;
        let default_names = dns_names(&default);
        Ok(Self {
            inner: Arc::new(CertInner {
                default: Arc::new(default),
                default_names,
                custom: RwLock::new(HashMap::new()),
                challenges: RwLock::new(HashMap::new()),
            }),
        })
    }

    /// True when `name` is a DNS SAN of the default certificate or of a loaded custom one.
    pub fn has_name(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        if self.inner.default_names.contains(&name) {
            return true;
        }
        self.inner
            .custom
            .read()
            .expect("certificate map")
            .contains_key(&name)
    }

    /// Load `dir/<hostname>/cert.pem` and `key.pem` for names issued earlier.
    pub fn load_cached(&self, dir: &Path) -> anyhow::Result<()> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read {}", dir.display()))
            }
        };
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let cert = entry.path().join("cert.pem");
            let key = entry.path().join("key.pem");
            if cert.is_file() && key.is_file() {
                self.insert(&name, &cert, &key)?;
            }
        }
        Ok(())
    }

    pub fn insert(&self, hostname: &str, cert_file: &Path, key_file: &Path) -> anyhow::Result<()> {
        let certified = certified(cert_file, key_file)?;
        let mut names = dns_names(&certified);
        if names.is_empty() {
            names.insert(hostname.to_ascii_lowercase());
        }
        let certified = Arc::new(certified);
        let mut custom = self.inner.custom.write().expect("certificate map");
        for name in names {
            custom.insert(name, certified.clone());
        }
        Ok(())
    }

    /// Offer `digest` (SHA-256 of the key authorization) for a TLS-ALPN-01 handshake.
    pub fn present_acme_challenge(&self, hostname: &str, digest: &[u8]) -> anyhow::Result<()> {
        if digest.len() != 32 {
            anyhow::bail!("acme tls-alpn digest must be 32 bytes");
        }
        let key = acme_challenge_key(hostname, digest)?;
        self.inner
            .challenges
            .write()
            .expect("acme challenges")
            .insert(hostname.to_ascii_lowercase(), Arc::new(key));
        Ok(())
    }

    pub fn clear_acme_challenge(&self, hostname: &str) {
        self.inner
            .challenges
            .write()
            .expect("acme challenges")
            .remove(&hostname.to_ascii_lowercase());
    }

    pub fn acceptor(&self) -> anyhow::Result<TlsAcceptor> {
        let mut config = ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .context("TLS provider does not support the default protocol versions")?
            .with_no_client_auth()
            .with_cert_resolver(self.inner.clone());
        config.alpn_protocols = vec![
            ALPN_AGENT.to_vec(),
            ALPN_PEER.to_vec(),
            ALPN_HTTP.to_vec(),
            ACME_TLS_ALPN.to_vec(),
        ];
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    /// Client that accepts only this process's own leaf certificate.
    ///
    /// Both servers of one deployment present the same `cert_file`. The peer
    /// must sign the handshake with that key. Public roots are not consulted.
    pub fn peer_client_config(&self) -> anyhow::Result<Arc<ClientConfig>> {
        let leaf = self
            .inner
            .default
            .cert
            .first()
            .context("server certificate is empty")?
            .clone();
        let mut config = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .context("TLS provider does not support the default protocol versions")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedLeaf::new(leaf)))
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN_PEER.to_vec()];
        Ok(Arc::new(config))
    }

    /// Certificate resolver for the agent QUIC listener.
    ///
    /// QUIC is TLS 1.3 only, and this listener speaks `echom/1`. Visitors stay
    /// on the TCP acceptor.
    pub fn agent_server_config(&self) -> anyhow::Result<rustls::ServerConfig> {
        let mut config = ServerConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("TLS provider does not support TLS 1.3")?
            .with_no_client_auth()
            .with_cert_resolver(self.inner.clone());
        config.alpn_protocols = vec![ALPN_AGENT.to_vec()];
        Ok(config)
    }
}

impl ResolvesServerCert for CertInner {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Some(name) = client_hello.server_name() else {
            return Some(self.default.clone());
        };
        let name = name.to_ascii_lowercase();
        if client_hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|protocol| protocol == ACME_TLS_ALPN))
        {
            if let Some(cert) = self
                .challenges
                .read()
                .expect("acme challenges")
                .get(&name)
                .cloned()
            {
                return Some(cert);
            }
        }
        let custom = self.custom.read().expect("certificate map");
        if let Some(cert) = custom.get(&name) {
            return Some(cert.clone());
        }
        // One label only: shop.example.com sees *.example.com, not a.b.example.com.
        if let Some(pattern) = crate::access::suffix_pattern(&name) {
            if let Some(cert) = custom.get(&pattern) {
                return Some(cert.clone());
            }
        }
        Some(self.default.clone())
    }
}

fn dns_names(certified: &CertifiedKey) -> HashSet<String> {
    let Some(leaf) = certified.cert.first() else {
        return HashSet::new();
    };
    let Ok((_, cert)) = X509Certificate::from_der(leaf.as_ref()) else {
        return HashSet::new();
    };
    let Ok(Some(ext)) = cert.subject_alternative_name() else {
        return HashSet::new();
    };
    ext.value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some((*dns).to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

fn acme_challenge_key(hostname: &str, digest: &[u8]) -> anyhow::Result<CertifiedKey> {
    let pair = rcgen::KeyPair::generate().context("acme challenge key")?;
    let mut params =
        rcgen::CertificateParams::new(vec![hostname.to_string()]).context("acme challenge name")?;
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest));
    let cert = params
        .self_signed(&pair)
        .context("acme challenge certificate")?;
    let provider = ring_provider();
    let private_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pair.serialize_der(),
        )))
        .context("acme challenge key")?;
    // `from_der` rejects the critical acmeValidation extension. The CA requires it.
    Ok(CertifiedKey::new(vec![cert.der().clone()], private_key))
}

fn certified(cert_file: &Path, key_file: &Path) -> anyhow::Result<CertifiedKey> {
    CertifiedKey::from_der(
        load_certs(cert_file)?,
        load_key(key_file)?,
        ring_provider().as_ref(),
    )
    .context("invalid TLS certificate or key")
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // ring has no post-quantum key exchange. It keeps the server build free of aws-lc.
    Arc::new(rustls::crypto::ring::default_provider())
}

fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse certificate PEM")?;
    if certs.is_empty() {
        anyhow::bail!("{} contains no certificates", path.display());
    }
    Ok(certs)
}

fn load_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .context("failed to parse private key")?
        .context("private key file is empty")
}

#[derive(Debug)]
struct PinnedLeaf {
    leaf: CertificateDer<'static>,
}

impl PinnedLeaf {
    fn new(leaf: CertificateDer<'static>) -> Self {
        Self { leaf }
    }
}

impl ServerCertVerifier for PinnedLeaf {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if end_entity.as_ref() == self.leaf.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "peer certificate does not match cert_file".into(),
            ))
        }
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use x509_parser::certificate::X509Certificate;
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::FromDer;

    use super::*;

    #[tokio::test]
    async fn custom_sni_presents_its_own_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "echom test ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, ca.pem()).unwrap();
        let (base_cert, base_key) = leaf(
            &ca,
            &ca_key,
            &["echom.test".to_string(), "*.echom.test".to_string()],
            dir.path(),
            "base",
        );
        let (shop_cert, shop_key) = leaf(
            &ca,
            &ca_key,
            &["shop.example.com".to_string()],
            dir.path(),
            "shop",
        );
        let set = CertSet::open(&base_cert, &base_key).unwrap();
        set.insert("shop.example.com", &shop_cert, &shop_key)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = set.acceptor().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(socket).await.unwrap();
                    let mut buf = [0u8; 8];
                    let _ = tls.read(&mut buf).await;
                });
            }
        });

        let shop = peer_sans(addr, "shop.example.com", &ca_path).await;
        assert_eq!(shop, vec!["shop.example.com".to_string()]);
        let base = peer_sans(addr, "app.echom.test", &ca_path).await;
        assert!(base.iter().any(|name| name == "*.echom.test"));
        assert!(!base.iter().any(|name| name == "shop.example.com"));
    }

    #[tokio::test]
    async fn a_loaded_wildcard_covers_one_label_and_an_exact_certificate_wins() {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "echom test ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, ca.pem()).unwrap();
        let (base_cert, base_key) = leaf(
            &ca,
            &ca_key,
            &["echom.test".to_string(), "*.echom.test".to_string()],
            dir.path(),
            "base",
        );
        let (wild_cert, wild_key) = leaf(
            &ca,
            &ca_key,
            &["*.example.com".to_string()],
            dir.path(),
            "wild",
        );
        let (shop_cert, shop_key) = leaf(
            &ca,
            &ca_key,
            &["shop.example.com".to_string()],
            dir.path(),
            "shop",
        );
        let set = CertSet::open(&base_cert, &base_key).unwrap();
        assert!(!set.has_name("*.example.com"));
        set.insert("example.com", &wild_cert, &wild_key).unwrap();
        assert!(set.has_name("*.example.com"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = set.acceptor().unwrap();
        let acceptor_task = acceptor.clone();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor_task.clone();
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(socket).await.unwrap();
                    let mut buf = [0u8; 8];
                    let _ = tls.read(&mut buf).await;
                });
            }
        });

        let shop = peer_sans(addr, "shop.example.com", &ca_path).await;
        assert_eq!(shop, vec!["*.example.com".to_string()]);
        let nested = handshake_error(addr, "a.b.example.com", &ca_path).await;
        assert!(nested.contains("*.echom.test"), "{nested}");
        assert!(!nested.contains("*.example.com"), "{nested}");

        set.insert("shop.example.com", &shop_cert, &shop_key)
            .unwrap();
        let exact = peer_sans(addr, "shop.example.com", &ca_path).await;
        assert_eq!(exact, vec!["shop.example.com".to_string()]);
        let other = peer_sans(addr, "other.example.com", &ca_path).await;
        assert_eq!(other, vec!["*.example.com".to_string()]);
    }

    #[tokio::test]
    async fn an_acme_challenge_is_served_only_for_acme_tls() {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "echom test ca");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        fs::write(&ca_path, ca.pem()).unwrap();
        let (base_cert, base_key) = leaf(
            &ca,
            &ca_key,
            &["echom.test".to_string()],
            dir.path(),
            "base",
        );
        let set = CertSet::open(&base_cert, &base_key).unwrap();
        let digest = [7u8; 32];
        set.present_acme_challenge("preview.example.com", &digest)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = set.acceptor().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(socket).await.unwrap();
                    let mut buf = [0u8; 8];
                    let _ = tls.read(&mut buf).await;
                });
            }
        });

        let ordinary = peer_sans(addr, "echom.test", &ca_path).await;
        assert_eq!(ordinary, vec!["echom.test".to_string()]);
        let challenge = acme_sans(addr, "preview.example.com").await;
        assert_eq!(challenge, vec!["preview.example.com".to_string()]);
        set.clear_acme_challenge("preview.example.com");
        let cleared = acme_sans(addr, "preview.example.com").await;
        assert_eq!(cleared, vec!["echom.test".to_string()]);
    }

    fn leaf(
        ca: &rcgen::Certificate,
        ca_key: &KeyPair,
        names: &[String],
        dir: &Path,
        label: &str,
    ) -> (std::path::PathBuf, std::path::PathBuf) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(names.to_vec()).unwrap();
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.distinguished_name.push(
            DnType::CommonName,
            names[0].trim_start_matches("*.").to_string(),
        );
        let cert = params.signed_by(&key, ca, ca_key).unwrap();
        let cert_path = dir.join(format!("{label}.cert.pem"));
        let key_path = dir.join(format!("{label}.key.pem"));
        fs::write(&cert_path, cert.pem()).unwrap();
        fs::write(&key_path, key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    async fn peer_sans(addr: std::net::SocketAddr, sni: &str, ca_file: &Path) -> Vec<String> {
        let mut roots = RootCertStore::empty();
        for cert in load_certs(ca_file).unwrap() {
            roots.add(cert).unwrap();
        }
        let client = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        let der = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
        let (_, cert) = X509Certificate::from_der(der.as_ref()).unwrap();
        let sans = cert.subject_alternative_name().unwrap().unwrap();
        let mut names = sans
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(dns) => Some((*dns).to_string()),
                _ => None,
            })
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    async fn acme_sans(addr: std::net::SocketAddr, sni: &str) -> Vec<String> {
        #[derive(Debug)]
        struct AcceptAny;
        impl ServerCertVerifier for AcceptAny {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> Result<ServerCertVerified, TlsError> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                ring_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        let mut client = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        client.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
            .unwrap();
        let der = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
        let (_, cert) = X509Certificate::from_der(der.as_ref()).unwrap();
        let sans = cert.subject_alternative_name().unwrap().unwrap();
        let mut names = sans
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(dns) => Some((*dns).to_string()),
                _ => None,
            })
            .collect::<Vec<_>>();
        names.sort();
        names
    }

    async fn handshake_error(addr: std::net::SocketAddr, sni: &str, ca_file: &Path) -> String {
        let mut roots = RootCertStore::empty();
        for cert in load_certs(ca_file).unwrap() {
            roots.add(cert).unwrap();
        }
        let client = ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(sni.to_string()).unwrap();
        let err = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
            .unwrap_err();
        format!("{err:?}")
    }
}
