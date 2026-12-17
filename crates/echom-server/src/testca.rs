//! In-process ACME staging CA.
//!
//! It checks JWS signatures, DNS-01 TXT values, and HTTP-01 responses, then
//! signs the client's CSR. The test uses it instead of Let's Encrypt.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Context};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateSigningRequestParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use super::{read_http, write_http, MemoryDns};

pub(crate) struct StagingCa {
    pub directory: String,
    shutdown: CancellationToken,
    task: JoinHandle<()>,
}

impl Drop for StagingCa {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.task.abort();
    }
}

impl StagingCa {
    pub(crate) async fn start(dns: Arc<MemoryDns>, http: SocketAddr) -> anyhow::Result<Self> {
        Self::start_with_tls(dns, http, None).await
    }

    pub(crate) async fn start_with_tls(
        dns: Arc<MemoryDns>,
        http: SocketAddr,
        tls: Option<SocketAddr>,
    ) -> anyhow::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let base = format!("http://{addr}");
        let state = Arc::new(Ca::new(base.clone(), dns, http, tls)?);
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = token.cancelled() => return,
                    accepted = listener.accept() => {
                        let Ok((mut socket, _)) = accepted else {
                            continue;
                        };
                        let state = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _ = serve_one(&state, &mut socket).await;
                        });
                    }
                }
            }
        });
        Ok(Self {
            directory: format!("{base}/acme/directory"),
            shutdown,
            task,
        })
    }
}

struct Ca {
    base: String,
    dns: Arc<MemoryDns>,
    http: SocketAddr,
    tls: Option<SocketAddr>,
    ca_key: KeyPair,
    ca_pem: String,
    ca_cert: rcgen::Certificate,
    inner: Mutex<Inner>,
}

struct Inner {
    nonces: HashSet<String>,
    accounts: HashMap<String, Account>,
    by_thumb: HashMap<String, String>,
    orders: HashMap<String, Order>,
    authz: HashMap<String, Authz>,
    challenges: HashMap<String, Challenge>,
    certs: HashMap<String, String>,
    next: u64,
}

struct Account {
    x: String,
    y: String,
}

struct Order {
    status: &'static str,
    authz: Vec<String>,
    certificate: Option<String>,
}

struct Authz {
    identifier: String,
    wildcard: bool,
    status: &'static str,
    challenges: Vec<String>,
    order: String,
}

struct Challenge {
    typ: &'static str,
    token: String,
    status: &'static str,
    authz: String,
}

impl Ca {
    fn new(
        base: String,
        dns: Arc<MemoryDns>,
        http: SocketAddr,
        tls: Option<SocketAddr>,
    ) -> anyhow::Result<Self> {
        let ca_key = KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, "echom staging ca");
        let ca_cert = params.self_signed(&ca_key)?;
        let ca_pem = ca_cert.pem();
        Ok(Self {
            base,
            dns,
            http,
            tls,
            ca_key,
            ca_pem,
            ca_cert,
            inner: Mutex::new(Inner {
                nonces: HashSet::new(),
                accounts: HashMap::new(),
                by_thumb: HashMap::new(),
                orders: HashMap::new(),
                authz: HashMap::new(),
                challenges: HashMap::new(),
                certs: HashMap::new(),
                next: 1,
            }),
        })
    }

    fn nonce(inner: &mut Inner) -> String {
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        let nonce = URL_SAFE_NO_PAD.encode(bytes);
        inner.nonces.insert(nonce.clone());
        nonce
    }
}

async fn serve_one(ca: &Ca, socket: &mut TcpStream) -> anyhow::Result<()> {
    let request = read_http(socket).await?;
    let path = request.path.split('?').next().unwrap_or("/").to_string();
    let outcome = dispatch(ca, &request.method, &path, &request.body).await;
    let nonce = {
        let mut inner = ca.inner.lock().expect("ca");
        Ca::nonce(&mut inner)
    };
    let (status, reason, content_type, location, body) = match outcome {
        Ok(reply) => (
            reply.status,
            reply.reason,
            reply.content_type,
            reply.location,
            reply.body,
        ),
        Err(err) => (
            err.status,
            "Error",
            "application/problem+json",
            None,
            serde_json::to_vec(&json!({
                "type": err.typ,
                "detail": err.detail,
            }))?,
        ),
    };
    let mut extra = vec![("Replay-Nonce", nonce.as_str())];
    if let Some(location) = location.as_deref() {
        extra.push(("Location", location));
    }
    write_http(socket, status, reason, content_type, &extra, &body).await?;
    Ok(())
}

struct Reply {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    location: Option<String>,
    body: Vec<u8>,
}

struct Fail {
    status: u16,
    typ: &'static str,
    detail: String,
}

impl Fail {
    fn new(status: u16, typ: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            typ,
            detail: detail.into(),
        }
    }
}

async fn dispatch(ca: &Ca, method: &str, path: &str, body: &[u8]) -> Result<Reply, Fail> {
    if method == "GET" && path == "/acme/directory" {
        return Ok(json_reply(
            200,
            json!({
                "newNonce": format!("{}/acme/new-nonce", ca.base),
                "newAccount": format!("{}/acme/new-account", ca.base),
                "newOrder": format!("{}/acme/new-order", ca.base),
                "revokeCert": format!("{}/acme/revoke-cert", ca.base),
            }),
            None,
        ));
    }
    if (method == "HEAD" || method == "GET") && path == "/acme/new-nonce" {
        return Ok(Reply {
            status: 200,
            reason: "OK",
            content_type: "application/octet-stream",
            location: None,
            body: Vec::new(),
        });
    }
    if method != "POST" {
        return Err(Fail::new(
            405,
            "urn:ietf:params:acme:error:malformed",
            "expected POST",
        ));
    }
    let expected = format!("{}{path}", ca.base);
    let verified = {
        let mut inner = ca.inner.lock().expect("ca");
        verify(&mut inner, body, &expected)?
    };
    if path == "/acme/new-account" {
        return new_account(ca, &verified);
    }
    if path == "/acme/new-order" {
        return new_order(ca, &verified);
    }
    if let Some(id) = path.strip_prefix("/acme/order/") {
        if let Some(order_id) = id.strip_suffix("/finalize") {
            return finalize(ca, order_id, &verified).await;
        }
        return order_json(ca, id);
    }
    if let Some(id) = path.strip_prefix("/acme/authz/") {
        return authz_json(ca, id);
    }
    if let Some(id) = path.strip_prefix("/acme/chal/") {
        return answer_challenge(ca, id, &verified).await;
    }
    if let Some(id) = path.strip_prefix("/acme/cert/") {
        return certificate(ca, id);
    }
    Err(Fail::new(
        404,
        "urn:ietf:params:acme:error:malformed",
        "unknown ACME path",
    ))
}

fn new_account(ca: &Ca, verified: &Verified) -> Result<Reply, Fail> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Body {
        #[serde(default)]
        only_return_existing: bool,
    }
    let body: Body = serde_json::from_slice(&verified.payload).unwrap_or(Body {
        only_return_existing: false,
    });
    let mut inner = ca.inner.lock().expect("ca");
    if let Some(url) = inner.by_thumb.get(&verified.thumb) {
        let url = url.clone();
        return Ok(json_reply(200, json!({"status": "valid"}), Some(url)));
    }
    if body.only_return_existing {
        return Err(Fail::new(
            400,
            "urn:ietf:params:acme:error:accountDoesNotExist",
            "no account for this key",
        ));
    }
    let id = next_id(&mut inner);
    let url = format!("{}/acme/acct/{id}", ca.base);
    inner.accounts.insert(
        url.clone(),
        Account {
            x: verified.x.clone(),
            y: verified.y.clone(),
        },
    );
    inner.by_thumb.insert(verified.thumb.clone(), url.clone());
    Ok(json_reply(201, json!({"status": "valid"}), Some(url)))
}

fn new_order(ca: &Ca, verified: &Verified) -> Result<Reply, Fail> {
    #[derive(Deserialize)]
    struct Body {
        identifiers: Vec<Ident>,
    }
    #[derive(Deserialize)]
    struct Ident {
        #[serde(rename = "type")]
        typ: String,
        value: String,
    }
    let body: Body = serde_json::from_slice(&verified.payload)
        .map_err(|_| Fail::new(400, "urn:ietf:params:acme:error:malformed", "bad order"))?;
    if body.identifiers.is_empty() {
        return Err(Fail::new(
            400,
            "urn:ietf:params:acme:error:malformed",
            "no identifiers",
        ));
    }
    let mut inner = ca.inner.lock().expect("ca");
    let order_id = next_id(&mut inner);
    let mut authz_urls = Vec::new();
    for ident in body.identifiers {
        if ident.typ != "dns" {
            return Err(Fail::new(
                400,
                "urn:ietf:params:acme:error:unsupportedIdentifier",
                "only dns identifiers are accepted",
            ));
        }
        let (identifier, wildcard) = match ident.value.strip_prefix("*.") {
            Some(rest) => (rest.to_string(), true),
            None => (ident.value, false),
        };
        let authz_id = next_id(&mut inner);
        let mut challenge_ids = Vec::new();
        let types: &[&str] = if wildcard {
            &["dns-01"]
        } else {
            &["http-01", "dns-01", "tls-alpn-01"]
        };
        for typ in types {
            let chal_id = next_id(&mut inner);
            let mut token = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut token);
            inner.challenges.insert(
                chal_id.clone(),
                Challenge {
                    typ,
                    token: URL_SAFE_NO_PAD.encode(token),
                    status: "pending",
                    authz: authz_id.clone(),
                },
            );
            challenge_ids.push(chal_id);
        }
        let url = format!("{}/acme/authz/{authz_id}", ca.base);
        inner.authz.insert(
            authz_id,
            Authz {
                identifier,
                wildcard,
                status: "pending",
                challenges: challenge_ids,
                order: order_id.clone(),
            },
        );
        authz_urls.push(url);
    }
    let finalize = format!("{}/acme/order/{order_id}/finalize", ca.base);
    inner.orders.insert(
        order_id.clone(),
        Order {
            status: "pending",
            authz: authz_urls.clone(),
            certificate: None,
        },
    );
    let url = format!("{}/acme/order/{order_id}", ca.base);
    Ok(json_reply(
        201,
        order_body(&ca.base, "pending", &authz_urls, &finalize, None),
        Some(url),
    ))
}

fn order_json(ca: &Ca, id: &str) -> Result<Reply, Fail> {
    let inner = ca.inner.lock().expect("ca");
    let order = inner
        .orders
        .get(id)
        .ok_or_else(|| Fail::new(404, "urn:ietf:params:acme:error:malformed", "unknown order"))?;
    let finalize = format!("{}/acme/order/{id}/finalize", ca.base);
    Ok(json_reply(
        200,
        order_body(
            &ca.base,
            order.status,
            &order.authz,
            &finalize,
            order.certificate.clone(),
        ),
        None,
    ))
}

fn authz_json(ca: &Ca, id: &str) -> Result<Reply, Fail> {
    let inner = ca.inner.lock().expect("ca");
    let authz = inner.authz.get(id).ok_or_else(|| {
        Fail::new(
            404,
            "urn:ietf:params:acme:error:malformed",
            "unknown authorization",
        )
    })?;
    Ok(json_reply(200, authz_body(ca, &inner, authz), None))
}

async fn answer_challenge(ca: &Ca, id: &str, verified: &Verified) -> Result<Reply, Fail> {
    let prepared = {
        let inner = ca.inner.lock().expect("ca");
        let challenge = inner.challenges.get(id).ok_or_else(|| {
            Fail::new(
                404,
                "urn:ietf:params:acme:error:malformed",
                "unknown challenge",
            )
        })?;
        let authz = inner.authz.get(&challenge.authz).ok_or_else(|| {
            Fail::new(
                404,
                "urn:ietf:params:acme:error:malformed",
                "unknown authorization",
            )
        })?;
        Prepared {
            typ: challenge.typ,
            token: challenge.token.clone(),
            host: authz.identifier.clone(),
            thumb: verified.thumb.clone(),
            authz_id: challenge.authz.clone(),
            order_id: authz.order.clone(),
        }
    };
    let key_auth = format!("{}.{}", prepared.token, prepared.thumb);
    let ok = if prepared.typ == "dns-01" {
        let digest = ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes());
        let expected = URL_SAFE_NO_PAD.encode(digest.as_ref());
        let record = format!("_acme-challenge.{}", prepared.host);
        ca.dns
            .lookup(&record)
            .iter()
            .any(|value| value == &expected)
    } else if prepared.typ == "tls-alpn-01" {
        match ca.tls {
            Some(addr) => fetch_tls_alpn(addr, &prepared.host)
                .await
                .map(|der| tls_alpn_matches(&der, &prepared.host, &key_auth))
                .unwrap_or(false),
            None => false,
        }
    } else {
        fetch_http(&ca.http, &prepared.host, &prepared.token)
            .await
            .map(|body| body == key_auth)
            .unwrap_or(false)
    };
    let mut inner = ca.inner.lock().expect("ca");
    if !ok {
        if let Some(challenge) = inner.challenges.get_mut(id) {
            challenge.status = "invalid";
        }
        return Err(Fail::new(
            400,
            "urn:ietf:params:acme:error:unauthorized",
            format!("{} challenge failed", prepared.typ),
        ));
    }
    if let Some(challenge) = inner.challenges.get_mut(id) {
        challenge.status = "valid";
    }
    if let Some(authz) = inner.authz.get_mut(&prepared.authz_id) {
        authz.status = "valid";
    }
    let all_valid = inner
        .orders
        .get(&prepared.order_id)
        .map(|order| {
            order.authz.iter().all(|url| {
                url.rsplit('/').next().is_some_and(|authz_id| {
                    inner
                        .authz
                        .get(authz_id)
                        .is_some_and(|authz| authz.status == "valid")
                })
            })
        })
        .unwrap_or(false);
    if all_valid {
        if let Some(order) = inner.orders.get_mut(&prepared.order_id) {
            order.status = "ready";
        }
    }
    let challenge = inner.challenges.get(id).expect("challenge");
    let body = json!({
        "type": challenge.typ,
        "url": format!("{}/acme/chal/{id}", ca.base),
        "token": challenge.token,
        "status": challenge.status,
        "error": null,
    });
    Ok(json_reply(200, body, None))
}

async fn finalize(ca: &Ca, id: &str, verified: &Verified) -> Result<Reply, Fail> {
    #[derive(Deserialize)]
    struct Body {
        csr: String,
    }
    let body: Body = serde_json::from_slice(&verified.payload)
        .map_err(|_| Fail::new(400, "urn:ietf:params:acme:error:malformed", "bad finalize"))?;
    let der = URL_SAFE_NO_PAD.decode(body.csr.as_bytes()).map_err(|_| {
        Fail::new(
            400,
            "urn:ietf:params:acme:error:badCSR",
            "csr is not base64",
        )
    })?;
    let csr_der = rustls::pki_types::CertificateSigningRequestDer::from(der);
    let mut csr = CertificateSigningRequestParams::from_der(&csr_der).map_err(|_| {
        Fail::new(
            400,
            "urn:ietf:params:acme:error:badCSR",
            "csr cannot be parsed",
        )
    })?;
    let now = time::OffsetDateTime::now_utc();
    csr.params.not_before = now - time::Duration::days(1);
    csr.params.not_after = now + time::Duration::days(60);
    csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = csr.signed_by(&ca.ca_cert, &ca.ca_key).map_err(|_| {
        Fail::new(
            500,
            "urn:ietf:params:acme:error:serverInternal",
            "failed to sign the csr",
        )
    })?;
    let pem = format!("{}{}", leaf.pem(), ca.ca_pem);
    let mut inner = ca.inner.lock().expect("ca");
    let order = inner
        .orders
        .get_mut(id)
        .ok_or_else(|| Fail::new(404, "urn:ietf:params:acme:error:malformed", "unknown order"))?;
    if order.status != "ready" && order.status != "valid" {
        return Err(Fail::new(
            403,
            "urn:ietf:params:acme:error:orderNotReady",
            "order is not ready",
        ));
    }
    let cert_url = format!("{}/acme/cert/{id}", ca.base);
    order.status = "valid";
    order.certificate = Some(cert_url);
    inner.certs.insert(id.to_string(), pem);
    let order = inner.orders.get(id).expect("order");
    let finalize = format!("{}/acme/order/{id}/finalize", ca.base);
    Ok(json_reply(
        200,
        order_body(
            &ca.base,
            order.status,
            &order.authz,
            &finalize,
            order.certificate.clone(),
        ),
        None,
    ))
}

fn certificate(ca: &Ca, id: &str) -> Result<Reply, Fail> {
    let inner = ca.inner.lock().expect("ca");
    let pem = inner.certs.get(id).ok_or_else(|| {
        Fail::new(
            404,
            "urn:ietf:params:acme:error:malformed",
            "unknown certificate",
        )
    })?;
    Ok(Reply {
        status: 200,
        reason: "OK",
        content_type: "application/pem-certificate-chain",
        location: None,
        body: pem.as_bytes().to_vec(),
    })
}

struct Prepared {
    typ: &'static str,
    token: String,
    host: String,
    thumb: String,
    authz_id: String,
    order_id: String,
}

struct Verified {
    payload: Vec<u8>,
    thumb: String,
    x: String,
    y: String,
}

fn verify(inner: &mut Inner, body: &[u8], expected_url: &str) -> Result<Verified, Fail> {
    #[derive(Deserialize)]
    struct Jws {
        protected: String,
        payload: String,
        signature: String,
    }
    #[derive(Deserialize)]
    struct Protected {
        alg: String,
        nonce: String,
        url: String,
        jwk: Option<Jwk>,
        kid: Option<String>,
    }
    #[derive(Deserialize)]
    struct Jwk {
        x: String,
        y: String,
    }
    let jws: Jws = serde_json::from_slice(body).map_err(|_| {
        Fail::new(
            400,
            "urn:ietf:params:acme:error:malformed",
            "body is not JWS",
        )
    })?;
    let protected_bytes = URL_SAFE_NO_PAD
        .decode(jws.protected.as_bytes())
        .map_err(|_| {
            Fail::new(
                400,
                "urn:ietf:params:acme:error:malformed",
                "protected header is not base64",
            )
        })?;
    let protected: Protected = serde_json::from_slice(&protected_bytes).map_err(|_| {
        Fail::new(
            400,
            "urn:ietf:params:acme:error:malformed",
            "protected header is not json",
        )
    })?;
    if protected.alg != "ES256" {
        return Err(Fail::new(
            400,
            "urn:ietf:params:acme:error:badSignatureAlgorithm",
            "want ES256",
        ));
    }
    if !inner.nonces.remove(&protected.nonce) {
        return Err(Fail::new(
            400,
            "urn:ietf:params:acme:error:badNonce",
            "nonce was not issued",
        ));
    }
    if protected.url != expected_url {
        return Err(Fail::new(
            400,
            "urn:ietf:params:acme:error:malformed",
            format!("jws url is {}, expected {expected_url}", protected.url),
        ));
    }
    let (x, y) = if let Some(kid) = &protected.kid {
        let account = inner.accounts.get(kid).ok_or_else(|| {
            Fail::new(
                400,
                "urn:ietf:params:acme:error:malformed",
                "unknown account",
            )
        })?;
        (account.x.clone(), account.y.clone())
    } else if let Some(jwk) = protected.jwk {
        (jwk.x, jwk.y)
    } else {
        return Err(Fail::new(
            400,
            "urn:ietf:params:acme:error:malformed",
            "missing jwk and kid",
        ));
    };
    let point = p256_point(&x, &y).map_err(|_| {
        Fail::new(
            400,
            "urn:ietf:params:acme:error:badPublicKey",
            "jwk is not P-256",
        )
    })?;
    let signature = URL_SAFE_NO_PAD
        .decode(jws.signature.as_bytes())
        .map_err(|_| {
            Fail::new(
                400,
                "urn:ietf:params:acme:error:malformed",
                "signature is not base64",
            )
        })?;
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point);
    let input = format!("{}.{}", jws.protected, jws.payload);
    key.verify(input.as_bytes(), &signature).map_err(|_| {
        Fail::new(
            400,
            "urn:ietf:params:acme:error:malformed",
            "signature verification failed",
        )
    })?;
    let payload = if jws.payload.is_empty() {
        Vec::new()
    } else {
        URL_SAFE_NO_PAD
            .decode(jws.payload.as_bytes())
            .map_err(|_| {
                Fail::new(
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    "payload is not base64",
                )
            })?
    };
    Ok(Verified {
        payload,
        thumb: jwk_thumb(&x, &y),
        x,
        y,
    })
}

fn jwk_thumb(x: &str, y: &str) -> String {
    let encoded = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = ring::digest::digest(&ring::digest::SHA256, encoded.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.as_ref())
}

fn p256_point(x: &str, y: &str) -> anyhow::Result<Vec<u8>> {
    let x = URL_SAFE_NO_PAD.decode(x)?;
    let y = URL_SAFE_NO_PAD.decode(y)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(anyhow!("jwk coordinates are not 32 bytes"));
    }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend(x);
    point.extend(y);
    Ok(point)
}

fn next_id(inner: &mut Inner) -> String {
    let id = inner.next;
    inner.next += 1;
    id.to_string()
}

fn json_reply(status: u16, body: Value, location: Option<String>) -> Reply {
    let reason = if status == 201 { "Created" } else { "OK" };
    Reply {
        status,
        reason,
        content_type: "application/json",
        location,
        body: serde_json::to_vec(&body).unwrap_or_default(),
    }
}

fn order_body(
    _base: &str,
    status: &str,
    authorizations: &[String],
    finalize: &str,
    certificate: Option<String>,
) -> Value {
    json!({
        "status": status,
        "authorizations": authorizations,
        "finalize": finalize,
        "certificate": certificate,
        "error": null,
    })
}

fn authz_body(ca: &Ca, inner: &Inner, authz: &Authz) -> Value {
    let challenges = authz
        .challenges
        .iter()
        .filter_map(|id| {
            let challenge = inner.challenges.get(id)?;
            Some(json!({
                "type": challenge.typ,
                "url": format!("{}/acme/chal/{id}", ca.base),
                "token": challenge.token,
                "status": challenge.status,
                "error": null,
            }))
        })
        .collect::<Vec<_>>();
    json!({
        "status": authz.status,
        "identifier": {"type": "dns", "value": authz.identifier},
        "wildcard": authz.wildcard,
        "challenges": challenges,
    })
}

async fn fetch_http(addr: &SocketAddr, host: &str, token: &str) -> anyhow::Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    let request = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let text = String::from_utf8(buf).context("challenge response is not utf-8")?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .context("challenge response has no body")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        anyhow::bail!("challenge server returned {head}");
    }
    Ok(body.to_string())
}

async fn fetch_tls_alpn(addr: SocketAddr, host: &str) -> anyhow::Result<CertificateDer<'static>> {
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
            super::ring_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let provider = super::ring_provider();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("TLS provider does not support the default protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAny))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid TLS name for {host}"))?;
    let tls = TlsConnector::from(std::sync::Arc::new(config))
        .connect(name, tcp)
        .await?;
    let alpn = tls.get_ref().1.alpn_protocol();
    if alpn != Some(b"acme-tls/1".as_slice()) {
        anyhow::bail!("server did not select acme-tls/1");
    }
    tls.get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first().cloned())
        .context("tls-alpn handshake had no certificate")
}

fn tls_alpn_matches(der: &[u8], host: &str, key_auth: &str) -> bool {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    let host_ok = san.value.general_names.iter().any(|name| match name {
        GeneralName::DNSName(dns) => *dns == host,
        _ => false,
    });
    if !host_ok {
        return false;
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes());
    let mut expected = vec![0x04, 0x20];
    expected.extend_from_slice(digest.as_ref());
    cert.extensions().iter().any(|ext| {
        ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.31" && ext.value == expected.as_slice()
    })
}

#[tokio::test]
async fn staging_ca_issues_a_wildcard_by_dns01_and_an_exact_name_by_http01() {
    use std::sync::Arc;

    use x509_parser::certificate::X509Certificate;
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::FromDer;

    use super::{issue, Http01};
    use crate::config::AcmeConfig;

    let dns = Arc::new(MemoryDns::default());
    let http = Arc::new(Http01::default());
    let guard = http.serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let ca = StagingCa::start(Arc::clone(&dns), guard.addr)
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let acme = AcmeConfig {
        directory: ca.directory.clone(),
        contact: "mailto:admin@echom.test".to_string(),
        http_listen: Some(guard.addr),
        names: vec![
            "echom.test".to_string(),
            "*.echom.test".to_string(),
            "app.example.com".to_string(),
        ],
        dns: None,
        prepare: None,
    };
    issue(
        &acme,
        &acme.names,
        &dir.path().join("account.json"),
        dns.as_ref(),
        http.as_ref(),
        &dir.path().join("cert.pem"),
        &dir.path().join("key.pem"),
    )
    .await
    .unwrap();

    let pem = std::fs::read(dir.path().join("cert.pem")).unwrap();
    let mut cursor = std::io::Cursor::new(pem);
    let ders = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let (_, cert) = X509Certificate::from_der(ders[0].as_ref()).unwrap();
    let sans = cert.subject_alternative_name().unwrap().unwrap();
    let names = sans
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some((*dns).to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(names.iter().any(|name| name == "echom.test"));
    assert!(names.iter().any(|name| name == "*.echom.test"));
    assert!(names.iter().any(|name| name == "app.example.com"));
    assert!(!dns.lookup("_acme-challenge.echom.test").is_empty());
    assert!(dns.lookup("_acme-challenge.app.example.com").is_empty());
    let hits = http.hits();
    assert!(hits.iter().any(|(host, _)| host == "echom.test"));
    assert!(hits.iter().any(|(host, _)| host == "app.example.com"));
}

#[tokio::test]
async fn staging_ca_issues_an_exact_name_by_tls_alpn() {
    use std::sync::Arc;

    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::issue_tls_alpn;
    use crate::config::AcmeConfig;
    use crate::tls::CertSet;

    let dir = tempfile::tempdir().unwrap();
    let issued = crate::cert::write_dev_cert("echom.test", dir.path()).unwrap();
    let certs = CertSet::open(&issued.cert_pem, &issued.key_pem).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = certs.acceptor().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    return;
                };
                let mut buf = [0u8; 8];
                let _ = tls.read(&mut buf).await;
            });
        }
    });
    let dns = Arc::new(MemoryDns::default());
    let ca = StagingCa::start_with_tls(dns, "127.0.0.1:9".parse().unwrap(), Some(addr))
        .await
        .unwrap();
    let acme = AcmeConfig {
        directory: ca.directory.clone(),
        contact: "mailto:admin@echom.test".to_string(),
        http_listen: None,
        names: Vec::new(),
        dns: None,
        prepare: None,
    };
    let cert = dir.path().join("preview.cert.pem");
    let key = dir.path().join("preview.key.pem");
    issue_tls_alpn(
        &acme,
        "preview.example.com",
        &dir.path().join("account.json"),
        &cert,
        &key,
        &certs,
    )
    .await
    .unwrap();
    certs.insert("preview.example.com", &cert, &key).unwrap();
    assert!(certs.has_name("preview.example.com"));
    assert!(!certs.has_name("other.example.com"));
}
