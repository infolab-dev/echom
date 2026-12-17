use std::time::{Duration, Instant};

use anyhow::Context;
use echom_proto::{
    parse_allow, read_msg, write_msg, AgentSession, AllowNet, ClientMsg, Link, Mux, PeerStreams,
    ServerMsg, TunnelKind, PROTOCOL_VERSION,
};
use rand::Rng;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_util::compat::TokioAsyncReadCompatExt;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::access::{
    decide_bind, decide_wildcard_bind, dns_points_here, normalize_hostname, parse_grant_pattern,
    suffix_pattern, under_base,
};
use crate::router::Route;
use crate::serve::App;

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const LABEL_ALPHABET: &[u8] = b"abcdefghjkmnpqrstvwxyz23456789";

pub async fn handle(tls: TlsStream<TcpStream>, app: App) -> anyhow::Result<()> {
    let parts = Mux::start(tls.compat(), echom_proto::Mode::Server);
    let driver = parts.driver;
    let result = session(&app, Link::tcp(parts.mux), PeerStreams::tcp(parts.incoming)).await;
    driver.abort();
    result
}

pub async fn handle_quic(session_io: AgentSession, app: App) -> anyhow::Result<()> {
    session(&app, session_io.link, session_io.incoming).await
}

async fn session(app: &App, link: Link, mut incoming: PeerStreams) -> anyhow::Result<()> {
    let mut control = timeout(HELLO_TIMEOUT, incoming.recv())
        .await
        .context("timed out waiting for the agent control stream")?
        .context("agent closed before opening a control stream")?;
    // The agent should not open more streams. Drain them so a stray stream
    // cannot sit unread.
    tokio::spawn(async move {
        let mut incoming = incoming;
        while incoming.recv().await.is_some() {}
    });

    let hello: ClientMsg = timeout(HELLO_TIMEOUT, read_msg(&mut control))
        .await
        .context("timed out waiting for hello")??;
    let ClientMsg::Hello {
        version,
        token,
        agent_id,
    } = hello
    else {
        write_msg(
            &mut control,
            &ServerMsg::HelloErr {
                message: "expected hello".to_string(),
            },
        )
        .await?;
        anyhow::bail!("agent did not send hello");
    };
    if version != PROTOCOL_VERSION {
        write_msg(
            &mut control,
            &ServerMsg::HelloErr {
                message: format!("unsupported protocol version {version}"),
            },
        )
        .await?;
        anyhow::bail!("unsupported protocol version {version}");
    }
    let principal = match app.store.authenticate(&token).await? {
        Some(principal) => principal,
        None => {
            write_msg(
                &mut control,
                &ServerMsg::HelloErr {
                    message: "authentication failed".to_string(),
                },
            )
            .await?;
            anyhow::bail!("agent authentication failed");
        }
    };
    let session_id = Uuid::new_v4().to_string();
    info!(
        session = %session_id,
        user = %principal.user_name,
        %agent_id,
        "agent connected"
    );
    write_msg(
        &mut control,
        &ServerMsg::HelloOk {
            session_id: session_id.clone(),
            base_domain: app.base_domain.clone(),
        },
    )
    .await?;

    let ended = loop {
        let msg = tokio::select! {
            _ = app.shutdown.cancelled() => break Ok(()),
            msg = read_msg::<_, ClientMsg>(&mut control) => msg,
        };
        let msg = match msg {
            Ok(msg) => msg,
            Err(echom_proto::ProtoError::Closed) => break Ok(()),
            Err(err) => break Err(err.into()),
        };
        match msg {
            ClientMsg::Ping => {
                write_msg(&mut control, &ServerMsg::Pong).await?;
            }
            ClientMsg::Bind {
                request_id,
                tunnel_id,
                hostname,
                local_host,
                local_port,
                kind,
                remote_port,
                allow_ips,
            } => {
                let response = bind(
                    app,
                    &link,
                    &BindRequest {
                        session_id: &session_id,
                        user_id: &principal.user_id,
                        ephemeral: principal.ephemeral,
                        request_id: &request_id,
                        tunnel_id: &tunnel_id,
                        hostname: hostname.as_deref(),
                        local_host: &local_host,
                        local_port,
                        kind,
                        remote_port,
                        allow_ips: &allow_ips,
                    },
                )
                .await?;
                write_msg(&mut control, &response).await?;
            }
            ClientMsg::Unbind { tunnel_id } => {
                app.router.release(&session_id, &tunnel_id);
                app.cluster.publish_release(&session_id, &tunnel_id);
                app.tcp.release(&session_id, &tunnel_id);
                write_msg(&mut control, &ServerMsg::UnbindOk { tunnel_id }).await?;
            }
            ClientMsg::Hello { .. } => {
                write_msg(
                    &mut control,
                    &ServerMsg::HelloErr {
                        message: "session already started".to_string(),
                    },
                )
                .await?;
            }
        }
    };
    let now = Instant::now();
    app.router.drain_session(&session_id, now, app.grace);
    app.cluster.publish_drain(&session_id);
    app.tcp.drain_session(&session_id, now, app.grace);
    info!(session = %session_id, user = %principal.user_name, "agent disconnected");
    ended
}

struct BindRequest<'a> {
    session_id: &'a str,
    user_id: &'a str,
    ephemeral: bool,
    request_id: &'a str,
    tunnel_id: &'a str,
    hostname: Option<&'a str>,
    local_host: &'a str,
    local_port: u16,
    kind: TunnelKind,
    remote_port: Option<u16>,
    allow_ips: &'a [String],
}

async fn bind(app: &App, link: &Link, request: &BindRequest<'_>) -> anyhow::Result<ServerMsg> {
    if request.tunnel_id.is_empty()
        || request.tunnel_id.len() > 64
        || !request
            .tunnel_id
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
    {
        return Ok(err(request.request_id, "invalid tunnel id"));
    }
    if request.local_port == 0 || request.local_host.is_empty() || request.local_host.len() > 255 {
        return Ok(err(request.request_id, "invalid local address"));
    }
    let mut allow = Vec::with_capacity(request.allow_ips.len());
    for text in request.allow_ips {
        match parse_allow(text) {
            Ok(net) => allow.push(net),
            Err(message) => return Ok(err(request.request_id, message)),
        }
    }
    if request.kind == TunnelKind::Tcp {
        return bind_tcp(app, link, request, allow).await;
    }
    if !app.cluster.allows_bind() {
        return Ok(err(request.request_id, "peer unavailable"));
    }
    if let Some(raw) = request.hostname {
        let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.starts_with("*.") {
            return bind_wildcard(app, link, request, &trimmed, allow).await;
        }
    }
    let hostname = match request.hostname {
        Some(hostname) => match normalize_hostname(hostname) {
            Ok(hostname) => hostname,
            Err(message) => return Ok(err(request.request_id, message)),
        },
        None => match allocate_ephemeral(app, request.ephemeral).await? {
            Ok(hostname) => hostname,
            Err(message) => return Ok(err(request.request_id, message)),
        },
    };
    let exact_owner = app.store.grant_owner(&hostname).await?;
    let suffix_owner = match suffix_pattern(&hostname) {
        Some(pattern) => app.store.grant_owner(&pattern).await?,
        None => None,
    };
    if let Err(message) = decide_bind(
        &hostname,
        &app.base_domain,
        request.user_id,
        request.ephemeral,
        exact_owner.as_deref(),
        suffix_owner.as_deref(),
    ) {
        return Ok(err(request.request_id, message));
    }
    if !under_base(&hostname, &app.base_domain) {
        if let Err(message) = check_custom_dns(app, &hostname).await {
            return Ok(err(request.request_id, message));
        }
        if let Err(message) = ensure_custom_certificate(app, &hostname).await {
            return Ok(err(request.request_id, &message));
        }
    }
    let route = Route {
        user_id: request.user_id.to_string(),
        session_id: request.session_id.to_string(),
        tunnel_id: request.tunnel_id.to_string(),
        local_display: format!("{}:{}", request.local_host, request.local_port),
        link: link.clone(),
        allow,
        node_id: app.cluster.node_id(),
    };
    if !remember(app, &hostname, route) {
        return Ok(err(request.request_id, "hostname is in use"));
    }
    let public_url = public_url(&hostname, app.public_port);
    info!(%hostname, %public_url, session_id = request.session_id, "tunnel bound");
    Ok(ServerMsg::BindOk {
        request_id: request.request_id.to_string(),
        tunnel_id: request.tunnel_id.to_string(),
        hostname,
        public_url,
    })
}

async fn allocate_ephemeral(
    app: &App,
    ephemeral: bool,
) -> anyhow::Result<Result<String, &'static str>> {
    if !ephemeral {
        return Ok(Err("this user cannot mint ephemeral hostnames"));
    }
    for _ in 0..8 {
        let hostname = format!("{}.{}", random_label(), app.base_domain);
        if app.store.grant_owner(&hostname).await?.is_some() {
            continue;
        }
        if app.router.lookup(&hostname, Instant::now()).is_some() {
            continue;
        }
        return Ok(Ok(hostname));
    }
    Ok(Err("could not allocate a hostname"))
}

fn random_label() -> String {
    let mut rng = rand::thread_rng();
    (0..8)
        .map(|_| {
            let index = rng.gen_range(0..LABEL_ALPHABET.len());
            LABEL_ALPHABET[index] as char
        })
        .collect()
}

pub(crate) async fn check_custom_dns(app: &App, hostname: &str) -> Result<(), &'static str> {
    if app.public_ips.is_empty() {
        return Ok(());
    }
    let found = match lookup_ips(hostname).await {
        Ok(ips) => ips,
        Err(err) => {
            debug!(%err, %hostname, "custom hostname lookup failed");
            return Err("could not resolve hostname");
        }
    };
    dns_points_here(&found, &app.public_ips)
}

async fn lookup_ips(hostname: &str) -> anyhow::Result<Vec<std::net::IpAddr>> {
    let mut ips = Vec::new();
    for addr in tokio::net::lookup_host((hostname, 443)).await? {
        let ip = addr.ip();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Ok(ips)
}

pub(crate) async fn ensure_custom_certificate(app: &App, hostname: &str) -> Result<(), String> {
    let Some(acme) = &app.acme else {
        return Ok(());
    };
    let _guard = app.issuing.lock().await;
    if let Some(command) = &acme.prepare {
        publish_name(command, hostname).await?;
    }
    let dir = app.data_dir.join("custom-certs").join(hostname);
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    if !crate::acme::certificate_is_current(&cert, &key) {
        let account = app.data_dir.join("acme").join("account.json");
        if let Err(err) =
            crate::acme::issue_tls_alpn(acme, hostname, &account, &cert, &key, &app.certs).await
        {
            warn!(%err, %hostname, "custom certificate failed");
            return Err("could not issue a certificate for this hostname".to_string());
        }
    }
    app.certs.insert(hostname, &cert, &key).map_err(|err| {
        warn!(%err, %hostname, "custom certificate could not be loaded");
        "could not load the certificate".to_string()
    })
}

async fn publish_name(command: &str, hostname: &str) -> Result<(), String> {
    let mut child = tokio::process::Command::new(command)
        .arg(hostname)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| {
            warn!(%err, "acme prepare command failed to start");
            "could not publish this hostname".to_string()
        })?;
    match timeout(Duration::from_secs(30), child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => {
            warn!(code = status.code(), "acme prepare command failed");
            Err("could not publish this hostname".to_string())
        }
        Ok(Err(err)) => {
            warn!(%err, "acme prepare command failed");
            Err("could not publish this hostname".to_string())
        }
        Err(_) => {
            warn!("acme prepare command timed out");
            Err("could not publish this hostname".to_string())
        }
    }
}

pub fn public_url(hostname: &str, port: u16) -> String {
    if port == 443 {
        format!("https://{hostname}")
    } else {
        format!("https://{hostname}:{port}")
    }
}

async fn bind_wildcard(
    app: &App,
    link: &Link,
    request: &BindRequest<'_>,
    raw: &str,
    allow: Vec<AllowNet>,
) -> anyhow::Result<ServerMsg> {
    let pattern = match parse_grant_pattern(raw) {
        Ok(pattern) => pattern,
        Err(message) => return Ok(err(request.request_id, message)),
    };
    let owner = app.store.grant_owner(&pattern).await?;
    if let Err(message) = decide_wildcard_bind(
        &pattern,
        &app.base_domain,
        request.user_id,
        owner.as_deref(),
    ) {
        return Ok(err(request.request_id, message));
    }
    if !app.certs.has_name(&pattern) {
        return Ok(err(
            request.request_id,
            "a wildcard certificate for this name is not loaded",
        ));
    }
    let route = Route {
        user_id: request.user_id.to_string(),
        session_id: request.session_id.to_string(),
        tunnel_id: request.tunnel_id.to_string(),
        local_display: format!("{}:{}", request.local_host, request.local_port),
        link: link.clone(),
        allow,
        node_id: app.cluster.node_id(),
    };
    if !remember(app, &pattern, route) {
        return Ok(err(request.request_id, "hostname is in use"));
    }
    let public_url = public_url(&pattern, app.public_port);
    info!(%pattern, %public_url, session_id = request.session_id, "wildcard tunnel bound");
    Ok(ServerMsg::BindOk {
        request_id: request.request_id.to_string(),
        tunnel_id: request.tunnel_id.to_string(),
        hostname: pattern,
        public_url,
    })
}

async fn bind_tcp(
    app: &App,
    link: &Link,
    request: &BindRequest<'_>,
    allow: Vec<AllowNet>,
) -> anyhow::Result<ServerMsg> {
    let route = Route {
        user_id: request.user_id.to_string(),
        session_id: request.session_id.to_string(),
        tunnel_id: request.tunnel_id.to_string(),
        local_display: format!("{}:{}", request.local_host, request.local_port),
        link: link.clone(),
        allow,
        node_id: app.cluster.node_id(),
    };
    let ports = app.tcp.clone();
    let port = match ports
        .bind_route(app.clone(), route, request.remote_port)
        .await
    {
        Ok(port) => port,
        Err(message) => return Ok(err(request.request_id, message)),
    };
    let public_url = format!("tcp://{}:{port}", app.base_domain);
    info!(
        %port,
        %public_url,
        session_id = request.session_id,
        "tcp tunnel bound"
    );
    Ok(ServerMsg::BindOk {
        request_id: request.request_id.to_string(),
        tunnel_id: request.tunnel_id.to_string(),
        hostname: format!("tcp:{port}"),
        public_url,
    })
}

fn remember(app: &App, hostname: &str, route: Route) -> bool {
    if app
        .router
        .insert(hostname, route.clone(), Instant::now())
        .is_err()
    {
        return false;
    }
    app.cluster.publish_upsert(hostname, &route);
    true
}

fn err(request_id: &str, message: &str) -> ServerMsg {
    ServerMsg::BindErr {
        request_id: request_id.to_string(),
        message: message.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn prepare_command_must_exit_zero() {
        super::publish_name("/usr/bin/true", "preview.example.com")
            .await
            .unwrap();
        let err = super::publish_name("/usr/bin/false", "preview.example.com")
            .await
            .unwrap_err();
        assert_eq!(err, "could not publish this hostname");
    }
}
