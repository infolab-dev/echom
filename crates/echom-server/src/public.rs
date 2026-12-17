use std::time::Duration;

use echom_proto::{ip_allowed, read_ack, write_preamble, LinkStream};
use tokio::io::{copy_bidirectional, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tracing::debug;

use crate::router::Route;
use crate::serve::App;

const ACK_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn handle(mut tls: TlsStream<TcpStream>, app: App) -> anyhow::Result<()> {
    let sni = tls
        .get_ref()
        .1
        .server_name()
        .unwrap_or("")
        .to_ascii_lowercase();
    // The apex is the panel. It is never a tunnel, and it does not consult
    // the database until someone signs in or an agent binds a different name.
    if sni == app.base_domain {
        return crate::admin::serve(tls, app).await;
    }
    let Some(route) = app.router.lookup(&sni, std::time::Instant::now()) else {
        write_http(&mut tls, 404, "Not Found", "no tunnel\n").await?;
        return Ok(());
    };
    let peer = tls.get_ref().0.peer_addr().ok().map(|addr| addr.ip());
    if !ip_allowed(&route.allow, peer) {
        write_http(&mut tls, 403, "Forbidden", "forbidden\n").await?;
        return Ok(());
    }

    let mut remote = match open_route(&app, &route).await {
        Ok(stream) => stream,
        Err(body) => {
            write_http(&mut tls, 502, "Bad Gateway", body).await?;
            return Ok(());
        }
    };
    let _ = copy_bidirectional(&mut tls, &mut remote).await;
    Ok(())
}

async fn open_route(app: &App, route: &Route) -> Result<LinkStream, &'static str> {
    if !app.cluster.is_local(&route.node_id) {
        return match app
            .cluster
            .forward(&route.node_id, &route.session_id, &route.tunnel_id)
            .await
        {
            Ok(stream) => Ok(stream),
            Err(err) => {
                debug!(%err, "failed to forward to a peer");
                Err("tunnel unavailable\n")
            }
        };
    }
    let mut remote = match route.link.open_stream().await {
        Ok(stream) => stream,
        Err(err) => {
            debug!(%err, "failed to open tunnel stream");
            return Err("tunnel unavailable\n");
        }
    };
    if let Err(err) = write_preamble(&mut remote, &route.tunnel_id).await {
        debug!(%err, "failed to write tunnel preamble");
        return Err("tunnel unavailable\n");
    }
    let ack = timeout(ACK_TIMEOUT, read_ack(&mut remote)).await;
    if !matches!(ack, Ok(Ok(true))) {
        return Err("upstream unavailable\n");
    }
    Ok(remote)
}

async fn write_http(
    stream: &mut TlsStream<TcpStream>,
    status: u16,
    reason: &str,
    body: &str,
) -> anyhow::Result<()> {
    let bytes = format!(
        "HTTP/1.1 {status} {reason}\r\nServer: echom\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(bytes.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}
