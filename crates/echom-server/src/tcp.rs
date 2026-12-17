//! Raw TCP tunnels.
//!
//! Each bound tunnel listens on one port in the configured range, on the same
//! address as the TLS listener. The accept loop checks the visitor address and
//! then copies bytes. It does not speak TLS or HTTP.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use echom_proto::{ip_allowed, tune_tcp};
use tokio::io::copy_bidirectional;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::router::{ListedRoute, Route};
use crate::serve::App;

const ACK_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct TcpPorts {
    ip: IpAddr,
    range: Option<(u16, u16)>,
    inner: Arc<Mutex<HashMap<u16, Slot>>>,
}

struct Slot {
    user_id: String,
    session_id: String,
    tunnel_id: String,
    local_display: String,
    live: bool,
    drain_deadline: Option<Instant>,
    cancel: Option<CancellationToken>,
}

impl TcpPorts {
    pub fn new(ip: IpAddr, range: Option<(u16, u16)>) -> Self {
        Self {
            ip,
            range,
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn list(&self, now: Instant) -> Vec<ListedRoute> {
        let mut map = self.inner.lock().expect("tcp ports");
        gc(&mut map, now);
        let mut rows: Vec<_> = map
            .iter()
            .map(|(port, slot)| ListedRoute {
                hostname: format!("tcp:{port}"),
                user_id: slot.user_id.clone(),
                session_id: slot.session_id.clone(),
                local_display: slot.local_display.clone(),
                live: slot.live,
            })
            .collect();
        rows.sort_by(|left, right| left.hostname.cmp(&right.hostname));
        rows
    }

    pub async fn bind_route(
        &self,
        app: App,
        route: Route,
        remote_port: Option<u16>,
    ) -> Result<u16, &'static str> {
        let Some((start, end)) = self.range else {
            return Err("tcp tunnels are not enabled");
        };
        let candidates = self.candidates(remote_port, start, end, &route.user_id)?;
        if candidates.is_empty() {
            return Err(if remote_port.is_some() {
                "port is in use"
            } else {
                "no tcp port is free"
            });
        }
        for port in candidates {
            let replacing = self.cancel_if_same_user(port, &route.user_id);
            let attempts = if replacing { 20 } else { 1 };
            let mut listener = None;
            for _ in 0..attempts {
                match TcpListener::bind(SocketAddr::new(self.ip, port)).await {
                    Ok(bound) => {
                        listener = Some(bound);
                        break;
                    }
                    Err(_) if replacing => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(_) => break,
                }
            }
            let Some(listener) = listener else {
                if remote_port.is_some() {
                    return Err("could not listen on the tcp port");
                }
                continue;
            };
            let cancel = CancellationToken::new();
            if self.claim(port, &route, cancel.clone()).is_err() {
                drop(listener);
                if remote_port.is_some() {
                    return Err("port is in use");
                }
                continue;
            }
            let task_app = app.clone();
            let task_route = route.clone();
            let task_cancel = cancel.clone();
            tokio::spawn(async move {
                accept_loop(listener, task_app, task_route, task_cancel).await;
            });
            return Ok(port);
        }
        Err(if remote_port.is_some() {
            "could not listen on the tcp port"
        } else {
            "no tcp port is free"
        })
    }

    pub fn release(&self, session_id: &str, tunnel_id: &str) {
        let mut map = self.inner.lock().expect("tcp ports");
        map.retain(|_, slot| {
            let remove = slot.session_id == session_id && slot.tunnel_id == tunnel_id;
            if remove {
                if let Some(cancel) = &slot.cancel {
                    cancel.cancel();
                }
            }
            !remove
        });
    }

    pub fn drain_session(&self, session_id: &str, now: Instant, grace: Duration) {
        let mut map = self.inner.lock().expect("tcp ports");
        for slot in map.values_mut() {
            if slot.live && slot.session_id == session_id {
                slot.live = false;
                if let Some(cancel) = slot.cancel.take() {
                    cancel.cancel();
                }
                slot.drain_deadline = Some(now + grace);
            }
        }
        gc(&mut map, now);
    }

    fn candidates(
        &self,
        remote: Option<u16>,
        start: u16,
        end: u16,
        user_id: &str,
    ) -> Result<Vec<u16>, &'static str> {
        let mut map = self.inner.lock().expect("tcp ports");
        let now = Instant::now();
        gc(&mut map, now);
        if let Some(port) = remote {
            if port < start || port > end {
                return Err("port is outside the configured range");
            }
            if map
                .get(&port)
                .is_some_and(|slot| slot.blocks(now) && slot.user_id != user_id)
            {
                return Err("port is in use");
            }
            return Ok(vec![port]);
        }
        let mut ports = Vec::new();
        for port in start..=end {
            if map.get(&port).is_some_and(|slot| slot.blocks(now)) {
                continue;
            }
            ports.push(port);
        }
        Ok(ports)
    }

    fn cancel_if_same_user(&self, port: u16, user_id: &str) -> bool {
        let map = self.inner.lock().expect("tcp ports");
        let Some(slot) = map.get(&port) else {
            return false;
        };
        if slot.user_id != user_id {
            return false;
        }
        if let Some(cancel) = &slot.cancel {
            cancel.cancel();
        }
        true
    }

    fn claim(
        &self,
        port: u16,
        route: &Route,
        cancel: CancellationToken,
    ) -> Result<(), &'static str> {
        let mut map = self.inner.lock().expect("tcp ports");
        let now = Instant::now();
        gc(&mut map, now);
        if let Some(slot) = map.get(&port) {
            if slot.blocks(now) && slot.user_id != route.user_id {
                return Err("port is in use");
            }
            if let Some(cancel) = &slot.cancel {
                cancel.cancel();
            }
        }
        map.insert(
            port,
            Slot {
                user_id: route.user_id.clone(),
                session_id: route.session_id.clone(),
                tunnel_id: route.tunnel_id.clone(),
                local_display: route.local_display.clone(),
                live: true,
                drain_deadline: None,
                cancel: Some(cancel),
            },
        );
        Ok(())
    }
}

impl Slot {
    fn blocks(&self, now: Instant) -> bool {
        self.live || self.drain_deadline.is_some_and(|deadline| now < deadline)
    }
}

fn gc(map: &mut HashMap<u16, Slot>, now: Instant) {
    map.retain(|_, slot| slot.live || slot.blocks(now));
}

async fn accept_loop(listener: TcpListener, app: App, route: Route, cancel: CancellationToken) {
    loop {
        let accepted = tokio::select! {
            _ = cancel.cancelled() => break,
            _ = app.shutdown.cancelled() => break,
            accepted = listener.accept() => accepted,
        };
        let Ok((socket, peer)) = accepted else {
            break;
        };
        if !ip_allowed(&route.allow, Some(peer.ip())) {
            continue;
        }
        let Some(permit) = app.try_permit() else {
            warn!("connection limit reached; dropping a tcp connection");
            continue;
        };
        let route = route.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = tune_tcp(&socket) {
                debug!(%err, "failed to tune a tcp tunnel socket");
            }
            if let Err(err) = splice(socket, &route).await {
                debug!(%err, "tcp tunnel connection ended");
            }
        });
    }
}

async fn splice(mut visitor: tokio::net::TcpStream, route: &Route) -> anyhow::Result<()> {
    let mut remote = match route.link.open_stream().await {
        Ok(stream) => stream,
        Err(err) => {
            debug!(%err, "failed to open a tcp tunnel stream");
            return Ok(());
        }
    };
    if echom_proto::write_preamble(&mut remote, &route.tunnel_id)
        .await
        .is_err()
    {
        return Ok(());
    }
    let ack = timeout(ACK_TIMEOUT, echom_proto::read_ack(&mut remote)).await;
    if !matches!(ack, Ok(Ok(true))) {
        return Ok(());
    }
    let _ = copy_bidirectional(&mut visitor, &mut remote).await;
    Ok(())
}
