use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use echom_cli::{connect_http, open_tunnel, Transport, TunnelKind, TunnelOptions};
use echom_server::cert::{write_dev_cert, write_dev_cert_with};
use echom_server::config::{sqlite_url, ClusterToken};
use echom_server::serve::start;
use echom_server::store::Store;
use echom_server::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn http_and_websocket_bytes_reach_localhost() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: true,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    store.add_grant("alice", "app.echom.test").await.unwrap();
    drop(store);

    let server = start(config).await.unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = upstream.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                let request = String::from_utf8_lossy(&buf[..n]);
                if request.to_ascii_lowercase().contains("upgrade: websocket") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                        )
                        .await;
                    let _ = socket.write_all(b"echo-ok").await;
                } else {
                    let body = b"hello-from-upstream";
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                    let _ = socket.shutdown().await;
                }
            });
        }
    });

    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let shutdown = CancellationToken::new();
    let server_addr = server.local_addr.to_string();
    let tunnel = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: token.clone(),
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: shutdown.clone(),
    })
    .await
    .unwrap();

    let body = http_get(&server_addr, &tunnel.hostname, &ca_pem).await;
    assert!(
        body.contains("hello-from-upstream"),
        "response was {body:?}"
    );

    let ws = websocket_probe(&server_addr, &tunnel.hostname, &ca_pem).await;
    assert!(ws.contains("echo-ok"), "websocket response was {ws:?}");

    let reserved = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: token.clone(),
        local_host: "127.0.0.1".to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("www.echom.test".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await;
    match reserved {
        Ok(tunnel) => {
            drop(tunnel);
            panic!("reserved hostname was accepted");
        }
        Err(err) => assert!(err.to_string().contains("reserved"), "{err}"),
    }

    let granted = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token,
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("app.echom.test".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await
    .unwrap();
    let body = http_get(&server_addr, &granted.hostname, &ca_pem).await;
    assert!(body.contains("hello-from-upstream"));

    drop(granted);
    shutdown.cancel();
    tunnel.until_closed().await.unwrap();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn wildcard_zone_rejects_the_neighbor_and_exact_grant_wins() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert_with(
        "echom.test",
        &["shop.example.com", "www.example.com"],
        &dir.path().join("certs"),
    )
    .unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: true,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", false).await.unwrap();
    store.create_user("bob", false).await.unwrap();
    let alice = store.create_token("alice", "laptop").await.unwrap();
    let bob = store.create_token("bob", "laptop").await.unwrap();
    store.add_grant("alice", "*.example.com").await.unwrap();
    store.add_grant("bob", "www.example.com").await.unwrap();
    drop(store);

    let server = start(config).await.unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = upstream.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let body = b"zone-ok";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body).await;
            });
        }
    });

    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let server_addr = server.local_addr.to_string();
    let shutdown = CancellationToken::new();
    let shop = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: alice.clone(),
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("shop.example.com".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: shutdown.clone(),
    })
    .await
    .unwrap();
    let body = http_get(&server_addr, &shop.hostname, &ca_pem).await;
    assert!(body.contains("zone-ok"), "{body}");

    let neighbor = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: bob.clone(),
        local_host: "127.0.0.1".to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("shop.example.com".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await;
    assert_refused(neighbor, "another user");

    let other = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: bob.clone(),
        local_host: "127.0.0.1".to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("other.example.com".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await;
    assert_refused(other, "another user");

    let nested = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: alice.clone(),
        local_host: "127.0.0.1".to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("a.b.example.com".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await;
    assert_refused(nested, "not granted");

    let exact = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: bob,
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("www.example.com".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await
    .unwrap();
    let body = http_get(&server_addr, &exact.hostname, &ca_pem).await;
    assert!(body.contains("zone-ok"), "{body}");

    let stolen = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: alice,
        local_host: "127.0.0.1".to_string(),
        local_port: upstream_addr.port(),
        hostname: Some("www.example.com".to_string()),
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await;
    assert_refused(stolen, "another user");

    drop(shop);
    drop(exact);
    shutdown.cancel();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn inspector_shows_the_request_and_the_server_does_not_store_it() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: true,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    drop(store);

    let server = start(config).await.unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = upstream.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 8192];
        let mut received = Vec::new();
        while let Ok(n) = socket.read(&mut buf).await {
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            let Some(head_end) = received
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map(|index| index + 4)
            else {
                continue;
            };
            if received.len() >= head_end + content_length_of(&received[..head_end]) {
                break;
            }
        }
        let body = received
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| received[index + 4..].to_vec())
            .unwrap_or_default();
        let head = format!(
            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(head.as_bytes()).await;
        let _ = socket.write_all(&body).await;
        let _ = socket.shutdown().await;
    });

    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let shutdown = CancellationToken::new();
    let server_addr = server.local_addr.to_string();
    let tunnel = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token,
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: Some("127.0.0.1:0".parse().unwrap()),
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: shutdown.clone(),
    })
    .await
    .unwrap();
    let inspect = tunnel.inspect_url.clone().unwrap();
    let secret = "visitor-body-9c2e";
    let request = format!(
        "POST /checked HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{secret}",
        tunnel.hostname,
        secret.len()
    );
    let mut tls = connect_http(&server_addr, &tunnel.hostname, Some(&ca_pem), false)
        .await
        .unwrap();
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut forwarded = String::new();
    tls.read_to_string(&mut forwarded).await.unwrap();
    assert!(forwarded.contains(secret), "{forwarded}");

    let mut seen = String::new();
    for _ in 0..50 {
        seen = inspect_get(&inspect).await;
        if seen.contains(secret) && seen.contains("\"status\":201") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(seen.contains("POST"), "{seen}");
    assert!(seen.contains("/checked"), "{seen}");
    assert!(seen.contains(secret), "{seen}");
    assert!(seen.contains("\"status\":201"), "{seen}");
    assert!(
        !tree_contains(dir.path(), secret),
        "server files contain the request body"
    );

    shutdown.cancel();
    tunnel.until_closed().await.unwrap();
    server.shutdown().await.unwrap();
}

fn content_length_of(head: &[u8]) -> usize {
    let text = String::from_utf8_lossy(head);
    text.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
}

async fn inspect_get(url: &str) -> String {
    let addr = url.trim_start_matches("http://");
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(b"GET /api/requests HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    socket.read_to_string(&mut body).await.unwrap();
    body
}

fn tree_contains(path: &std::path::Path, needle: &str) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if metadata.is_file() {
        let bytes = std::fs::read(path).unwrap_or_default();
        return bytes
            .windows(needle.len())
            .any(|window| window == needle.as_bytes());
    }
    if metadata.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return false;
        };
        for entry in entries.flatten() {
            if tree_contains(&entry.path(), needle) {
                return true;
            }
        }
    }
    false
}

#[tokio::test]
async fn quic_agent_forwards_http() {
    let body = drive_http(true, Transport::Quic).await;
    assert!(body.contains("quic-ok"), "{body}");
}

#[tokio::test]
async fn auto_uses_tcp_when_the_server_has_no_quic_socket() {
    let body = drive_http(false, Transport::Auto).await;
    assert!(body.contains("quic-ok"), "{body}");
}

async fn drive_http(quic: bool, transport: Transport) -> String {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem.clone(),
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = upstream.accept().await else {
            return;
        };
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf).await;
        let body = b"quic-ok";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = socket.write_all(head.as_bytes()).await;
        let _ = socket.write_all(body).await;
    });
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let shutdown = CancellationToken::new();
    let server_addr = server.local_addr.to_string();
    let tunnel = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token,
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: shutdown.clone(),
    })
    .await
    .unwrap();
    let body = http_get(&server_addr, &tunnel.hostname, &ca_pem).await;
    shutdown.cancel();
    tunnel.until_closed().await.unwrap();
    server.shutdown().await.unwrap();
    body
}

fn assert_refused(result: anyhow::Result<impl Sized>, fragment: &str) {
    match result {
        Err(err) => assert!(err.to_string().contains(fragment), "{err}"),
        Ok(_) => panic!("bind succeeded"),
    }
}

async fn http_get(server: &str, hostname: &str, ca_pem: &[u8]) -> String {
    let mut tls = connect_http(server, hostname, Some(ca_pem), false)
        .await
        .unwrap();
    let request = format!("GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut body = String::new();
    tls.read_to_string(&mut body).await.unwrap();
    body
}

async fn websocket_probe(server: &str, hostname: &str, ca_pem: &[u8]) -> String {
    let mut tls = connect_http(server, hostname, Some(ca_pem), false)
        .await
        .unwrap();
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut body = Vec::new();
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !body.windows(7).any(|window| window == b"echo-ok") {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let n = tokio::time::timeout(left, tls.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&body).into_owned()
}

#[tokio::test]
async fn tcp_tunnel_copies_bytes_and_can_reject_an_address() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: false,
        tcp_ports: Some((25000, 25040)),
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = upstream.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 16];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                let _ = socket.write_all(&buf[..n]).await;
            });
        }
    });
    let ca_pem = std::fs::read(certs.ca_pem).unwrap();
    let server_addr = server.local_addr.to_string();
    let denied = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: token.clone(),
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Tcp,
        remote_port: None,
        allow_ips: vec!["192.0.2.1".to_string()],
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await
    .unwrap();
    let denied_port = tcp_port(&denied.public_url);
    let mut denied_sock = tokio::net::TcpStream::connect(("127.0.0.1", denied_port))
        .await
        .unwrap();
    let _ = denied_sock.write_all(b"ping").await;
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(2), denied_sock.read(&mut buf)).await;
    match read {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("a rejected address received {n} bytes"),
        Err(_) => panic!("timed out waiting for the rejected connection to close"),
    }

    let outside = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token: token.clone(),
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Tcp,
        remote_port: Some(1),
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await;
    assert_refused(outside, "outside the configured range");

    let tunnel = open_tunnel(TunnelOptions {
        server: server_addr,
        tls_name: "echom.test".to_string(),
        token,
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Tcp,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await
    .unwrap();
    assert!(tunnel.public_url.starts_with("tcp://echom.test:"));
    let port = tcp_port(&tunnel.public_url);
    let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    sock.write_all(b"ping").await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"ping");
    drop(tunnel);
    drop(denied);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn tcp_tunnels_require_a_configured_range() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: false,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let ca_pem = std::fs::read(certs.ca_pem).unwrap();
    let opened = open_tunnel(TunnelOptions {
        server: server.local_addr.to_string(),
        tls_name: "echom.test".to_string(),
        token,
        local_host: "127.0.0.1".to_string(),
        local_port: 9,
        hostname: None,
        ca_pem: Some(ca_pem),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Tcp,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    })
    .await;
    assert_refused(opened, "not enabled");
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn basic_auth_does_not_dial_until_the_password_matches() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (_dir, server_addr, hostname, ca_pem, tunnel, server) = http_policy_tunnel(
        Vec::new(),
        vec![("ada".to_string(), "s3cret".to_string())],
        hits.clone(),
    )
    .await;
    let missing = http_get(&server_addr, &hostname, &ca_pem).await;
    assert!(missing.contains("401"), "{missing}");
    assert!(missing.contains("unauthorized"), "{missing}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let wrong = http_get_auth(&server_addr, &hostname, &ca_pem, "YWRhOm5v").await;
    assert!(wrong.contains("401"), "{wrong}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let ok = http_get_auth(&server_addr, &hostname, &ca_pem, "YWRhOnMzY3JldA==").await;
    assert!(ok.contains("hello-from-upstream"), "{ok}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    drop(tunnel);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn allow_list_rejects_before_a_stream_opens() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (_dir, server_addr, hostname, ca_pem, tunnel, server) =
        http_policy_tunnel(vec!["192.0.2.1".to_string()], Vec::new(), hits.clone()).await;
    let denied = http_get(&server_addr, &hostname, &ca_pem).await;
    assert!(denied.contains("403"), "{denied}");
    assert!(denied.contains("forbidden"), "{denied}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    drop(tunnel);
    server.shutdown().await.unwrap();
}

async fn http_policy_tunnel(
    allow_ips: Vec<String>,
    basic_auth: Vec<(String, String)>,
    hits: Arc<AtomicUsize>,
) -> (
    tempfile::TempDir,
    String,
    String,
    Vec<u8>,
    echom_cli::Tunnel,
    echom_server::ServerHandle,
) {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem.clone(),
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: false,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = upstream.accept().await else {
                break;
            };
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(_) = socket.read(&mut buf).await else {
                    return;
                };
                let body = b"hello-from-upstream";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(body).await;
            });
        }
    });
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let server_addr = server.local_addr.to_string();
    let tunnel = open_tunnel(TunnelOptions {
        server: server_addr.clone(),
        tls_name: "echom.test".to_string(),
        token,
        local_host: upstream_addr.ip().to_string(),
        local_port: upstream_addr.port(),
        hostname: None,
        ca_pem: Some(ca_pem.clone()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips,
        basic_auth,
        shutdown: CancellationToken::new(),
    })
    .await
    .unwrap();
    (
        dir,
        server_addr,
        tunnel.hostname.clone(),
        ca_pem,
        tunnel,
        server,
    )
}

#[tokio::test]
async fn a_loaded_wildcard_certificate_is_one_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let certs =
        write_dev_cert_with("echom.test", &["*.example.com"], &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: false,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", false).await.unwrap();
    store.create_user("bob", false).await.unwrap();
    let alice = store.create_token("alice", "laptop").await.unwrap();
    let bob = store.create_token("bob", "laptop").await.unwrap();
    store.add_grant("alice", "*.example.com").await.unwrap();
    store.add_grant("bob", "www.example.com").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let wild = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wild_addr = wild.local_addr().unwrap();
    let exact = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exact_addr = exact.local_addr().unwrap();
    tokio::spawn(reply(wild, "wild-ok"));
    tokio::spawn(reply(exact, "exact-ok"));
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let server_addr = server.local_addr.to_string();
    let zone = open_tunnel(endpoint(
        &server_addr,
        &alice,
        wild_addr,
        Some("*.example.com".to_string()),
        &ca_pem,
    ))
    .await
    .unwrap();
    assert!(
        zone.public_url.contains("*.example.com"),
        "{}",
        zone.public_url
    );
    let shop = http_get(&server_addr, "shop.example.com", &ca_pem).await;
    let other = http_get(&server_addr, "other.example.com", &ca_pem).await;
    assert!(shop.contains("wild-ok"), "{shop}");
    assert!(other.contains("wild-ok"), "{other}");

    let www = open_tunnel(endpoint(
        &server_addr,
        &bob,
        exact_addr,
        Some("www.example.com".to_string()),
        &ca_pem,
    ))
    .await
    .unwrap();
    let body = http_get(&server_addr, &www.hostname, &ca_pem).await;
    assert!(body.contains("exact-ok"), "{body}");
    let still = http_get(&server_addr, "shop.example.com", &ca_pem).await;
    assert!(still.contains("wild-ok"), "{still}");
    drop(zone);
    drop(www);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_wildcard_endpoint_requires_the_certificate_and_skips_the_base_domain() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: false,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    store.add_grant("alice", "*.example.com").await.unwrap();
    store.add_grant("alice", "*.echom.test").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let server_addr = server.local_addr.to_string();
    let missing = open_tunnel(endpoint(
        &server_addr,
        &token,
        "127.0.0.1:9".parse().unwrap(),
        Some("*.example.com".to_string()),
        &ca_pem,
    ))
    .await;
    assert_refused(missing, "not loaded");
    let base = open_tunnel(endpoint(
        &server_addr,
        &token,
        "127.0.0.1:9".parse().unwrap(),
        Some("*.echom.test".to_string()),
        &ca_pem,
    ))
    .await;
    assert_refused(base, "base domain");
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn two_agents_of_one_user_share_a_hostname() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(&db_path),
        cert_file: certs.cert_pem,
        key_file: certs.key_pem,
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: false,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    };
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    store.create_user("bob", true).await.unwrap();
    let alice = store.create_token("alice", "laptop").await.unwrap();
    let bob = store.create_token("bob", "other").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let alpha = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alpha_addr = alpha.local_addr().unwrap();
    let beta = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let beta_addr = beta.local_addr().unwrap();
    tokio::spawn(reply(alpha, "alpha-ok"));
    tokio::spawn(reply(beta, "beta-ok"));
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let server_addr = server.local_addr.to_string();
    let first = open_tunnel(endpoint(
        &server_addr,
        &alice,
        alpha_addr,
        Some("app.echom.test".to_string()),
        &ca_pem,
    ))
    .await
    .unwrap();
    let second = open_tunnel(endpoint(
        &server_addr,
        &alice,
        beta_addr,
        Some("app.echom.test".to_string()),
        &ca_pem,
    ))
    .await
    .unwrap();
    let mut bodies = Vec::new();
    for _ in 0..4 {
        bodies.push(http_get(&server_addr, "app.echom.test", &ca_pem).await);
    }
    assert!(
        bodies.iter().any(|body| body.contains("alpha-ok")),
        "{bodies:?}"
    );
    assert!(
        bodies.iter().any(|body| body.contains("beta-ok")),
        "{bodies:?}"
    );

    let stolen = open_tunnel(endpoint(
        &server_addr,
        &bob,
        alpha_addr,
        Some("app.echom.test".to_string()),
        &ca_pem,
    ))
    .await;
    assert_refused(stolen, "in use");

    drop(first);
    let mut only_beta = 0;
    for _ in 0..30 {
        let body = http_get(&server_addr, "app.echom.test", &ca_pem).await;
        if body.contains("beta-ok") && !body.contains("alpha-ok") {
            only_beta += 1;
            if only_beta == 3 {
                break;
            }
        } else {
            only_beta = 0;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(only_beta, 3, "the remaining agent did not keep the name");
    drop(second);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_bind_waits_until_the_peer_is_connected() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let mut config = server_config(&dir, &certs, &db_path);
    config.node_id = "edge-a".to_string();
    config.peers = vec!["127.0.0.1:1".parse().unwrap()];
    config.cluster_token = Some(ClusterToken::new("test-cluster-token".to_string()));
    let store = Store::open(&config.database_url).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    let token = store.create_token("alice", "laptop").await.unwrap();
    drop(store);
    let server = start(config).await.unwrap();
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let missing = open_tunnel(endpoint(
        &server.local_addr.to_string(),
        &token,
        "127.0.0.1:9".parse().unwrap(),
        Some("app.echom.test".to_string()),
        &ca_pem,
    ))
    .await;
    assert_refused(missing, "peer unavailable");
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn two_servers_share_a_hostname() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let store = Store::open(&sqlite_url(&db_path)).await.unwrap();
    store.migrate().await.unwrap();
    store.create_user("alice", true).await.unwrap();
    store.create_user("bob", true).await.unwrap();
    let alice = store.create_token("alice", "laptop").await.unwrap();
    let bob = store.create_token("bob", "other").await.unwrap();
    drop(store);
    let addr_a = reserve_addr();
    let addr_b = reserve_addr();
    let mut first = server_config(&dir, &certs, &db_path);
    first.listen = addr_a;
    first.node_id = "edge-a".to_string();
    first.peers = vec![addr_b];
    first.cluster_token = Some(ClusterToken::new("test-cluster-token".to_string()));
    first.data_dir = dir.path().join("a");
    let mut second = server_config(&dir, &certs, &db_path);
    second.listen = addr_b;
    second.node_id = "edge-b".to_string();
    second.peers = vec![addr_a];
    second.cluster_token = Some(ClusterToken::new("test-cluster-token".to_string()));
    second.data_dir = dir.path().join("b");
    let server_a = start(first).await.unwrap();
    let server_b = start(second).await.unwrap();
    let alpha = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alpha_addr = alpha.local_addr().unwrap();
    let beta = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let beta_addr = beta.local_addr().unwrap();
    tokio::spawn(reply(alpha, "alpha-ok"));
    tokio::spawn(reply(beta, "beta-ok"));
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let addr_a = server_a.local_addr.to_string();
    let addr_b = server_b.local_addr.to_string();
    let on_a = open_ready(&addr_a, &alice, alpha_addr, &ca_pem).await;
    let mut reached = String::new();
    for _ in 0..40 {
        reached = http_get(&addr_b, "app.echom.test", &ca_pem).await;
        if reached.contains("alpha-ok") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        reached.contains("alpha-ok"),
        "the other server did not forward: {reached}"
    );

    let on_b = open_ready(&addr_b, &alice, beta_addr, &ca_pem).await;
    let mut saw_both = false;
    for _ in 0..20 {
        let mut bodies = Vec::new();
        for _ in 0..4 {
            bodies.push(http_get(&addr_a, "app.echom.test", &ca_pem).await);
        }
        if bodies.iter().any(|body| body.contains("alpha-ok"))
            && bodies.iter().any(|body| body.contains("beta-ok"))
        {
            saw_both = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(saw_both, "connections did not reach both agents");

    let stolen = open_tunnel(endpoint(
        &addr_b,
        &bob,
        alpha_addr,
        Some("app.echom.test".to_string()),
        &ca_pem,
    ))
    .await;
    assert_refused(stolen, "in use");

    drop(on_a);
    let mut only_beta = 0;
    for _ in 0..40 {
        let body = http_get(&addr_b, "app.echom.test", &ca_pem).await;
        if body.contains("beta-ok") && !body.contains("alpha-ok") {
            only_beta += 1;
            if only_beta == 3 {
                break;
            }
        } else {
            only_beta = 0;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(only_beta, 3, "the remaining server did not keep the name");
    drop(on_b);
    server_a.shutdown().await.unwrap();
    server_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_apex_serves_setup_without_an_admin_token() {
    let dir = tempfile::tempdir().unwrap();
    let certs = write_dev_cert("echom.test", &dir.path().join("certs")).unwrap();
    let db_path = dir.path().join("echom.db");
    let server = start(server_config(&dir, &certs, &db_path)).await.unwrap();
    let ca_pem = std::fs::read(&certs.ca_pem).unwrap();
    let addr = server.local_addr.to_string();
    let page = http_get(&addr, "echom.test", &ca_pem).await;
    assert!(page.contains("Create the administrator"), "{page}");
    let missing = http_get(&addr, "missing.echom.test", &ca_pem).await;
    assert!(missing.contains("no tunnel"), "{missing}");
    server.shutdown().await.unwrap();
}

fn server_config(
    dir: &tempfile::TempDir,
    certs: &echom_server::cert::IssuedCerts,
    db_path: &std::path::Path,
) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        base_domain: "echom.test".to_string(),
        data_dir: dir.path().join("data"),
        database_url: sqlite_url(db_path),
        cert_file: certs.cert_pem.clone(),
        key_file: certs.key_pem.clone(),
        grace: Duration::from_secs(20),
        public_ips: Vec::new(),
        admin_token: None,
        acme: None,
        quic: false,
        tcp_ports: None,
        node_id: String::new(),
        peers: Vec::new(),
        cluster_token: None,
    }
}

fn reserve_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn open_ready(
    server: &str,
    token: &str,
    upstream: std::net::SocketAddr,
    ca_pem: &[u8],
) -> echom_cli::Tunnel {
    let mut last = String::new();
    for _ in 0..40 {
        match open_tunnel(endpoint(
            server,
            token,
            upstream,
            Some("app.echom.test".to_string()),
            ca_pem,
        ))
        .await
        {
            Ok(tunnel) => return tunnel,
            Err(err) => last = err.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("tunnel did not bind: {last}");
}

fn endpoint(
    server: &str,
    token: &str,
    upstream: std::net::SocketAddr,
    hostname: Option<String>,
    ca_pem: &[u8],
) -> TunnelOptions {
    TunnelOptions {
        server: server.to_string(),
        tls_name: "echom.test".to_string(),
        token: token.to_string(),
        local_host: upstream.ip().to_string(),
        local_port: upstream.port(),
        hostname,
        ca_pem: Some(ca_pem.to_vec()),
        insecure: false,
        inspect: None,
        transport: Transport::Tcp,
        kind: TunnelKind::Http,
        remote_port: None,
        allow_ips: Vec::new(),
        basic_auth: Vec::new(),
        shutdown: CancellationToken::new(),
    }
}

async fn reply(listener: TcpListener, body: &'static str) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            break;
        };
        let body = body.as_bytes();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let Ok(n) = socket.read(&mut buf).await else {
                return;
            };
            if n == 0 {
                return;
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(body).await;
        });
    }
}

fn tcp_port(url: &str) -> u16 {
    url.rsplit(':').next().unwrap().parse().unwrap()
}

async fn http_get_auth(server: &str, hostname: &str, ca_pem: &[u8], basic: &str) -> String {
    let mut tls = connect_http(server, hostname, Some(ca_pem), false)
        .await
        .unwrap();
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {hostname}\r\nAuthorization: Basic {basic}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut body = String::new();
    tls.read_to_string(&mut body).await.unwrap();
    body
}
