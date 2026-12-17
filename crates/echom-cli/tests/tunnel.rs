use std::time::Duration;

use echom_cli::{connect_http, open_tunnel, Transport, TunnelOptions};
use echom_server::cert::{write_dev_cert, write_dev_cert_with};
use echom_server::config::sqlite_url;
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
