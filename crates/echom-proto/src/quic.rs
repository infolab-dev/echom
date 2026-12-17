//! QUIC agent sessions.
//!
//! The frames on each stream are the same ones Yamux carries. QUIC replaces
//! the multiplexer, not the preamble. The public HTTPS listener stays on TCP.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::link::{Link, PeerStreams};

pub struct AgentEndpoint {
    endpoint: quinn::Endpoint,
}

pub struct AgentSession {
    pub link: Link,
    pub incoming: PeerStreams,
}

#[derive(Debug, thiserror::Error)]
pub enum QuicError {
    #[error("failed to bind the quic socket: {0}")]
    Listen(#[from] std::io::Error),
    #[error("quic configuration was rejected: {0}")]
    Config(String),
    #[error("quic connection failed: {0}")]
    Connect(String),
}

impl AgentEndpoint {
    pub fn bind(addr: SocketAddr, crypto: rustls::ServerConfig) -> Result<Self, QuicError> {
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
            .map_err(|err| QuicError::Config(err.to_string()))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(transport_config());
        let endpoint = quinn::Endpoint::server(server, addr)?;
        Ok(Self { endpoint })
    }

    /// The next agent that finishes a handshake.
    ///
    /// `None` means the socket is closed. A failed handshake is skipped.
    pub async fn accept(&self) -> Option<AgentSession> {
        loop {
            let incoming = self.endpoint.accept().await?;
            let connection = match tokio::time::timeout(Duration::from_secs(10), incoming).await {
                Ok(Ok(connection)) => connection,
                _ => continue,
            };
            return Some(session(connection, self.endpoint.clone()));
        }
    }
}

pub async fn connect_agent(
    server: SocketAddr,
    server_name: &str,
    crypto: rustls::ClientConfig,
) -> Result<AgentSession, QuicError> {
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|err| QuicError::Config(err.to_string()))?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(transport_config());
    let bind = if server.is_ipv4() {
        SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(client);
    let connection = endpoint
        .connect(server, server_name)
        .map_err(|err| QuicError::Connect(err.to_string()))?
        .await
        .map_err(|err| QuicError::Connect(err.to_string()))?;
    Ok(session(connection, endpoint))
}

fn session(connection: quinn::Connection, endpoint: quinn::Endpoint) -> AgentSession {
    AgentSession {
        link: Link::quic(connection.clone(), endpoint),
        incoming: PeerStreams::quic(connection),
    }
}

fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    let idle = Duration::from_secs(60)
        .try_into()
        .expect("idle timeout fits quic");
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(512));
    Arc::new(transport)
}
