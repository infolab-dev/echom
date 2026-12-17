//! echom agent.
//!
//! The agent dials the server, binds a hostname, and copies each incoming
//! tunnel stream to a local TCP port. The server only sends a tunnel id. The
//! address to dial stays in this process.

mod agent;
mod config;
mod inspect;

pub use agent::{connect_http, open_tunnel, Transport, Tunnel, TunnelOptions};
pub use config::{default_tls_name, normalize_server_addr, ClientConfig, ConfigOverrides};
pub use echom_proto::TunnelKind;
