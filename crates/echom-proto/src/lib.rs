//! echom/1 wire protocol.
//!
//! One TLS connection carries a Yamux session. The agent opens a single control
//! stream. The server opens one stream per public connection and then both sides
//! copy bytes. The server never tells the agent which address to dial: the data
//! preamble only names a tunnel the agent already created.

mod control;
mod data;
mod error;
mod mux;

pub use control::{read_msg, write_msg, ClientMsg, ServerMsg, PROTOCOL_VERSION};
pub use data::{read_ack, read_preamble, write_ack, write_preamble};
pub use error::ProtoError;
pub use mux::{Incoming, Mux, MuxError};
pub use yamux::{Mode, Stream as MuxStream};

/// ALPN for an agent session.
pub const ALPN_AGENT: &[u8] = b"echom/1";

/// ALPN for public HTTP/1.1. HTTP/2 is intentionally not offered: the edge
/// splices the decrypted bytes to the local server, which speaks HTTP/1.1.
pub const ALPN_HTTP: &[u8] = b"http/1.1";

/// Enable `TCP_NODELAY` and a keepalive so idle tunnels survive NAT timeouts.
pub fn tune_tcp(stream: &tokio::net::TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(std::time::Duration::from_secs(30))
        .with_interval(std::time::Duration::from_secs(10));
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)?;
    Ok(())
}
