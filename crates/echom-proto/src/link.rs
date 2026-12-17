//! One opener for a Yamux session or a QUIC connection.
//!
//! Public traffic calls [`Link::open_stream`] and then writes the same preamble
//! either way. The copy itself does not know which transport it is on.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};

use crate::mux::{Incoming, Mux, MuxError};

#[derive(Clone)]
pub enum Link {
    Tcp(Mux),
    Quic {
        connection: quinn::Connection,
        // The endpoint owns the UDP socket. Dropping it closes the connection.
        #[allow(dead_code)]
        endpoint: quinn::Endpoint,
    },
}

pub enum PeerStreams {
    Tcp(Incoming),
    Quic(quinn::Connection),
}

pub enum LinkStream {
    Tcp(Compat<yamux::Stream>),
    Quic(BiStream),
}

pub struct BiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error(transparent)]
    Mux(#[from] MuxError),
    #[error("quic stream failed: {0}")]
    Quic(String),
}

impl Link {
    pub fn tcp(mux: Mux) -> Self {
        Self::Tcp(mux)
    }

    pub fn quic(connection: quinn::Connection, endpoint: quinn::Endpoint) -> Self {
        Self::Quic {
            connection,
            endpoint,
        }
    }

    /// A handle whose opens fail. Router tests use it and never dial.
    pub fn inert() -> Self {
        Self::Tcp(Mux::inert())
    }

    pub async fn open_stream(&self) -> Result<LinkStream, LinkError> {
        match self {
            Self::Tcp(mux) => Ok(LinkStream::Tcp(mux.open_stream().await?.compat())),
            Self::Quic { connection, .. } => {
                let (send, recv) = connection
                    .open_bi()
                    .await
                    .map_err(|err| LinkError::Quic(err.to_string()))?;
                Ok(LinkStream::Quic(BiStream { send, recv }))
            }
        }
    }
}

impl PeerStreams {
    pub fn tcp(incoming: Incoming) -> Self {
        Self::Tcp(incoming)
    }

    pub fn quic(connection: quinn::Connection) -> Self {
        Self::Quic(connection)
    }

    pub async fn recv(&mut self) -> Option<LinkStream> {
        match self {
            Self::Tcp(incoming) => incoming
                .recv()
                .await
                .map(|stream| LinkStream::Tcp(stream.compat())),
            Self::Quic(connection) => match connection.accept_bi().await {
                Ok((send, recv)) => Some(LinkStream::Quic(BiStream { send, recv })),
                Err(_) => None,
            },
        }
    }
}

impl AsyncRead for LinkStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Quic(stream) => {
                tokio::io::AsyncRead::poll_read(Pin::new(&mut stream.recv), cx, buf)
            }
        }
    }
}

impl AsyncWrite for LinkStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Quic(stream) => {
                tokio::io::AsyncWrite::poll_write(Pin::new(&mut stream.send), cx, buf)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Quic(stream) => tokio::io::AsyncWrite::poll_flush(Pin::new(&mut stream.send), cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Quic(stream) => {
                tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut stream.send), cx)
            }
        }
    }
}
