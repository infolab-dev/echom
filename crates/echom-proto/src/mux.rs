//! One task owns each Yamux connection.
//!
//! `yamux` 0.13 makes progress only while `poll_next_inbound` is polled, and
//! outbound streams also need `&mut Connection`. Splitting those across tasks
//! would stall window updates, so a driver task polls both and hands streams
//! out through channels.

use std::future::poll_fn;
use std::task::Poll;

use futures::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use yamux::{Config, Connection, ConnectionError, Mode, Stream};

#[derive(Debug, thiserror::Error)]
pub enum MuxError {
    #[error("multiplexer closed")]
    Closed,
    #[error("yamux error: {0}")]
    Yamux(#[from] ConnectionError),
}

struct OpenReq {
    reply: oneshot::Sender<Result<Stream, ConnectionError>>,
}

/// Opens outbound streams. Cheap to clone into the route table.
#[derive(Clone)]
pub struct Mux {
    open_tx: mpsc::Sender<OpenReq>,
}

/// Inbound streams opened by the peer.
pub struct Incoming {
    rx: mpsc::UnboundedReceiver<Stream>,
}

pub struct MuxParts {
    pub mux: Mux,
    pub incoming: Incoming,
    pub driver: JoinHandle<()>,
}

impl Mux {
    pub fn start<T>(io: T, mode: Mode) -> MuxParts
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (open_tx, open_rx) = mpsc::channel(32);
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let driver = tokio::spawn(drive(io, mode, open_rx, inbound_tx));
        MuxParts {
            mux: Mux { open_tx },
            incoming: Incoming { rx: inbound_rx },
            driver,
        }
    }

    pub async fn open_stream(&self) -> Result<Stream, MuxError> {
        let (reply, rx) = oneshot::channel();
        self.open_tx
            .send(OpenReq { reply })
            .await
            .map_err(|_| MuxError::Closed)?;
        rx.await
            .map_err(|_| MuxError::Closed)?
            .map_err(MuxError::from)
    }

    /// A handle whose opens fail. Router tests use it and never dial.
    #[doc(hidden)]
    pub fn inert() -> Self {
        let (open_tx, rx) = mpsc::channel(1);
        drop(rx);
        Self { open_tx }
    }
}

impl Incoming {
    pub async fn recv(&mut self) -> Option<Stream> {
        self.rx.recv().await
    }
}

async fn drive<T>(
    io: T,
    mode: Mode,
    mut open_rx: mpsc::Receiver<OpenReq>,
    inbound_tx: mpsc::UnboundedSender<Stream>,
) where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut conn = Connection::new(io, Config::default(), mode);
    let mut pending_open: Option<OpenReq> = None;
    let mut open_closed = false;

    poll_fn(|cx| {
        loop {
            let mut progressed = false;

            if pending_open.is_none() && !open_closed {
                match open_rx.poll_recv(cx) {
                    Poll::Ready(Some(req)) => {
                        pending_open = Some(req);
                        progressed = true;
                    }
                    Poll::Ready(None) => {
                        open_closed = true;
                    }
                    Poll::Pending => {}
                }
            }

            if let Some(req) = pending_open.take() {
                match conn.poll_new_outbound(cx) {
                    Poll::Ready(result) => {
                        let _ = req.reply.send(result);
                        progressed = true;
                    }
                    Poll::Pending => pending_open = Some(req),
                }
            }

            match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => {
                    if inbound_tx.send(stream).is_err() {
                        return Poll::Ready(());
                    }
                }
                Poll::Ready(Some(Err(_))) | Poll::Ready(None) => return Poll::Ready(()),
                Poll::Pending => {
                    // Closing the open channel only means no more outbound
                    // streams. Inbound traffic still has to be polled.
                    if progressed {
                        continue;
                    }
                    return Poll::Pending;
                }
            }
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;
    use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

    #[tokio::test]
    async fn streams_carry_bytes_both_ways() {
        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let client = Mux::start(client_io.compat(), Mode::Client);
        let mut server = Mux::start(server_io.compat(), Mode::Server);

        // Yamux announces an outbound stream on its first write, so the
        // write has to run concurrently with accept.
        let mut outbound = timeout(Duration::from_secs(2), client.mux.open_stream())
            .await
            .expect("open stream timed out")
            .unwrap()
            .compat();
        let (incoming, wrote) = tokio::join!(server.incoming.recv(), outbound.write_all(b"ping"));
        wrote.unwrap();
        let mut inbound = incoming.expect("inbound stream").compat();
        let mut buf = [0u8; 4];
        timeout(Duration::from_secs(2), inbound.read_exact(&mut buf))
            .await
            .expect("read timed out")
            .unwrap();
        assert_eq!(&buf, b"ping");

        timeout(Duration::from_secs(2), inbound.write_all(b"pong"))
            .await
            .expect("reply timed out")
            .unwrap();
        timeout(Duration::from_secs(2), outbound.read_exact(&mut buf))
            .await
            .expect("reply read timed out")
            .unwrap();
        assert_eq!(&buf, b"pong");

        client.driver.abort();
        server.driver.abort();
    }

    #[tokio::test]
    async fn dropping_the_opener_keeps_the_connection() {
        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let mut client = Mux::start(client_io.compat(), Mode::Client);
        let mut server = Mux::start(server_io.compat(), Mode::Server);
        let mut outbound = timeout(Duration::from_secs(2), client.mux.open_stream())
            .await
            .expect("open stream timed out")
            .unwrap()
            .compat();
        let (incoming, wrote) = tokio::join!(server.incoming.recv(), outbound.write_all(b"x"));
        wrote.unwrap();
        assert!(incoming.is_some());
        drop(client.mux);
        let mut back = timeout(Duration::from_secs(2), server.mux.open_stream())
            .await
            .expect("server open timed out")
            .unwrap()
            .compat();
        let (got, wrote) = tokio::join!(client.incoming.recv(), back.write_all(b"y"));
        wrote.unwrap();
        assert!(got.is_some(), "server-opened stream was not delivered");
        client.driver.abort();
        server.driver.abort();
    }
}
