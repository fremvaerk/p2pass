//! `IrohStream`: one bidirectional QUIC stream of a pooled connection (skeleton; Task 3 adds the
//! error mapping, the finish-and-wait drop and the write-stall bound, Task 4 the watched path).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use p2pass_core::{PathKind, PeerId, Stream, TResult, TransportError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::conn::StreamSlot;

/// One stream to a peer. Dropping it ends the stream, never the connection: the send half is
/// finished (noq's `SendStream` drop), the receive half stops, and the connection's stream count
/// goes down, which can start the connection's idle timer.
pub struct IrohStream {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    peer: PeerId,
    /// Declared last, so the count goes down after both halves have ended.
    _slot: StreamSlot,
}

impl IrohStream {
    pub(crate) fn new(
        conn: Connection,
        send: SendStream,
        recv: RecvStream,
        peer: PeerId,
        slot: StreamSlot,
    ) -> IrohStream {
        IrohStream {
            conn,
            send,
            recv,
            peer,
            _slot: slot,
        }
    }
}

impl AsyncRead for IrohStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for IrohStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

impl Stream for IrohStream {
    /// The connection's remote endpoint id, checked by TLS.
    fn peer(&self) -> PeerId {
        self.peer
    }

    /// `Direct` when the connection's selected path is an IP path; `Relayed` for a relay path and
    /// while no path is selected (no data flows then; the conservative answer for `DirectOnly`).
    fn path(&self) -> PathKind {
        let paths = self.conn.paths();
        if paths.iter().any(|p| p.is_selected() && p.is_ip()) {
            PathKind::Direct
        } else {
            PathKind::Relayed
        }
    }

    /// TLS 1.3 exporter of the connection: two streams on one connection give the same bytes.
    fn export_keying_material(&self, label: &str, context: &[u8], out: &mut [u8]) -> TResult<()> {
        self.conn
            .export_keying_material(out, label.as_bytes(), context)
            .map_err(|_| TransportError::Other("keying material export failed".into()))
    }
}
