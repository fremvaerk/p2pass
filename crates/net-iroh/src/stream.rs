//! `IrohStream`: one bidirectional QUIC stream of a pooled connection.
//!
//! - Errors: noq's io errors carry kind `NotConnected` for a lost connection, which core's
//!   `classify` would turn into `Other`. So every noq error is mapped here, through
//!   [`transport_error`] (connection errors) and [`connect_error`] (dials), into
//!   `io_error(TransportError)`. A clean end of the peer's send half stays an end of file.
//! - Policy first: a connection that the path watcher stopped (it sets `ConnState`'s stop, then
//!   closes the connection locally) fails every poll with the stop's error: `RelayOnly` after a
//!   relay selection, `Closed` with no selected path. The stop is read before each poll and
//!   again on any error, because the local close itself reads as `LocallyClosed` → `Closed`, and
//!   a stall reads as `Timeout`.
//! - Write stall (1B carry-forward I4): a peer that stops reading but keeps the stream open still
//!   acknowledges packets, so the QUIC idle timeout never fires. A write that makes no progress
//!   for `IrohConfig::write_stall` fails with `Timeout`.
//! - Drop (connection model I1): the connection stays. The send half is finished and waits in a
//!   task for the peer's acknowledgement (at most [`FINISH_WAIT`]) before the connection's stream
//!   count goes down, so a last frame is not cut by the idle close. The receive half stops at
//!   once. A stream dropped without a clean `shutdown()` while its path is a relay path, or after
//!   a failed write (a stall `Timeout`, a stopped stream), is reset instead: an aborted
//!   session's buffered frames (a `DirectOnly` session stopped on a relay selection) do not
//!   cross the relay, and a failed session's queued data is discarded.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use iroh::endpoint::{
    ConnectError, ConnectingError, Connection, ConnectionError, ReadError, RecvStream, SendStream,
    VarInt, WriteError,
};
use p2pass_core::{PathKind, PeerId, Stream, TResult, TransportError, io_error};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::time::Sleep;

use crate::conn::{ConnState, StreamSlot};

/// How long a dropped stream waits for the peer to acknowledge its data (or to stop the stream)
/// before its connection's stream count goes down.
const FINISH_WAIT: Duration = Duration::from_secs(3);

/// The `TransportError` of a lost connection. `TimedOut` is a vanished peer (after the idle
/// timeout); a close by either side or a reset is `Closed`; the rest is a protocol failure.
pub(crate) fn transport_error(e: &ConnectionError) -> TransportError {
    match e {
        ConnectionError::TimedOut => TransportError::Timeout,
        ConnectionError::ApplicationClosed(_)
        | ConnectionError::ConnectionClosed(_)
        | ConnectionError::Reset
        | ConnectionError::LocallyClosed => TransportError::Closed,
        ConnectionError::TransportError(_)
        | ConnectionError::VersionMismatch
        | ConnectionError::CidsExhausted => TransportError::Other(e.to_string()),
    }
}

/// The `TransportError` of a failed dial: `Timeout` for a timed-out handshake, else
/// `Unreachable` (also without a connection error: no address, endpoint closed, self-connect).
pub(crate) fn connect_error(c: Option<&ConnectionError>) -> TransportError {
    match c {
        Some(ConnectionError::TimedOut) => TransportError::Timeout,
        _ => TransportError::Unreachable,
    }
}

/// The connection error inside a dial error, if there is one.
pub(crate) fn connection_error_of(e: &ConnectError) -> Option<&ConnectionError> {
    match e {
        ConnectError::Connection { source, .. }
        | ConnectError::Connecting {
            source: ConnectingError::ConnectionError { source, .. },
            ..
        } => Some(source),
        _ => None,
    }
}

fn read_error(e: &ReadError) -> TransportError {
    match e {
        ReadError::ConnectionLost(c) => transport_error(c),
        ReadError::Reset(_) | ReadError::ClosedStream => TransportError::Closed,
        // No 0-RTT here.
        ReadError::ZeroRttRejected => TransportError::Other(e.to_string()),
    }
}

fn write_error(e: &WriteError) -> TransportError {
    match e {
        WriteError::ConnectionLost(c) => transport_error(c),
        WriteError::Stopped(_) | WriteError::ClosedStream => TransportError::Closed,
        WriteError::ZeroRttRejected => TransportError::Other(e.to_string()),
    }
}

/// The io error of a failed stream poll: the stop's error on a stopped connection (`stopped`,
/// see `ConnState::stopped`), whatever the cause; else `e`.
fn stream_error(stopped: Option<TransportError>, e: TransportError) -> io::Error {
    io_error(stopped.unwrap_or(e))
}

/// The write-stall timer: armed at the first `Pending` after progress, dropped on progress.
struct Stall {
    limit: Duration,
    timer: Option<Pin<Box<Sleep>>>,
}

impl Stall {
    fn progress(&mut self) {
        self.timer = None;
    }

    /// Ready when `limit` has passed since the first `Pending` after the last progress. Polling
    /// the timer registers the waker, so the task wakes when it runs out (no busy loop).
    fn poll_expired(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let limit = self.limit;
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        ready!(timer.as_mut().poll(cx));
        self.timer = None;
        Poll::Ready(())
    }
}

/// One stream to a peer. Dropping it ends the stream, never the connection.
pub struct IrohStream {
    conn: Connection,
    /// `None` only inside `drop`, which moves it into the finish task.
    send: Option<SendStream>,
    recv: RecvStream,
    peer: PeerId,
    state: Arc<ConnState>,
    /// The connection's stream count; `None` only inside `drop`.
    slot: Option<StreamSlot>,
    /// `shutdown()` finished the send half.
    finished: bool,
    /// A write failed (`drop` then resets the send half).
    write_failed: bool,
    stall: Stall,
    /// The runtime the stream was made on; the finish task of `drop` runs there.
    runtime: Option<Handle>,
}

impl IrohStream {
    pub(crate) fn new(
        conn: Connection,
        send: SendStream,
        recv: RecvStream,
        peer: PeerId,
        slot: StreamSlot,
        write_stall: Duration,
    ) -> IrohStream {
        IrohStream {
            conn,
            send: Some(send),
            recv,
            peer,
            state: slot.state().clone(),
            slot: Some(slot),
            finished: false,
            write_failed: false,
            stall: Stall {
                limit: write_stall,
                timer: None,
            },
            runtime: Handle::try_current().ok(),
        }
    }

    fn fail(&self, e: TransportError) -> io::Error {
        stream_error(self.state.stopped(), e)
    }

    /// The stop's error, if the path watcher stopped the connection.
    fn stopped(&self) -> Option<io::Error> {
        self.state.stopped().map(io_error)
    }
}

impl AsyncRead for IrohStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.stopped() {
            return Poll::Ready(Err(e));
        }
        // noq's own method, for its typed error (its tokio impl gives a `NotConnected` io error).
        match RecvStream::poll_read(&mut this.recv, cx, buf.initialize_unfilled()) {
            // 0 bytes into a non-empty buffer: the peer finished its send half (end of file).
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(this.fail(read_error(&e)))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for IrohStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.stopped() {
            return Poll::Ready(Err(e));
        }
        let Some(send) = this.send.as_mut() else {
            return Poll::Ready(Err(this.fail(TransportError::Closed)));
        };
        // noq's own method, for its typed error.
        match SendStream::poll_write(Pin::new(send), cx, buf) {
            Poll::Ready(Ok(n)) => {
                this.stall.progress();
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => {
                this.stall.progress();
                this.write_failed = true;
                Poll::Ready(Err(this.fail(write_error(&e))))
            }
            // Flow control: the peer does not read (or not fast enough).
            Poll::Pending => {
                ready!(this.stall.poll_expired(cx));
                this.write_failed = true;
                Poll::Ready(Err(this.fail(TransportError::Timeout)))
            }
        }
    }

    /// noq sends written data without a flush.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.stopped() {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(()))
    }

    /// Finishes the send half (`SendStream::finish`). noq's finish never waits (the FIN is
    /// queued behind the data), so there is no stall to bound here; the peer's acknowledgement is
    /// awaited by `drop`. A second call is `Ok`.
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(e) = this.stopped() {
            return Poll::Ready(Err(e));
        }
        if this.finished {
            return Poll::Ready(Ok(()));
        }
        // On a lost connection finish() would queue a FIN that is never sent.
        if let Some(e) = this.conn.close_reason() {
            return Poll::Ready(Err(this.fail(transport_error(&e))));
        }
        let Some(send) = this.send.as_mut() else {
            return Poll::Ready(Err(this.fail(TransportError::Closed)));
        };
        match send.finish() {
            Ok(()) => {
                this.finished = true;
                Poll::Ready(Ok(()))
            }
            // Already finished or reset.
            Err(_) => Poll::Ready(Err(this.fail(write_error(&WriteError::ClosedStream)))),
        }
    }
}

impl Drop for IrohStream {
    /// Never closes the connection. If `shutdown()` did not finish the send half, finishes it on
    /// a direct path and resets it (code 0: unsent data is discarded) on a relay path or after a
    /// failed write. Then moves
    /// it into a task that waits for `SendStream::stopped()` (the peer acknowledged all stream
    /// data or the reset, or stopped the stream, or the connection is gone) for at most
    /// [`FINISH_WAIT`], and only then lowers the stream count (which can start the connection's
    /// idle timer). The receive half drops at once (noq sends STOP_SENDING if it was not read to
    /// the end). Without a runtime (shutdown) the count goes down at once.
    fn drop(&mut self) {
        let (Some(mut send), Some(slot)) = (self.send.take(), self.slot.take()) else {
            return;
        };
        if !self.finished {
            // Err: already finished or reset; nothing to do.
            if self.write_failed || self.state.path() == PathKind::Relayed {
                let _ = send.reset(VarInt::from_u32(0));
            } else {
                let _ = send.finish();
            }
        }
        match &self.runtime {
            // On a runtime that is shut down the task is dropped unpolled, which drops the slot.
            Some(runtime) => {
                runtime.spawn(async move {
                    let _ = tokio::time::timeout(FINISH_WAIT, send.stopped()).await;
                    drop(send);
                    drop(slot);
                });
            }
            None => {
                drop(send);
                drop(slot);
            }
        }
    }
}

impl Stream for IrohStream {
    /// The connection's remote endpoint id, checked by TLS.
    fn peer(&self) -> PeerId {
        self.peer
    }

    /// `Direct` when the connection's selected path (kept by the path watcher) is an IP path and
    /// the peer's last reported path is not a relay path; `Relayed` otherwise, also while no path
    /// is selected (the conservative answer for `DirectOnly`).
    fn path(&self) -> PathKind {
        self.state.path()
    }

    /// TLS 1.3 exporter of the connection: two streams on one connection give the same bytes.
    fn export_keying_material(&self, label: &str, context: &[u8], out: &mut [u8]) -> TResult<()> {
        self.conn
            .export_keying_material(out, label.as_bytes(), context)
            .map_err(|_| TransportError::Other("keying material export failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use iroh::endpoint::{
        ApplicationClose, ConnectionClose, ConnectionError, ReadError, TransportErrorCode, VarInt,
        WriteError,
    };
    use p2pass_core::testutil::record_of_wire_size;
    use p2pass_core::wire::{self, FRAME_LIMIT, Msg};
    use p2pass_core::{AddrHint, PathPolicy, Stream, Transport, TransportError, classify, codec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;
    use tokio::time::timeout;
    use zeroize::Zeroizing;

    use super::*;
    use crate::hints::decode_hint;
    use crate::{IrohConfig, IrohTransport, RelayChoice};

    /// Upper bound for one network step on localhost; a miss fails the test instead of stalling it.
    const WAIT: Duration = Duration::from_secs(10);
    const SAS_LABEL: &str = "p2pass/sas/v1";

    fn quic_close() -> ConnectionError {
        ConnectionError::ConnectionClosed(ConnectionClose::from(
            iroh::endpoint::TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "bad frame".into(),
            ),
        ))
    }

    fn app_close() -> ConnectionError {
        ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(0),
            reason: Default::default(),
        })
    }

    #[test]
    fn stream_errors_map_to_transport_errors() {
        use TransportError::{Closed, Other, RelayOnly, Timeout, Unreachable};

        let closed = [
            app_close(),
            quic_close(),
            ConnectionError::Reset,
            ConnectionError::LocallyClosed,
        ];
        let mut cases: Vec<(ConnectionError, TransportError)> =
            vec![(ConnectionError::TimedOut, Timeout)];
        cases.extend(closed.into_iter().map(|c| (c, Closed)));
        for c in [
            ConnectionError::VersionMismatch,
            ConnectionError::CidsExhausted,
            ConnectionError::TransportError(iroh::endpoint::TransportError::new(
                TransportErrorCode::PROTOCOL_VIOLATION,
                "bad frame".into(),
            )),
        ] {
            let text = c.to_string();
            cases.push((c, Other(text)));
        }
        for (c, want) in cases {
            assert_eq!(transport_error(&c), want, "{c}");
            // The same result through a read or a write error, and through `io::Error` + `classify`.
            let read = read_error(&ReadError::ConnectionLost(c.clone()));
            let write = write_error(&WriteError::ConnectionLost(c.clone()));
            assert_eq!(classify(&stream_error(None, read)), want, "read: {c}");
            assert_eq!(classify(&stream_error(None, write)), want, "write: {c}");
        }

        // Stream-level errors.
        assert_eq!(read_error(&ReadError::Reset(VarInt::from_u32(7))), Closed);
        assert_eq!(read_error(&ReadError::ClosedStream), Closed);
        assert_eq!(
            write_error(&WriteError::Stopped(VarInt::from_u32(0))),
            Closed
        );
        assert_eq!(write_error(&WriteError::ClosedStream), Closed);
        assert!(matches!(read_error(&ReadError::ZeroRttRejected), Other(_)));
        assert!(matches!(
            write_error(&WriteError::ZeroRttRejected),
            Other(_)
        ));
        for e in [Closed, Timeout, Other("x".into())] {
            assert_eq!(classify(&stream_error(None, e.clone())), e);
        }

        // Policy first: a violation closes the connection locally, which reads as LocallyClosed.
        let local = read_error(&ReadError::ConnectionLost(ConnectionError::LocallyClosed));
        assert_eq!(
            classify(&stream_error(Some(RelayOnly), local.clone())),
            RelayOnly
        );
        assert_eq!(classify(&stream_error(None, local)), Closed);
        assert_eq!(classify(&stream_error(Some(RelayOnly), Timeout)), RelayOnly);
        // A no-path stop (final review I1): `Closed`, also for a stall.
        assert_eq!(classify(&stream_error(Some(Closed), Timeout)), Closed);

        // Connect errors.
        assert_eq!(connect_error(Some(&ConnectionError::TimedOut)), Timeout);
        assert_eq!(connect_error(Some(&ConnectionError::Reset)), Unreachable);
        assert_eq!(connect_error(Some(&app_close())), Unreachable);
        assert_eq!(connect_error(None), Unreachable);
    }

    fn local_cfg() -> IrohConfig {
        IrohConfig {
            relay: RelayChoice::Disabled,
            mdns: false,
            pkarr_dns: false,
            allow_loopback: true,
            ..IrohConfig::default()
        }
    }

    /// `idle_timeout` 3 s, `keep_alive` 1 s.
    fn short_idle_cfg() -> IrohConfig {
        IrohConfig {
            idle_timeout: Duration::from_secs(3),
            keep_alive: Duration::from_secs(1),
            ..local_cfg()
        }
    }

    /// A transport bound to 127.0.0.1 only: no test traffic leaves the host.
    async fn local(cfg: IrohConfig) -> Arc<IrohTransport> {
        let secret = Zeroizing::new(iroh::SecretKey::generate().to_bytes());
        IrohTransport::bind_with(secret, cfg, |b| {
            b.clear_ip_transports().bind_addr("127.0.0.1:0").unwrap()
        })
        .await
        .unwrap()
    }

    fn hint(t: &IrohTransport) -> AddrHint {
        t.addr_hints().into_iter().next().expect("one hint")
    }

    /// A's stream to `to` (AllowRelay). A writes one byte so B's side exists; B accepts and reads it.
    async fn pair_with(
        a: &IrohTransport,
        to: PeerId,
        to_hint: AddrHint,
        b: Option<&IrohTransport>,
    ) -> (Box<dyn Stream>, Option<Box<dyn Stream>>) {
        let mut sa = timeout(WAIT, a.connect(to, Some(to_hint), PathPolicy::AllowRelay))
            .await
            .expect("connect in time")
            .expect("connect");
        sa.write_all(&[7]).await.unwrap();
        let Some(b) = b else { return (sa, None) };
        let (_, mut sb) = timeout(WAIT, b.accept())
            .await
            .expect("accept in time")
            .expect("accept");
        let mut one = [0u8; 1];
        timeout(WAIT, sb.read_exact(&mut one))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one, [7]);
        (sa, Some(sb))
    }

    async fn pair(a: &IrohTransport, b: &IrohTransport) -> (Box<dyn Stream>, Box<dyn Stream>) {
        let (sa, sb) = pair_with(a, b.local_peer_id(), hint(b), Some(b)).await;
        (sa, sb.expect("accepted"))
    }

    fn ekm(s: &dyn Stream) -> [u8; 32] {
        let mut out = [0u8; 32];
        s.export_keying_material(SAS_LABEL, &[9; 32], &mut out)
            .unwrap();
        out
    }

    /// 10 `Records` frames of 4 records of 60,000 wire bytes each, every frame close to FRAME_LIMIT.
    fn big_frames() -> Vec<Msg> {
        let records: Vec<_> = (0..40).map(|_| record_of_wire_size(60_000)).collect();
        let frames = wire::pack_records(&records, false);
        assert_eq!(frames.len(), 10);
        for f in &frames {
            let len = codec::to_canonical(f).unwrap().len();
            assert!(
                len > FRAME_LIMIT * 9 / 10 && len <= FRAME_LIMIT,
                "frame of {len} bytes"
            );
        }
        frames
    }

    async fn read_frame(s: &mut Box<dyn Stream>) -> Msg {
        match timeout(WAIT, wire::read_msg(s)).await {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => panic!("read_msg failed: {e}"),
            Err(_) => panic!("read_msg timed out"),
        }
    }

    /// Writes `out` and reads `expect` at the same time (the frames are larger than the stream's
    /// flow-control window, so one side writing everything first would block).
    async fn exchange(s: Box<dyn Stream>, out: &[Msg], expect: &[Msg]) {
        let (mut r, mut w) = tokio::io::split(s);
        let write = async {
            for m in out {
                wire::write_msg(&mut w, m).await.unwrap();
            }
        };
        let read = async {
            for (i, m) in expect.iter().enumerate() {
                let got = match wire::read_msg(&mut r).await {
                    Ok(got) => got,
                    Err(e) => panic!("frame {i}: {e}"),
                };
                // Not assert_eq: never print a Msg with Debug.
                assert!(got == *m, "frame {i} differs");
            }
        };
        tokio::join!(write, read);
    }

    async fn close_all(ts: &[&IrohTransport]) {
        for t in ts {
            t.close().await;
        }
    }

    #[tokio::test]
    async fn large_frames_cross_intact() {
        let a = local(local_cfg()).await;
        let b = local(local_cfg()).await;
        let (sa, sb) = pair(&a, &b).await;
        let (to_b, to_a) = (big_frames(), big_frames());
        timeout(WAIT, async {
            tokio::join!(exchange(sa, &to_b, &to_a), exchange(sb, &to_a, &to_b))
        })
        .await
        .expect("20 frames cross within 10 s");
        close_all(&[&a, &b]).await;
    }

    #[tokio::test]
    async fn last_frame_survives_drop() {
        let a = local(local_cfg()).await;
        let b = local(local_cfg()).await;
        let (mut sa, mut sb) = pair(&a, &b).await;
        let last = big_frames().swap_remove(0);
        // As core's `answer_and_close` and `End::Flush`: last frame, shutdown, drop at once.
        wire::write_msg(&mut sa, &last).await.unwrap();
        sa.shutdown().await.unwrap();
        drop(sa);
        assert!(read_frame(&mut sb).await == last, "the last frame differs");
        match timeout(WAIT, wire::read_msg(&mut sb)).await.unwrap() {
            Err(p2pass_core::Error::Transport(TransportError::Closed)) => {}
            Err(e) => panic!("expected the end of the stream, got {e}"),
            Ok(_) => panic!("expected the end of the stream, got a frame"),
        }
        // The drop did not close the connection: a second stream runs on it.
        assert_eq!(a.connection_count(b.local_peer_id()), 1);
        let (mut sa2, mut sb2) = pair(&a, &b).await;
        let done = Msg::Done { vector: vec![] };
        wire::write_msg(&mut sa2, &done).await.unwrap();
        assert!(read_frame(&mut sb2).await == done);
        assert_eq!(
            ekm(&*sb2),
            ekm(&*sb),
            "the second stream is on the first connection"
        );
        assert_eq!(a.connection_count(b.local_peer_id()), 1);
        close_all(&[&a, &b]).await;
    }

    #[tokio::test]
    async fn idle_stream_survives_keep_alive() {
        let a = local(short_idle_cfg()).await;
        let b = local(short_idle_cfg()).await;
        let (mut sa, mut sb) = pair(&a, &b).await;
        // More than 3 idle timeouts with no byte on the stream.
        tokio::time::sleep(Duration::from_secs(10)).await;
        let done = Msg::Done { vector: vec![] };
        wire::write_msg(&mut sa, &done).await.unwrap();
        assert!(read_frame(&mut sb).await == done);
        wire::write_msg(&mut sb, &done).await.unwrap();
        assert!(read_frame(&mut sa).await == done);
        close_all(&[&a, &b]).await;
    }

    /// B on its own runtime in a std thread: it accepts one stream, reads one byte, answers one
    /// byte, and keeps everything open until it is told to vanish. Then its runtime is shut down
    /// with `shutdown_background` and nothing of B is dropped, so no CONNECTION_CLOSE, no
    /// STOP_SENDING and no FIN ever leaves B.
    struct Remote {
        id: PeerId,
        hint: AddrHint,
        vanish: std::sync::mpsc::Sender<()>,
        gone: oneshot::Receiver<()>,
        thread: std::thread::JoinHandle<()>,
    }

    async fn remote(cfg: IrohConfig) -> Remote {
        let (vanish, vanish_rx) = std::sync::mpsc::channel::<()>();
        let (addr_tx, addr_rx) = oneshot::channel();
        let (gone_tx, gone) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let held = rt.block_on(async move {
                let b = local(cfg).await;
                addr_tx.send((b.local_peer_id(), hint(&b))).unwrap();
                let (_, mut sb) = timeout(WAIT, b.accept()).await.unwrap().unwrap();
                let mut one = [0u8; 1];
                sb.read_exact(&mut one).await.unwrap();
                sb.write_all(&[8]).await.unwrap();
                (b, sb)
            });
            vanish_rx.recv().unwrap();
            rt.shutdown_background();
            // B's handles are never dropped: a drop could send a close or need the runtime.
            std::mem::forget(held);
            gone_tx.send(()).unwrap();
        });
        let (id, hint) = timeout(WAIT, addr_rx).await.unwrap().unwrap();
        Remote {
            id,
            hint,
            vanish,
            gone,
            thread,
        }
    }

    impl Remote {
        /// A's stream to B, after one byte each way.
        async fn stream_from(&self, a: &IrohTransport) -> Box<dyn Stream> {
            let (mut sa, _) = pair_with(a, self.id, self.hint.clone(), None).await;
            let mut one = [0u8; 1];
            timeout(WAIT, sa.read_exact(&mut one))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(one, [8]);
            sa
        }

        async fn vanish(self) {
            self.vanish.send(()).unwrap();
            timeout(WAIT, self.gone).await.unwrap().unwrap();
            self.thread.join().unwrap();
        }
    }

    #[tokio::test]
    async fn vanished_peer_times_out() {
        let a = local(short_idle_cfg()).await;
        let b = remote(short_idle_cfg()).await;
        let mut sa = b.stream_from(&a).await;
        let read = tokio::spawn(async move {
            let mut one = [0u8; 1];
            sa.read_exact(&mut one).await.map(|_| ())
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        b.vanish().await;
        let gone = Instant::now();
        let err = timeout(Duration::from_secs(3 + 2), read)
            .await
            .expect("the read ends within 3 s + 2 s")
            .unwrap()
            .expect_err("the read fails");
        assert_eq!(classify(&err), TransportError::Timeout, "{err}");
        eprintln!("vanished peer: read failed after {:?}", gone.elapsed());
        a.close().await;
    }

    #[tokio::test]
    async fn stalled_reader_times_out_writer() {
        let stall = Duration::from_secs(2);
        let a = local(IrohConfig {
            write_stall: stall,
            ..local_cfg()
        })
        .await;
        let b = local(local_cfg()).await;
        let data = vec![0x5a_u8; 8 << 20];

        // B accepts and never reads.
        let (mut sa, sb) = pair(&a, &b).await;
        let mut written = 0;
        let mut progress = Instant::now();
        let err = timeout(Duration::from_secs(10), async {
            loop {
                match sa.write(&data[written..]).await {
                    Ok(n) => {
                        assert!(n > 0);
                        written += n;
                        progress = Instant::now();
                        assert!(
                            written < data.len(),
                            "8 MiB written to a peer that never reads"
                        );
                    }
                    Err(e) => return e,
                }
            }
        })
        .await
        .expect("the stalled write ends");
        let stalled = progress.elapsed();
        assert_eq!(classify(&err), TransportError::Timeout, "{err}");
        assert!(
            stalled >= stall - Duration::from_millis(100)
                && stalled <= stall + Duration::from_secs(1),
            "failed {stalled:?} after the last progress ({written} bytes written)"
        );
        eprintln!(
            "stalled reader: write failed {stalled:?} after the last progress ({written} bytes)"
        );
        drop((sa, sb));

        // Control: B reads everything as it comes; the same 8 MiB pass well within 5 s.
        let (mut sa, mut sb) = pair(&a, &b).await;
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 << 10];
            let mut total = 0;
            loop {
                match sb.read(&mut buf).await.unwrap() {
                    0 => return total,
                    n => total += n,
                }
            }
        });
        let start = Instant::now();
        timeout(Duration::from_secs(5), async {
            sa.write_all(&data).await.unwrap();
            sa.shutdown().await.unwrap();
        })
        .await
        .expect("8 MiB to a reading peer within 5 s");
        assert_eq!(timeout(WAIT, reader).await.unwrap().unwrap(), data.len());
        eprintln!("control: 8 MiB in {:?}", start.elapsed());
        close_all(&[&a, &b]).await;
    }

    /// A concrete `IrohStream` from A's pool to `to` (the tests above get `Box<dyn Stream>`).
    async fn open(a: &IrohTransport, to: PeerId, to_hint: &AddrHint) -> IrohStream {
        let addrs = decode_hint(to_hint, true).unwrap();
        let mut s = timeout(WAIT, a.pool.open_stream(to, addrs, PathPolicy::AllowRelay))
            .await
            .unwrap()
            .unwrap();
        s.write_all(&[7]).await.unwrap();
        s
    }

    /// A stopped connection's streams fail with the stop's error: `RelayOnly` for a relay
    /// violation, `Closed` with no selected path (final review I1); a plain local close is
    /// `Closed`.
    #[tokio::test]
    async fn stopped_connection_fails_with_the_stop_error() {
        use crate::path::Stop;

        let a = local(local_cfg()).await;
        let b = local(local_cfg()).await;
        for (stop, want) in [
            (None, TransportError::Closed),
            (Some(Stop::RelayOnly), TransportError::RelayOnly),
            (Some(Stop::NoPath), TransportError::Closed),
        ] {
            let mut s = open(&a, b.local_peer_id(), &hint(&b)).await;
            let (_, _sb) = timeout(WAIT, b.accept()).await.unwrap().unwrap();
            let (state, conn) = (s.state.clone(), s.conn.clone());
            let read = tokio::spawn(async move {
                let mut one = [0u8; 1];
                let res = s.read_exact(&mut one).await.map(|_| ());
                (res, s)
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            // What the watcher does: stop, then close the connection locally.
            if let Some(stop) = stop {
                state.set_stop(stop);
            }
            conn.close(VarInt::from_u32(0), b"");
            let (res, mut s) = timeout(WAIT, read).await.unwrap().unwrap();
            assert_eq!(classify(&res.unwrap_err()), want, "{stop:?}");
            assert_eq!(
                classify(&s.write(b"x").await.unwrap_err()),
                want,
                "{stop:?}"
            );
            assert_eq!(classify(&s.shutdown().await.unwrap_err()), want, "{stop:?}");
        }
        close_all(&[&a, &b]).await;
    }

    /// What the path watcher does on a relay selection for B (iroh applies it to every connection
    /// to B): the `DirectOnly` connection with a stream is violated and closed, the `AllowRelay`
    /// one goes on, and the peer's path is reported once. Localhost cannot make iroh move from an
    /// IP path to the relay, so the test calls the watcher's handler with the event's value.
    #[tokio::test]
    async fn relay_selection_closes_only_the_direct_only_connection() {
        use futures::StreamExt;

        use crate::path::{self, Selected};

        let a = local(local_cfg()).await;
        let b = local(local_cfg()).await;
        let pb = b.local_peer_id();
        let addrs = decode_hint(&hint(&b), true).unwrap();
        let mut events = a.events();
        let mut direct = timeout(
            WAIT,
            a.pool
                .open_stream(pb, addrs.clone(), PathPolicy::DirectOnly),
        )
        .await
        .unwrap()
        .unwrap();
        let mut relay = timeout(WAIT, a.pool.open_stream(pb, addrs, PathPolicy::AllowRelay))
            .await
            .unwrap()
            .unwrap();
        direct.write_all(&[1]).await.unwrap();
        relay.write_all(&[2]).await.unwrap();
        let mut on_b = Vec::new();
        for _ in 0..2 {
            let (_, mut s) = timeout(WAIT, b.accept()).await.unwrap().unwrap();
            let mut one = [0u8; 1];
            timeout(WAIT, s.read_exact(&mut one))
                .await
                .unwrap()
                .unwrap();
            on_b.push((one[0], s));
        }
        assert_eq!(direct.path(), PathKind::Direct);
        assert_eq!(a.connection_count(pb), 2);

        // The AllowRelay connection's watcher sees the selection first: the peer's report makes
        // the DirectOnly stream read `Relayed` before its own watcher ran (M1).
        path::on_selected(&a.pool, &relay.conn, &relay.state, pb, Selected::Relayed);
        assert_eq!(direct.path(), PathKind::Relayed);
        assert!(!direct.state.violated(), "its own watcher has not run yet");
        path::on_selected(&a.pool, &direct.conn, &direct.state, pb, Selected::Relayed);
        assert!(direct.state.violated());
        assert!(direct.conn.close_reason().is_some(), "closed");
        assert_eq!(
            classify(&direct.write(b"x").await.unwrap_err()),
            TransportError::RelayOnly
        );
        let mut one = [0u8; 1];
        assert_eq!(
            classify(&direct.read(&mut one).await.unwrap_err()),
            TransportError::RelayOnly
        );
        assert!(!relay.state.violated());
        assert_eq!(relay.path(), PathKind::Relayed);
        relay.write_all(&[3]).await.unwrap();
        let (_, on_relay) = on_b.iter_mut().find(|(i, _)| *i == 2).unwrap();
        timeout(WAIT, on_relay.read_exact(&mut one))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one, [3], "the AllowRelay stream goes on");
        // One report for the peer, though both connections saw the selection.
        let mut changes = Vec::new();
        while let Ok(Some(ev)) = timeout(Duration::from_millis(500), events.next()).await {
            changes.push(ev);
        }
        assert_eq!(
            changes,
            vec![p2pass_core::TransportEvent::PathChanged {
                peer: pb,
                path: PathKind::Relayed
            }]
        );
        let start = Instant::now();
        while a.connection_count(pb) != 1 {
            assert!(start.elapsed() < WAIT, "the violated connection is gone");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // I1: a DirectOnly connection whose only stream ended is closed on a relay selection too
        // (the stream was finished, not reset: its unacknowledged data could cross the relay).
        let c = local(local_cfg()).await;
        let pc = c.local_peer_id();
        let addrs = decode_hint(&hint(&c), true).unwrap();
        let mut used = timeout(WAIT, a.pool.open_stream(pc, addrs, PathPolicy::DirectOnly))
            .await
            .unwrap()
            .unwrap();
        used.write_all(&[4]).await.unwrap();
        let (conn, state) = (used.conn.clone(), used.state.clone());
        drop(used);
        let start = Instant::now();
        while state.stream_count() > 0 {
            assert!(start.elapsed() < WAIT, "the dropped stream ends");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        path::on_selected(&a.pool, &conn, &state, pc, Selected::Relayed);
        assert!(state.violated());
        assert!(conn.close_reason().is_some(), "closed");
        close_all(&[&a, &b, &c]).await;
    }

    /// Final review I1: no path selected on a used `DirectOnly` connection (the selected path
    /// was abandoned and no other path is selected yet, so QUIC may send on a backup path, the
    /// relay one too). The connection is closed and its streams fail with `Closed`, not
    /// `RelayOnly` (core must not mark the peer relay-only for a direct → direct switch); no
    /// `PathChanged` goes out; the next `connect` dials a new connection. An `AllowRelay`
    /// connection to the same peer goes on.
    #[tokio::test]
    async fn no_selected_path_closes_a_used_direct_only_connection() {
        use futures::StreamExt;

        use crate::path::{self, Selected};

        let a = local(local_cfg()).await;
        let b = local(local_cfg()).await;
        let pb = b.local_peer_id();
        let addrs = decode_hint(&hint(&b), true).unwrap();
        let mut events = a.events();
        let mut direct = timeout(
            WAIT,
            a.pool
                .open_stream(pb, addrs.clone(), PathPolicy::DirectOnly),
        )
        .await
        .unwrap()
        .unwrap();
        let mut relay = timeout(
            WAIT,
            a.pool
                .open_stream(pb, addrs.clone(), PathPolicy::AllowRelay),
        )
        .await
        .unwrap()
        .unwrap();
        direct.write_all(&[1]).await.unwrap();
        relay.write_all(&[2]).await.unwrap();
        let mut on_b = Vec::new();
        for _ in 0..2 {
            let (_, mut s) = timeout(WAIT, b.accept()).await.unwrap().unwrap();
            let mut one = [0u8; 1];
            timeout(WAIT, s.read_exact(&mut one))
                .await
                .unwrap()
                .unwrap();
            on_b.push((one[0], s));
        }
        assert_eq!(direct.path(), PathKind::Direct);

        path::on_selected(&a.pool, &relay.conn, &relay.state, pb, Selected::None);
        assert!(relay.conn.close_reason().is_none(), "AllowRelay goes on");
        path::on_selected(&a.pool, &direct.conn, &direct.state, pb, Selected::None);
        assert!(direct.conn.close_reason().is_some(), "closed");
        assert!(!direct.state.violated(), "no relay violation");
        assert_eq!(
            classify(&direct.write(b"x").await.unwrap_err()),
            TransportError::Closed
        );
        let mut one = [0u8; 1];
        assert_eq!(
            classify(&direct.read(&mut one).await.unwrap_err()),
            TransportError::Closed
        );
        relay.write_all(&[3]).await.unwrap();
        let (_, on_relay) = on_b.iter_mut().find(|(i, _)| *i == 2).unwrap();
        timeout(WAIT, on_relay.read_exact(&mut one))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one, [3], "the AllowRelay stream goes on");
        assert!(
            timeout(Duration::from_millis(500), events.next())
                .await
                .is_err(),
            "no PathChanged for no selected path"
        );
        // The next DirectOnly connect dials a new connection, on the direct path.
        let mut again = timeout(WAIT, a.pool.open_stream(pb, addrs, PathPolicy::DirectOnly))
            .await
            .unwrap()
            .unwrap();
        assert!(again.conn.stable_id() != direct.conn.stable_id());
        assert_eq!(again.path(), PathKind::Direct);
        again.write_all(&[4]).await.unwrap();
        let (_, mut s) = timeout(WAIT, b.accept()).await.unwrap().unwrap();
        timeout(WAIT, s.read_exact(&mut one))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one, [4]);
        close_all(&[&a, &b]).await;
    }

    /// S8: a relay selection on an incoming connection is reported once, the accepted stream
    /// reads `Relayed`, and the connection stays (incoming connections have no policy).
    #[tokio::test]
    async fn relay_selection_on_an_incoming_connection_is_reported() {
        use futures::StreamExt;

        use crate::path::{self, Selected};

        let a = local(local_cfg()).await;
        let b = local(local_cfg()).await;
        let pb = b.local_peer_id();
        let mut events = a.events();
        let mut sb = timeout(
            WAIT,
            b.connect(a.local_peer_id(), Some(hint(&a)), PathPolicy::DirectOnly),
        )
        .await
        .unwrap()
        .unwrap();
        sb.write_all(&[1]).await.unwrap();
        let (from, mut sa, in_flight) =
            timeout(WAIT, async { a.accepted.lock().await.recv().await })
                .await
                .unwrap()
                .unwrap();
        drop(in_flight);
        assert_eq!(from, pb);
        assert_eq!(sa.path(), PathKind::Direct);

        path::on_selected(&a.pool, &sa.conn, &sa.state, pb, Selected::Relayed);
        assert_eq!(sa.path(), PathKind::Relayed);
        assert!(!sa.state.violated());
        assert!(
            sa.conn.close_reason().is_none(),
            "an incoming connection stays"
        );
        let changes: Vec<_> = futures::stream::unfold(&mut events, |events| async move {
            match timeout(Duration::from_millis(500), events.next()).await {
                Ok(Some(ev)) => Some((ev, events)),
                _ => None,
            }
        })
        .collect()
        .await;
        assert_eq!(
            changes,
            vec![p2pass_core::TransportEvent::PathChanged {
                peer: pb,
                path: PathKind::Relayed
            }]
        );
        let mut one = [0u8; 1];
        timeout(WAIT, sa.read_exact(&mut one))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(one, [1]);
        close_all(&[&a, &b]).await;
    }

    /// M3: a stream dropped without `shutdown()` is reset on a relay path (its buffered frames do
    /// not cross the relay) and finished on a direct path; after a clean `shutdown()` it is
    /// finished on any path.
    #[tokio::test]
    async fn drop_resets_on_a_relay_path_unless_shut_down() {
        use crate::path::{self, Selected};

        let a = local(local_cfg()).await;
        let b = local(local_cfg()).await;
        let pb = b.local_peer_id();
        let b_hint = hint(&b);

        /// B's view of one stream: every byte to the end, or the error that ended it.
        async fn read_all(b: &IrohTransport) -> io::Result<Vec<u8>> {
            let (_, mut s) = timeout(WAIT, b.accept()).await.unwrap().unwrap();
            let mut all = Vec::new();
            timeout(WAIT, s.read_to_end(&mut all))
                .await
                .expect("the stream ends")
                .map(|_| all)
        }

        // Direct path, no shutdown: finished, B reads everything and the end.
        let mut s = open(&a, pb, &b_hint).await;
        s.write_all(b"direct").await.unwrap();
        drop(s);
        assert_eq!(read_all(&b).await.unwrap(), b"\x07direct");

        // The peer's path is a relay path now (as the watcher records it; AllowRelay: no
        // violation).
        let s = open(&a, pb, &b_hint).await;
        path::on_selected(&a.pool, &s.conn, &s.state, pb, Selected::Relayed);
        assert_eq!(s.path(), PathKind::Relayed);
        assert!(!s.state.violated());
        // Relay path, no shutdown: reset, B never sees an end of stream.
        let mut s2 = s;
        s2.write_all(b"relay").await.unwrap();
        drop(s2);
        let err = read_all(&b).await.expect_err("reset, not finished");
        assert_eq!(classify(&err), TransportError::Closed, "{err}");

        // Relay path after a clean shutdown: finished.
        let mut s = open(&a, pb, &b_hint).await;
        s.write_all(b"clean").await.unwrap();
        s.shutdown().await.unwrap();
        drop(s);
        assert_eq!(read_all(&b).await.unwrap(), b"\x07clean");
        close_all(&[&a, &b]).await;
    }

    /// Final review M2: a stream whose write failed (here the stall `Timeout`: the peer stopped
    /// reading) is reset when it is dropped, not finished, also on a direct path: the session
    /// failed, so its queued data is discarded and the peer never reads an end of stream.
    #[tokio::test]
    async fn drop_after_a_write_error_resets() {
        let a = local(IrohConfig {
            write_stall: Duration::from_secs(1),
            ..local_cfg()
        })
        .await;
        let b = local(local_cfg()).await;
        let (mut sa, mut sb) = pair(&a, &b).await;
        assert_eq!(sa.path(), PathKind::Direct);
        let data = vec![0x5a_u8; 8 << 20];
        let err = timeout(WAIT, async {
            loop {
                if let Err(e) = sa.write(&data).await {
                    return e;
                }
            }
        })
        .await
        .expect("the stalled write ends");
        assert_eq!(classify(&err), TransportError::Timeout, "{err}");
        drop(sa);
        let mut all = Vec::new();
        let read = timeout(WAIT, sb.read_to_end(&mut all))
            .await
            .expect("B's read ends");
        let err = read.expect_err("reset, not finished");
        assert_eq!(classify(&err), TransportError::Closed, "{err}");
        close_all(&[&a, &b]).await;
    }

    #[tokio::test]
    async fn dropped_stream_waits_at_most_3_s_for_the_ack() {
        let a = local(local_cfg()).await;
        let b = remote(local_cfg()).await;
        let (id, b_hint) = (b.id, b.hint.clone());
        let mut first = open(&a, id, &b_hint).await;
        let mut one = [0u8; 1];
        timeout(WAIT, first.read_exact(&mut one))
            .await
            .unwrap()
            .unwrap();
        let state = first.state.clone();
        drop(first);
        // An acknowledged stream ends at once (localhost: milliseconds).
        let dropped = Instant::now();
        while state.stream_count() > 0 {
            assert!(
                dropped.elapsed() < Duration::from_secs(2),
                "an acknowledged stream ends at once"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        b.vanish().await;

        // B acknowledges nothing now: the dropped stream holds its count for 3 s, not longer.
        let mut s = open(&a, id, &b_hint).await;
        s.write_all(&[1; 1000]).await.unwrap();
        assert_eq!(state.stream_count(), 1);
        drop(s);
        let dropped = Instant::now();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(state.stream_count(), 1, "waits for the ack");
        while state.stream_count() > 0 {
            assert!(
                dropped.elapsed() < Duration::from_secs(4),
                "still counted after 4 s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(dropped.elapsed() >= FINISH_WAIT - Duration::from_millis(100));

        // Without a runtime the count goes down at once; a drop never closes the connection.
        let mut s = open(&a, id, &b_hint).await;
        let conn = s.conn.clone();
        s.runtime = None;
        assert_eq!(state.stream_count(), 1);
        drop(s);
        assert_eq!(state.stream_count(), 0);
        assert!(conn.close_reason().is_none());
        assert_eq!(a.connection_count(id), 1);
        a.close().await;
    }
}
