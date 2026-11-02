//! In-memory [`Transport`] for tests (feature `mem-transport`, also on under `cfg(test)`).
//!
//! A [`MemNetwork`] is a set of peers. [`MemNetwork::transport`] gives one peer's endpoint. The
//! test drives the network through the `MemNetwork` handle: path, partition, byte cut and Local
//! Network permission. All state lives behind one `std::sync::Mutex`, never held across an
//! `.await`. Nothing here sleeps or reads a clock, so a test is deterministic.
//!
//! Behaviour that a test can rely on:
//! - A stream is one `tokio::io::duplex(64 * 1024)` pair. Every `poll_read`, `poll_write`,
//!   `poll_flush` and `poll_shutdown` first checks the link state of the two peers. A pending
//!   read or write is woken when that state changes, so a reader blocked on an idle stream sees
//!   a partition at once.
//! - [`MemNetwork::set_reachable`]`(.., false)` kills every stream open at that moment. The stream
//!   stays dead after `set_reachable(.., true)`; only a new `connect` works again. A real
//!   connection does not come back either, and it makes the result independent of whether
//!   anybody polled the stream during the partition.
//! - [`MemNetwork::set_path`]`(.., Relayed)` kills in the same way every dialer end that was opened
//!   under `DirectOnly` (`RelayOnly`). The accepting end has no policy, so it never fails for this.
//! - A cut counts the bytes written by both ends of the one stream together.
//! - Events are not replayed: `events()` is a new subscription that sees what happens after the
//!   call. `PathChanged` and `ConnectionLost` go out on every call of the setter, to both peers.

use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{broadcast, mpsc};

use super::{
    AddrHint, PathKind, PathPolicy, PeerId, Stream, TResult, Topic, Transport, TransportError,
    TransportEvent, io_error,
};

/// Capacity of the pipe of one direction of a stream.
const PIPE_CAPACITY: usize = 64 * 1024;
/// Capacity of one peer's event channel. A slower subscriber skips the oldest events.
const EVENT_CAPACITY: usize = 1024;

type AcceptQueue = Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<(PeerId, MemStream)>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The two peers of a link in a fixed order, so `{a, b}` and `{b, a}` are the same link.
fn pair_key(a: PeerId, b: PeerId) -> (PeerId, PeerId) {
    if a <= b { (a, b) } else { (b, a) }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Dir {
    Read,
    Write,
}

/// State of the link between two peers, shared by all streams between them.
struct LinkState {
    path: PathKind,
    reachable: bool,
    /// Grows on every `set_reachable(false)`. A stream is dead when it was opened in an earlier epoch.
    down_epoch: u64,
    /// Grows on every `set_path(Relayed)`. A `DirectOnly` dialer end is dead when it was opened in an earlier epoch.
    relay_epoch: u64,
    /// Byte limit for the next stream, taken by `connect`.
    pending_cut: Option<usize>,
    /// Tasks that wait on a stream of this link, by (stream end, direction).
    wakers: HashMap<(u64, Dir), Waker>,
}

impl LinkState {
    fn new() -> LinkState {
        LinkState {
            path: PathKind::Direct,
            reachable: true,
            down_epoch: 0,
            relay_epoch: 0,
            pending_cut: None,
            wakers: HashMap::new(),
        }
    }
}

struct PeerState {
    accept_tx: mpsc::UnboundedSender<(PeerId, MemStream)>,
    accept_rx: AcceptQueue,
    events: broadcast::Sender<TransportEvent>,
    topics: HashSet<Topic>,
}

impl PeerState {
    fn new() -> PeerState {
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        PeerState {
            accept_tx,
            accept_rx: Arc::new(tokio::sync::Mutex::new(accept_rx)),
            events: broadcast::channel(EVENT_CAPACITY).0,
            topics: HashSet::new(),
        }
    }
}

#[derive(Default)]
struct NetState {
    links: HashMap<(PeerId, PeerId), LinkState>,
    peers: HashMap<PeerId, PeerState>,
    next_stream_id: u64,
}

impl NetState {
    fn link_mut(&mut self, a: PeerId, b: PeerId) -> &mut LinkState {
        self.links
            .entry(pair_key(a, b))
            .or_insert_with(LinkState::new)
    }

    /// Sends an event to one peer's subscribers. A peer without a transport or without subscribers hears nothing.
    fn emit(&self, to: PeerId, event: TransportEvent) {
        if let Some(peer) = self.peers.get(&to) {
            let _ = peer.events.send(event);
        }
    }

    /// A `MemTransport` exists only for a peer that `MemNetwork::transport` registered, and a peer stays.
    fn peer_mut(&mut self, peer: PeerId) -> &mut PeerState {
        self.peers
            .get_mut(&peer)
            .expect("a MemTransport belongs to a registered peer")
    }

    /// Removes the waiting tasks of a link. Wake them after the lock is released.
    fn take_wakers(&mut self, a: PeerId, b: PeerId) -> Vec<Waker> {
        std::mem::take(&mut self.link_mut(a, b).wakers)
            .into_values()
            .collect()
    }
}

fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

/// A set of in-memory peers and the links between them.
#[derive(Clone, Default)]
pub struct MemNetwork {
    state: Arc<Mutex<NetState>>,
}

impl MemNetwork {
    pub fn new() -> MemNetwork {
        MemNetwork::default()
    }

    /// The endpoint of `peer`. The peer exists from now on. A second call for the same peer gives
    /// another handle to the same endpoint (same topics, same accept queue).
    pub fn transport(&self, peer: PeerId) -> Arc<MemTransport> {
        let mut net = lock(&self.state);
        let accept_rx = net
            .peers
            .entry(peer)
            .or_insert_with(PeerState::new)
            .accept_rx
            .clone();
        Arc::new(MemTransport {
            peer,
            net: self.state.clone(),
            accept_rx,
        })
    }

    /// Sets the path between `a` and `b` (default `Direct`). It applies to open streams too.
    /// Both peers get `PathChanged`. Setting `Relayed` kills the `DirectOnly` dialer ends open now.
    pub fn set_path(&self, a: PeerId, b: PeerId, path: PathKind) {
        let wakers = {
            let mut net = lock(&self.state);
            let link = net.link_mut(a, b);
            link.path = path;
            if path == PathKind::Relayed {
                link.relay_epoch += 1;
            }
            net.emit(a, TransportEvent::PathChanged { peer: b, path });
            net.emit(b, TransportEvent::PathChanged { peer: a, path });
            net.take_wakers(a, b)
        };
        wake_all(wakers);
    }

    /// `false`: `connect` between `a` and `b` fails `Unreachable`, every open stream between them
    /// fails `Closed` for good, and both peers get `ConnectionLost`. `true`: `connect` works again.
    pub fn set_reachable(&self, a: PeerId, b: PeerId, up: bool) {
        let wakers = {
            let mut net = lock(&self.state);
            let link = net.link_mut(a, b);
            link.reachable = up;
            if !up {
                link.down_epoch += 1;
                net.emit(a, TransportEvent::ConnectionLost { peer: b });
                net.emit(b, TransportEvent::ConnectionLost { peer: a });
            }
            net.take_wakers(a, b)
        };
        wake_all(wakers);
    }

    /// The next stream opened between `a` and `b` fails `Closed` once `n` bytes have been written
    /// to it, counted over both directions together. The write that crosses the limit is cut short
    /// at the limit. The bytes written before the cut are still delivered. After that, the reads
    /// of the stream fail `Closed` (not end of file). Every byte before the cut is delivered, also when
    /// the reader's task has used up its tokio cooperative budget. The limit is used up by that stream:
    /// the stream after it has none. A `connect` that fails does not use it up.
    pub fn cut_after_bytes(&self, a: PeerId, b: PeerId, n: usize) {
        lock(&self.state).link_mut(a, b).pending_cut = Some(n);
    }

    /// `peer`, and only `peer`, gets `TransportEvent::LanBlocked { blocked }`.
    pub fn set_lan_blocked(&self, peer: PeerId, blocked: bool) {
        lock(&self.state).emit(peer, TransportEvent::LanBlocked { blocked });
    }

    /// `to`, and only `to`, gets `TransportEvent::PeerSeen { peer: seen, topic }`, as from a LAN
    /// announcement, which anyone can send with any id.
    pub fn announce(&self, to: PeerId, seen: PeerId, topic: Option<Topic>) {
        lock(&self.state).emit(to, TransportEvent::PeerSeen { peer: seen, topic });
    }
}

/// One peer's endpoint of a [`MemNetwork`].
pub struct MemTransport {
    peer: PeerId,
    net: Arc<Mutex<NetState>>,
    accept_rx: AcceptQueue,
}

impl MemTransport {
    fn connect_now(&self, peer: PeerId, policy: PathPolicy) -> TResult<Box<dyn Stream>> {
        let mut net = lock(&self.net);
        if !net.peers.contains_key(&peer) {
            return Err(TransportError::Unreachable);
        }
        let link = net.link_mut(self.peer, peer);
        if !link.reachable {
            return Err(TransportError::Unreachable);
        }
        if policy == PathPolicy::DirectOnly && link.path == PathKind::Relayed {
            return Err(TransportError::RelayOnly);
        }
        let cut = link.pending_cut.take();
        let (down_epoch, relay_epoch) = (link.down_epoch, link.relay_epoch);
        let (dialer_id, accepter_id) = (net.next_stream_id, net.next_stream_id + 1);
        net.next_stream_id += 2;

        let mut conn_secret = [0u8; 32];
        OsRng.fill_bytes(&mut conn_secret);
        let conn = Arc::new(Conn {
            secret: conn_secret,
            flow: Mutex::new(Flow {
                left: cut,
                unread: [0; 2],
            }),
        });
        let (dialer_io, accepter_io) = tokio::io::duplex(PIPE_CAPACITY);
        let end = |io, side, local, remote, id, direct_only| MemStream {
            net: self.net.clone(),
            conn: conn.clone(),
            io,
            side,
            local,
            remote,
            id,
            direct_only,
            down_epoch,
            relay_epoch,
        };
        let dialer = end(
            dialer_io,
            0,
            self.peer,
            peer,
            dialer_id,
            policy == PathPolicy::DirectOnly,
        );
        let accepter = end(accepter_io, 1, peer, self.peer, accepter_id, false);
        // The accepting end is dropped after the lock is released if the queue refuses it
        // (its `Drop` takes the same lock). The queue lives as long as the network, so it does not.
        let queued = net.peers[&peer].accept_tx.send((self.peer, accepter));
        drop(net);
        queued.map_err(|_| TransportError::Unreachable)?;
        Ok(Box::new(dialer))
    }

    /// Whether this peer has joined `topic` (and not left it).
    #[cfg(test)]
    pub(crate) fn has_topic(&self, topic: Topic) -> bool {
        lock(&self.net).peer_mut(self.peer).topics.contains(&topic)
    }

    fn join_now(&self, topic: Topic) {
        let mut net = lock(&self.net);
        if !net.peer_mut(self.peer).topics.insert(topic) {
            return;
        }
        let mut others: Vec<PeerId> = net
            .peers
            .iter()
            .filter(|(peer, state)| **peer != self.peer && state.topics.contains(&topic))
            .map(|(peer, _)| *peer)
            .collect();
        others.sort();
        for other in others {
            net.emit(
                self.peer,
                TransportEvent::PeerSeen {
                    peer: other,
                    topic: Some(topic),
                },
            );
            net.emit(
                other,
                TransportEvent::PeerSeen {
                    peer: self.peer,
                    topic: Some(topic),
                },
            );
        }
    }
}

impl Transport for MemTransport {
    fn local_peer_id(&self) -> PeerId {
        self.peer
    }

    fn addr_hints(&self) -> Vec<AddrHint> {
        vec![AddrHint(self.peer.0.to_vec())]
    }

    /// Joining a topic that has been joined already does nothing. Otherwise this peer and every
    /// other peer on the topic get `PeerSeen` for each other, whatever the state of the link.
    async fn join_topic(&self, topic: Topic) -> TResult<()> {
        self.join_now(topic);
        Ok(())
    }

    async fn leave_topic(&self, topic: Topic) -> TResult<()> {
        lock(&self.net).peer_mut(self.peer).topics.remove(&topic);
        Ok(())
    }

    /// Completes at once; it does not wait for the peer to `accept`. The address hint is ignored.
    async fn connect(
        &self,
        peer: PeerId,
        _addr_hint: Option<AddrHint>,
        policy: PathPolicy,
    ) -> TResult<Box<dyn Stream>> {
        self.connect_now(peer, policy)
    }

    async fn accept(&self) -> TResult<(PeerId, Box<dyn Stream>)> {
        let mut queue = self.accept_rx.lock().await;
        match queue.recv().await {
            Some((dialer, stream)) => Ok((dialer, Box::new(stream))),
            None => Err(TransportError::Closed),
        }
    }

    fn events(&self) -> impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static {
        let rx = lock(&self.net).peer_mut(self.peer).events.subscribe();
        Box::pin(futures::stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(event) => return Some((event, rx)),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }))
    }
}

/// What the two ends of one connection share.
struct Conn {
    /// The secret of the "TLS session" behind `export_keying_material`.
    secret: [u8; 32],
    flow: Mutex<Flow>,
}

/// The byte accounting of one connection. It sits under one lock, and a write holds that lock
/// while its bytes enter the pipe, so the counts always agree with the pipes.
struct Flow {
    /// Bytes that may still be written, both directions together. `Some(0)`: cut. `None`: no limit.
    left: Option<usize>,
    /// Bytes written to the pipe of each direction and not read yet. The index is the side of the
    /// writer (0 dialer, 1 accepter).
    unread: [usize; 2],
}

impl Conn {
    fn is_cut(&self) -> bool {
        lock(&self.flow).left == Some(0)
    }
}

/// One end of an in-memory stream.
pub struct MemStream {
    net: Arc<Mutex<NetState>>,
    conn: Arc<Conn>,
    io: DuplexStream,
    /// 0 for the dialer end, 1 for the accepting end.
    side: usize,
    local: PeerId,
    remote: PeerId,
    /// Identifies this end in the waker table of the link.
    id: u64,
    /// This is a dialer end opened with `DirectOnly`. The accepting end has no policy.
    direct_only: bool,
    /// The epochs of the link when the stream was opened.
    down_epoch: u64,
    relay_epoch: u64,
}

impl MemStream {
    /// Fails if the link state kills this stream. Otherwise remembers the waker of `cx`, so that
    /// a later state change wakes the task. The check and the registration happen under one lock,
    /// so no change is missed between them.
    fn check_link(&self, cx: &mut Context<'_>, dir: Dir) -> io::Result<()> {
        let key = (self.id, dir);
        let stale;
        {
            let mut net = lock(&self.net);
            let link = net.link_mut(self.local, self.remote);
            if link.down_epoch != self.down_epoch {
                return Err(io_error(TransportError::Closed));
            }
            if self.direct_only && link.relay_epoch != self.relay_epoch {
                return Err(io_error(TransportError::RelayOnly));
            }
            let current = link
                .wakers
                .get(&key)
                .is_some_and(|w| w.will_wake(cx.waker()));
            stale = if current {
                None
            } else {
                link.wakers.insert(key, cx.waker().clone())
            };
        }
        // A replaced waker is dropped here, with the lock released: dropping the last
        // reference to a task can drop a stream, and the stream's `Drop` takes the lock.
        drop(stale);
        Ok(())
    }

    /// `check_link`, and the stream must not be cut.
    fn check_writable(&self, cx: &mut Context<'_>) -> io::Result<()> {
        self.check_link(cx, Dir::Write)?;
        if self.conn.is_cut() {
            return Err(io_error(TransportError::Closed));
        }
        Ok(())
    }

    /// Wakes every task that waits on a stream of this link, for example after a cut.
    fn wake_link(&self) {
        let wakers = lock(&self.net).take_wakers(self.local, self.remote);
        wake_all(wakers);
    }
}

impl Drop for MemStream {
    fn drop(&mut self) {
        let (read, write);
        {
            let mut net = lock(&self.net);
            let link = net.link_mut(self.local, self.remote);
            read = link.wakers.remove(&(self.id, Dir::Read));
            write = link.wakers.remove(&(self.id, Dir::Write));
        }
        // Dropped with the lock released, as in `check_link`.
        drop((read, write));
    }
}

impl AsyncRead for MemStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(e) = this.check_link(cx, Dir::Read) {
            return Poll::Ready(Err(e));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.io).poll_read(cx, buf);
        let got = buf.filled().len() - before;
        let mut flow = lock(&this.conn.flow);
        if got > 0 {
            flow.unread[1 - this.side] -= got;
            return result;
        }
        if buf.remaining() == 0 || flow.left != Some(0) || matches!(result, Poll::Ready(Err(_))) {
            return result;
        }
        // Cut. The pipe may refuse to hand out bytes it holds: `Pending` without an empty
        // pipe is the tokio cooperative budget, which is used up per task, not per stream. Keep
        // that `Pending` (the budget wakes the task) until every byte before the cut is read.
        // Then fail, never wait and never end of file.
        if result.is_pending() && flow.unread[1 - this.side] > 0 {
            return Poll::Pending;
        }
        Poll::Ready(Err(io_error(TransportError::Closed)))
    }
}

impl AsyncWrite for MemStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(e) = this.check_link(cx, Dir::Write) {
            return Poll::Ready(Err(e));
        }
        // The lock stays held while the bytes enter the pipe: the counts and the pipe agree.
        let mut flow = lock(&this.conn.flow);
        let limit = match flow.left {
            Some(0) => return Poll::Ready(Err(io_error(TransportError::Closed))),
            Some(left) => left.min(data.len()),
            None => data.len(),
        };
        let result = Pin::new(&mut this.io).poll_write(cx, &data[..limit]);
        if let Poll::Ready(Ok(n)) = &result {
            flow.unread[this.side] += n;
            if let Some(left) = flow.left.as_mut() {
                *left -= n;
                if *left == 0 {
                    drop(flow);
                    this.wake_link();
                }
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(e) = this.check_writable(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(e) = this.check_writable(cx) {
            return Poll::Ready(Err(e));
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl Stream for MemStream {
    fn peer(&self) -> PeerId {
        self.remote
    }

    fn path(&self) -> PathKind {
        lock(&self.net).link_mut(self.local, self.remote).path
    }

    /// HKDF-SHA256 with no salt, the connection secret as key material and `label || 0x00 || context`
    /// as info. Both ends of one connection get the same bytes; another connection gets other bytes.
    fn export_keying_material(&self, label: &str, context: &[u8], out: &mut [u8]) -> TResult<()> {
        let mut info = Vec::with_capacity(label.len() + 1 + context.len());
        info.extend_from_slice(label.as_bytes());
        info.push(0);
        info.extend_from_slice(context);
        Hkdf::<Sha256>::new(None, &self.conn.secret)
            .expand(&info, out)
            .map_err(|_| TransportError::Other("keying material too long".into()))
    }
}

#[cfg(test)]
mod tests {
    use std::pin::{Pin, pin};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Waker};

    use futures::StreamExt;
    use futures::task::ArcWake;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::transport::classify;

    fn peer(n: u8) -> PeerId {
        PeerId([n; 32])
    }

    fn topic(n: u8) -> Topic {
        Topic([n; 32])
    }

    /// Two peers, `a` and `b`, with their transports.
    struct Pair {
        net: MemNetwork,
        a: PeerId,
        b: PeerId,
        ta: Arc<MemTransport>,
        tb: Arc<MemTransport>,
    }

    fn pair() -> Pair {
        let net = MemNetwork::new();
        let (a, b) = (peer(1), peer(2));
        let (ta, tb) = (net.transport(a), net.transport(b));
        Pair { net, a, b, ta, tb }
    }

    /// Opens one stream a -> b. Returns the dialer end and the accepted end.
    async fn open(p: &Pair, policy: PathPolicy) -> (Box<dyn Stream>, Box<dyn Stream>) {
        let dialer = p.ta.connect(p.b, None, policy).await.unwrap();
        let (from, accepted) = p.tb.accept().await.unwrap();
        assert_eq!(from, p.a);
        (dialer, accepted)
    }

    /// A waker that only records that it was woken.
    struct Flag(AtomicBool);

    impl ArcWake for Flag {
        fn wake_by_ref(arc: &Arc<Self>) {
            arc.0.store(true, Ordering::SeqCst);
        }
    }

    struct Probe {
        flag: Arc<Flag>,
        waker: Waker,
    }

    impl Probe {
        fn new() -> Probe {
            let flag = Arc::new(Flag(AtomicBool::new(false)));
            let waker = futures::task::waker(flag.clone());
            Probe { flag, waker }
        }

        fn cx(&self) -> Context<'_> {
            Context::from_waker(&self.waker)
        }

        /// True if the waker ran since the last call.
        fn woken(&self) -> bool {
            self.flag.0.swap(false, Ordering::SeqCst)
        }
    }

    fn poll_read_once(s: &mut Box<dyn Stream>, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut buf = [0u8; 16];
        let mut rb = ReadBuf::new(&mut buf);
        AsyncRead::poll_read(Pin::new(s), cx, &mut rb).map_ok(|()| rb.filled().len())
    }

    fn poll_write_once(
        s: &mut Box<dyn Stream>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(s), cx, data)
    }

    /// The event stream has nothing to yield right now.
    async fn assert_quiet(events: &mut (impl futures::Stream<Item = TransportEvent> + Unpin)) {
        assert!(futures::poll!(events.next()).is_pending());
    }

    #[tokio::test]
    async fn connect_accept_echo() {
        let p = pair();
        assert_eq!(p.ta.local_peer_id(), p.a);
        assert_eq!(p.ta.addr_hints(), vec![AddrHint(p.a.0.to_vec())]);
        let (mut dialer, mut accepted) = open(&p, PathPolicy::DirectOnly).await;
        assert_eq!(dialer.peer(), p.b);
        assert_eq!(accepted.peer(), p.a);
        assert_eq!(dialer.path(), PathKind::Direct);
        assert_eq!(accepted.path(), PathKind::Direct);

        let echo = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            accepted.read_exact(&mut buf).await.unwrap();
            accepted.write_all(&buf).await.unwrap();
            accepted.flush().await.unwrap();
            accepted
        });
        dialer.write_all(b"hello").await.unwrap();
        dialer.flush().await.unwrap();
        let mut back = [0u8; 5];
        dialer.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello");

        // A dropped end is a clean end of file for the other end.
        let mut accepted = echo.await.unwrap();
        drop(dialer);
        assert_eq!(accepted.read(&mut back).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn connect_to_a_peer_without_transport_is_unreachable() {
        let p = pair();
        let err =
            p.ta.connect(peer(9), None, PathPolicy::AllowRelay)
                .await
                .err();
        assert_eq!(err, Some(TransportError::Unreachable));
    }

    #[tokio::test]
    async fn ekm_equal_on_both_ends_and_differs_per_connection() {
        let p = pair();
        let (d1, s1) = open(&p, PathPolicy::DirectOnly).await;
        let (d2, s2) = open(&p, PathPolicy::DirectOnly).await;
        let ekm = |s: &dyn Stream, label: &str, ctx: &[u8], len: usize| {
            let mut out = vec![0u8; len];
            s.export_keying_material(label, ctx, &mut out).unwrap();
            out
        };
        let label = "p2pass/sas/v1";
        let k1 = ekm(&*d1, label, b"vault", 32);
        assert_ne!(k1, vec![0u8; 32]);
        assert_eq!(k1, ekm(&*s1, label, b"vault", 32));
        let k2 = ekm(&*d2, label, b"vault", 32);
        assert_eq!(k2, ekm(&*s2, label, b"vault", 32));
        assert_ne!(k1, k2);

        // The label and the context both count, and a zero byte separates them.
        assert_ne!(k1, ekm(&*d1, "p2pass/sas/v2", b"vault", 32));
        assert_ne!(k1, ekm(&*d1, label, b"other", 32));
        assert_ne!(ekm(&*d1, "ab", b"c", 32), ekm(&*d1, "a", b"bc", 32));

        // Any output length works; HKDF output of a given length is a prefix of a longer one.
        let long = ekm(&*d1, label, b"vault", 64);
        assert_eq!(long.len(), 64);
        assert_eq!(&long[..32], &k1[..]);
        assert_eq!(ekm(&*s1, label, b"vault", 64), long);
        let mut too_long = vec![0u8; 255 * 32 + 1];
        assert!(matches!(
            d1.export_keying_material(label, b"vault", &mut too_long),
            Err(TransportError::Other(_))
        ));
    }

    #[tokio::test]
    async fn direct_only_refuses_relayed_path() {
        let p = pair();
        p.net.set_path(p.a, p.b, PathKind::Relayed);
        assert_eq!(
            p.ta.connect(p.b, None, PathPolicy::DirectOnly).await.err(),
            Some(TransportError::RelayOnly)
        );
        // The refused connection left nothing in the accept queue.
        assert!(futures::poll!(pin!(p.tb.accept())).is_pending());
    }

    #[tokio::test]
    async fn allow_relay_connects_on_relayed_path() {
        let p = pair();
        p.net.set_path(p.b, p.a, PathKind::Relayed); // argument order does not matter
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        assert_eq!(dialer.path(), PathKind::Relayed);
        assert_eq!(accepted.path(), PathKind::Relayed);
        dialer.write_all(b"via relay").await.unwrap();
        let mut got = [0u8; 9];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"via relay");

        // The path may change back and forth; an AllowRelay stream never fails for it.
        p.net.set_path(p.a, p.b, PathKind::Direct);
        assert_eq!(dialer.path(), PathKind::Direct);
        accepted.write_all(b"direct").await.unwrap();
        let mut got = [0u8; 6];
        dialer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"direct");
    }

    #[tokio::test]
    async fn path_change_breaks_direct_only_stream() {
        let p = pair();
        let (mut ev_a, mut ev_b) = (p.ta.events(), p.tb.events());
        let (mut dialer, mut accepted) = open(&p, PathPolicy::DirectOnly).await;
        let (mut relay_ok, mut relay_ok_peer) = open(&p, PathPolicy::AllowRelay).await;

        dialer.write_all(b"ok").await.unwrap();
        p.net.set_path(p.a, p.b, PathKind::Relayed);
        assert_eq!(
            ev_a.next().await,
            Some(TransportEvent::PathChanged {
                peer: p.b,
                path: PathKind::Relayed
            })
        );
        assert_eq!(
            ev_b.next().await,
            Some(TransportEvent::PathChanged {
                peer: p.a,
                path: PathKind::Relayed
            })
        );

        // The dialer end opened under DirectOnly fails on its next read, write, flush and shutdown.
        let err = dialer.write_all(b"no").await.unwrap_err();
        assert_eq!(classify(&err), TransportError::RelayOnly);
        let err = dialer.read(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(classify(&err), TransportError::RelayOnly);
        let err = dialer.flush().await.unwrap_err();
        assert_eq!(classify(&err), TransportError::RelayOnly);
        let err = dialer.shutdown().await.unwrap_err();
        assert_eq!(classify(&err), TransportError::RelayOnly);
        assert_eq!(dialer.path(), PathKind::Relayed);

        // The accepted end has no policy: it reports the new path and keeps working.
        assert_eq!(accepted.path(), PathKind::Relayed);
        let mut got = [0u8; 2];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
        accepted.write_all(b"fine").await.unwrap();

        // The break is not undone when the path goes back to Direct.
        p.net.set_path(p.a, p.b, PathKind::Direct);
        let err = dialer.write_all(b"again").await.unwrap_err();
        assert_eq!(classify(&err), TransportError::RelayOnly);

        // A stream opened with AllowRelay is not affected.
        relay_ok.write_all(b"fine").await.unwrap();
        relay_ok_peer.write_all(b"fine").await.unwrap();
    }

    #[tokio::test]
    async fn path_change_wakes_a_pending_direct_only_reader() {
        let p = pair();
        let (mut dialer, _accepted) = open(&p, PathPolicy::DirectOnly).await;
        let probe = Probe::new();
        assert!(poll_read_once(&mut dialer, &mut probe.cx()).is_pending());
        assert!(!probe.woken());
        p.net.set_path(p.a, p.b, PathKind::Relayed);
        assert!(probe.woken());
        match poll_read_once(&mut dialer, &mut probe.cx()) {
            Poll::Ready(Err(e)) => assert_eq!(classify(&e), TransportError::RelayOnly),
            other => panic!("expected RelayOnly, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn partition_breaks_stream_and_connect() {
        let p = pair();
        let (mut ev_a, mut ev_b) = (p.ta.events(), p.tb.events());
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        dialer.write_all(b"before").await.unwrap();

        // A reader that is already waiting on an idle stream must see the partition.
        let (mut reader, mut writer) = open(&p, PathPolicy::AllowRelay).await;
        let waiting = tokio::spawn(async move { reader.read(&mut [0u8; 8]).await });
        tokio::task::yield_now().await; // the reader task runs until it waits
        p.net.set_reachable(p.a, p.b, false);
        let err = waiting.await.unwrap().unwrap_err();
        assert_eq!(classify(&err), TransportError::Closed);

        assert_eq!(
            ev_a.next().await,
            Some(TransportEvent::ConnectionLost { peer: p.b })
        );
        assert_eq!(
            ev_b.next().await,
            Some(TransportEvent::ConnectionLost { peer: p.a })
        );

        // Both ends of every open stream fail Closed, also for bytes already in flight.
        for end in [&mut dialer, &mut accepted, &mut writer] {
            let err = end.write_all(b"x").await.unwrap_err();
            assert_eq!(classify(&err), TransportError::Closed);
            let err = end.read(&mut [0u8; 8]).await.unwrap_err();
            assert_eq!(classify(&err), TransportError::Closed);
            let err = end.flush().await.unwrap_err();
            assert_eq!(classify(&err), TransportError::Closed);
            let err = end.shutdown().await.unwrap_err();
            assert_eq!(classify(&err), TransportError::Closed);
        }

        // connect fails in both directions.
        assert_eq!(
            p.ta.connect(p.b, None, PathPolicy::AllowRelay).await.err(),
            Some(TransportError::Unreachable)
        );
        assert_eq!(
            p.tb.connect(p.a, None, PathPolicy::AllowRelay).await.err(),
            Some(TransportError::Unreachable)
        );

        // After the partition heals, new connections work. The old streams stay closed.
        p.net.set_reachable(p.b, p.a, true);
        let (mut fresh, mut fresh_peer) = open(&p, PathPolicy::AllowRelay).await;
        fresh.write_all(b"back").await.unwrap();
        let mut got = [0u8; 4];
        fresh_peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"back");
        let err = dialer.write_all(b"x").await.unwrap_err();
        assert_eq!(classify(&err), TransportError::Closed);
        let err = writer.write_all(b"x").await.unwrap_err();
        assert_eq!(classify(&err), TransportError::Closed);
    }

    #[tokio::test]
    async fn partition_wakes_a_pending_reader_and_a_pending_writer() {
        let p = pair();
        let (mut dialer, _accepted) = open(&p, PathPolicy::AllowRelay).await;
        let probe = Probe::new();
        assert!(poll_read_once(&mut dialer, &mut probe.cx()).is_pending());
        assert!(!probe.woken());
        p.net.set_reachable(p.a, p.b, false);
        assert!(probe.woken());
        match poll_read_once(&mut dialer, &mut probe.cx()) {
            Poll::Ready(Err(e)) => assert_eq!(classify(&e), TransportError::Closed),
            other => panic!("expected Closed, got {other:?}"),
        }

        // A writer blocked on a full pipe wakes too.
        p.net.set_reachable(p.a, p.b, true);
        let (mut dialer, _accepted) = open(&p, PathPolicy::AllowRelay).await;
        let mut written = 0;
        while let Poll::Ready(n) = poll_write_once(&mut dialer, &mut probe.cx(), &[0u8; 4096]) {
            written += n.unwrap();
        }
        assert_eq!(written, 64 * 1024);
        assert!(!probe.woken());
        p.net.set_reachable(p.a, p.b, false);
        assert!(probe.woken());
        match poll_write_once(&mut dialer, &mut probe.cx(), &[0u8; 4096]) {
            Poll::Ready(Err(e)) => assert_eq!(classify(&e), TransportError::Closed),
            other => panic!("expected Closed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cut_after_bytes() {
        let p = pair();
        p.net.cut_after_bytes(p.b, p.a, 6); // argument order does not matter

        // A failed connect does not use up the cut.
        p.net.set_reachable(p.a, p.b, false);
        assert!(
            p.ta.connect(p.b, None, PathPolicy::AllowRelay)
                .await
                .is_err()
        );
        p.net.set_reachable(p.a, p.b, true);

        // Bytes of both directions count: 4 from the dialer and 2 from the acceptor make 6.
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        dialer.write_all(b"abcd").await.unwrap();
        accepted.write_all(b"ef").await.unwrap();
        for end in [&mut dialer, &mut accepted] {
            let err = end.write_all(b"x").await.unwrap_err();
            assert_eq!(classify(&err), TransportError::Closed);
            let err = end.flush().await.unwrap_err();
            assert_eq!(classify(&err), TransportError::Closed);
        }
        // The bytes before the cut are delivered, then reads fail Closed (no end of file).
        let mut got = [0u8; 4];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"abcd");
        let mut got = [0u8; 2];
        dialer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ef");
        for end in [&mut dialer, &mut accepted] {
            let err = end.read(&mut [0u8; 1]).await.unwrap_err();
            assert_eq!(classify(&err), TransportError::Closed);
        }

        // The cut was used up: the next stream has no limit.
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        dialer.write_all(&[7u8; 1000]).await.unwrap();
        accepted.read_exact(&mut [0u8; 1000]).await.unwrap();

        // A write that crosses the limit passes the bytes up to the limit, then fails.
        p.net.cut_after_bytes(p.a, p.b, 3);
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        let err = dialer.write_all(b"0123456789").await.unwrap_err();
        assert_eq!(classify(&err), TransportError::Closed);
        let mut got = [0u8; 3];
        accepted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"012");
        let err = accepted.read(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(classify(&err), TransportError::Closed);

        // A limit of zero fails the first use.
        p.net.cut_after_bytes(p.a, p.b, 0);
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        let err = dialer.write_all(b"x").await.unwrap_err();
        assert_eq!(classify(&err), TransportError::Closed);
        let err = accepted.read(&mut [0u8; 1]).await.unwrap_err();
        assert_eq!(classify(&err), TransportError::Closed);
    }

    /// The bytes `0, 1, 2, ..` (wrapping), `n` of them.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| i as u8).collect()
    }

    /// Reads one byte at a time until the stream fails. One `read` is one unit of the tokio
    /// cooperative budget, so 300 reads in one task use the budget up more than twice.
    async fn drain_by_byte(s: &mut Box<dyn Stream>) -> (Vec<u8>, TransportError) {
        let mut got = Vec::new();
        loop {
            let mut byte = [0u8; 1];
            match s.read(&mut byte).await {
                Ok(1) => got.push(byte[0]),
                Ok(n) => panic!("read returned {n} bytes: end of file before the cut error"),
                Err(e) => return (got, classify(&e)),
            }
        }
    }

    #[tokio::test]
    async fn cut_delivers_every_byte_before_the_cut_when_the_budget_is_used_up() {
        let p = pair();
        p.net.cut_after_bytes(p.a, p.b, 300);
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        let sent = pattern(300);
        dialer.write_all(&sent).await.unwrap();
        // All 300 bytes are in the pipe and the cut is reached. Read them in one task.
        let (got, err) = drain_by_byte(&mut accepted).await;
        assert_eq!(got, sent);
        assert_eq!(err, TransportError::Closed);
        // The dialer end sees the cut too, with nothing to deliver.
        let (got, err) = drain_by_byte(&mut dialer).await;
        assert!(got.is_empty());
        assert_eq!(err, TransportError::Closed);
    }

    #[tokio::test]
    async fn cut_delivers_every_byte_when_writer_and_reader_share_one_task() {
        let p = pair();
        p.net.cut_after_bytes(p.a, p.b, 300);
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        let sent = pattern(300);
        // The writer reaches the cut in its first poll. The reader of the same task then
        // reads one byte at a time, and the budget runs out in the middle of that.
        let writer = async {
            let err = dialer.write_all(&pattern(400)).await.unwrap_err();
            classify(&err)
        };
        let (write_err, (got, err)) = tokio::join!(writer, drain_by_byte(&mut accepted));
        assert_eq!(write_err, TransportError::Closed);
        assert_eq!(got, sent);
        assert_eq!(err, TransportError::Closed);
    }

    #[tokio::test]
    async fn cut_counts_exactly_when_the_budget_is_used_up_on_the_write_side() {
        let p = pair();
        p.net.cut_after_bytes(p.a, p.b, 300);
        let (mut dialer, mut accepted) = open(&p, PathPolicy::AllowRelay).await;
        let mut written = Vec::new();
        for byte in pattern(400) {
            match dialer.write_all(&[byte]).await {
                Ok(()) => written.push(byte),
                Err(e) => {
                    assert_eq!(classify(&e), TransportError::Closed);
                    break;
                }
            }
        }
        assert_eq!(written, pattern(300));
        let (got, err) = drain_by_byte(&mut accepted).await;
        assert_eq!(got, written);
        assert_eq!(err, TransportError::Closed);
    }

    #[tokio::test]
    async fn cut_wakes_a_pending_reader() {
        let p = pair();
        p.net.cut_after_bytes(p.a, p.b, 3);
        let (mut dialer, _accepted) = open(&p, PathPolicy::AllowRelay).await;
        let probe = Probe::new();
        assert!(poll_read_once(&mut dialer, &mut probe.cx()).is_pending());
        // The dialer's own write reaches the limit; its reader (another task) must learn of it.
        dialer.write_all(b"abc").await.unwrap();
        assert!(probe.woken());
        match poll_read_once(&mut dialer, &mut probe.cx()) {
            Poll::Ready(Err(e)) => assert_eq!(classify(&e), TransportError::Closed),
            other => panic!("expected Closed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn peer_seen_on_shared_topic() {
        let net = MemNetwork::new();
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let (ta, tb, tc) = (net.transport(a), net.transport(b), net.transport(c));
        let (mut ev_a, mut ev_b, mut ev_c) = (ta.events(), tb.events(), tc.events());
        let (t1, t2) = (topic(1), topic(2));
        let seen = |peer, t| TransportEvent::PeerSeen {
            peer,
            topic: Some(t),
        };

        // One member on a topic sees nobody.
        ta.join_topic(t1).await.unwrap();
        assert_quiet(&mut ev_a).await;

        // The second member and the first member see each other.
        tb.join_topic(t1).await.unwrap();
        assert_eq!(ev_a.next().await, Some(seen(b, t1)));
        assert_eq!(ev_b.next().await, Some(seen(a, t1)));

        // Another topic, and a second join of the same topic, tell nobody anything.
        tc.join_topic(t2).await.unwrap();
        tb.join_topic(t1).await.unwrap();
        assert_quiet(&mut ev_a).await;
        assert_quiet(&mut ev_b).await;
        assert_quiet(&mut ev_c).await;

        // A third member sees both others (in peer order) and both see the third.
        tc.join_topic(t1).await.unwrap();
        assert_eq!(ev_c.next().await, Some(seen(a, t1)));
        assert_eq!(ev_c.next().await, Some(seen(b, t1)));
        assert_eq!(ev_a.next().await, Some(seen(c, t1)));
        assert_eq!(ev_b.next().await, Some(seen(c, t1)));

        // After a leave, a join tells again.
        tb.leave_topic(t1).await.unwrap();
        assert_quiet(&mut ev_a).await;
        tb.join_topic(t1).await.unwrap();
        assert_eq!(ev_b.next().await, Some(seen(a, t1)));
        assert_eq!(ev_b.next().await, Some(seen(c, t1)));
        assert_eq!(ev_a.next().await, Some(seen(b, t1)));
        assert_eq!(ev_c.next().await, Some(seen(b, t1)));
        assert_quiet(&mut ev_a).await;
    }

    #[tokio::test]
    async fn lan_blocked_event_reaches_only_that_peer() {
        let p = pair();
        let (mut ev_a, mut ev_b) = (p.ta.events(), p.tb.events());
        p.net.set_lan_blocked(p.a, true);
        assert_eq!(
            ev_a.next().await,
            Some(TransportEvent::LanBlocked { blocked: true })
        );
        assert_quiet(&mut ev_b).await;
        p.net.set_lan_blocked(p.a, false);
        assert_eq!(
            ev_a.next().await,
            Some(TransportEvent::LanBlocked { blocked: false })
        );
        assert_quiet(&mut ev_b).await;
    }

    #[tokio::test]
    async fn a_slow_event_subscriber_skips_old_events_and_goes_on() {
        let p = pair();
        let mut ev = p.ta.events();
        let total = EVENT_CAPACITY + 10;
        for i in 0..total {
            p.net.set_lan_blocked(p.a, i.is_multiple_of(2));
        }
        let marker = TransportEvent::PathChanged {
            peer: p.b,
            path: PathKind::Relayed,
        };
        p.net.set_path(p.a, p.b, PathKind::Relayed);

        // Old events were dropped, the newest were kept in order, and the stream goes on.
        let mut got = Vec::new();
        loop {
            let event = ev.next().await.unwrap();
            if event == marker {
                break;
            }
            got.push(event);
        }
        assert!(!got.is_empty() && got.len() <= EVENT_CAPACITY);
        let blocked = |i: usize| TransportEvent::LanBlocked {
            blocked: i.is_multiple_of(2),
        };
        let first = total - got.len();
        for (offset, event) in got.iter().enumerate() {
            assert_eq!(event, &blocked(first + offset));
        }
        assert_quiet(&mut ev).await;
        p.net.set_lan_blocked(p.a, true);
        assert_eq!(ev.next().await, Some(blocked(0)));
    }

    #[tokio::test]
    async fn events_end_when_the_network_is_gone() {
        let p = pair();
        let mut ev = p.ta.events();
        let Pair { net, ta, tb, .. } = p;
        drop((net, ta, tb));
        assert_eq!(ev.next().await, None);
    }

    #[tokio::test]
    async fn events_is_a_new_subscription_each_call() {
        let p = pair();
        let mut early = p.ta.events();
        p.net.set_lan_blocked(p.a, true);
        // A subscription made later does not see earlier events; an earlier one sees all.
        let mut late = p.ta.events();
        assert_quiet(&mut late).await;
        p.net.set_lan_blocked(p.a, false);
        let blocked = |blocked| TransportEvent::LanBlocked { blocked };
        assert_eq!(early.next().await, Some(blocked(true)));
        assert_eq!(early.next().await, Some(blocked(false)));
        assert_eq!(late.next().await, Some(blocked(false)));
    }
}
