//! Connection pool (connection model, review round 1 I1): one QUIC connection per
//! (peer, `PathPolicy`) per direction, many bidirectional streams on it.
//!
//! - Outgoing: one pool entry per (peer, policy): an open connection, or a dial in progress that
//!   every concurrent `connect` for that key awaits. The dial runs in its own task, so a caller
//!   whose future is dropped does not cancel it for the others.
//! - Incoming: one task per `Incoming` awaits the handshake and hands every bi stream the peer
//!   opens to the accept channel.
//! - Each connection counts its open streams ([`StreamSlot`], RAII). A connection with no open
//!   stream for `conn_idle_close` is closed with code 0, on both sides; the timer runs from the
//!   connection's start and again from every drop of the count to 0.
//!
//! Locks: `std::sync::Mutex` only, never held across an `.await`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection, Incoming, VarInt};
use iroh::{Endpoint, EndpointAddr, TransportAddr};
use p2pass_core::{PathPolicy, PeerId, TResult, TransportError};
use tokio::sync::{mpsc, watch};
use tracing::debug;

use crate::ALPN;
use crate::stream::{IrohStream, connect_error, connection_error_of};

/// Bidirectional streams a peer may have open on one connection at once (core's member
/// handshake cap, `HANDSHAKE_LIMIT / 2`). QUIC enforces it: the extra `open_bi` waits.
pub const MAX_STREAMS_PER_CONNECTION: u32 = 32;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One per connection; every stream of the connection holds it. Task 4 adds `selected`.
pub(crate) struct ConnState {
    /// The policy of the pool key; None for an incoming connection.
    pub(crate) policy: Option<PathPolicy>,
    /// Open streams of the connection. A watch (not a bare atomic), so the idle task wakes on
    /// every change of the count.
    streams: watch::Sender<usize>,
    /// The connection's path policy was violated (a `DirectOnly` connection on a relay path).
    /// Task 4's watcher sets it (`Release`) before it closes the connection; from then on every
    /// stream of the connection fails with `RelayOnly`. False until then.
    pub(crate) violated: AtomicBool,
}

impl ConnState {
    pub(crate) fn new(policy: Option<PathPolicy>) -> Arc<ConnState> {
        Arc::new(ConnState {
            policy,
            streams: watch::Sender::new(0),
            violated: AtomicBool::new(false),
        })
    }

    pub(crate) fn violated(&self) -> bool {
        self.violated.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn stream_count(&self) -> usize {
        *self.streams.borrow()
    }
}

/// One open stream of a connection, counted while it lives.
pub(crate) struct StreamSlot {
    state: Arc<ConnState>,
}

impl StreamSlot {
    pub(crate) fn new(state: &Arc<ConnState>) -> StreamSlot {
        state.streams.send_modify(|n| *n += 1);
        StreamSlot {
            state: state.clone(),
        }
    }

    pub(crate) fn state(&self) -> &Arc<ConnState> {
        &self.state
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.state.streams.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// `PathPolicy` has no `Hash`; the pool keys on this instead.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    peer: PeerId,
    direct_only: bool,
}

impl Key {
    fn new(peer: PeerId, policy: PathPolicy) -> Key {
        Key {
            peer,
            direct_only: policy == PathPolicy::DirectOnly,
        }
    }
}

type Dialed = Result<(Connection, Arc<ConnState>), TransportError>;

enum Entry {
    /// A dial in progress; its task sends `Some(result)` once.
    Dialing {
        id: u64,
        done: watch::Receiver<Option<Dialed>>,
    },
    Open {
        conn: Connection,
        state: Arc<ConnState>,
    },
}

pub(crate) struct Pool {
    endpoint: Endpoint,
    idle_close: Duration,
    /// `IrohConfig::write_stall` of every stream.
    write_stall: Duration,
    outgoing: Mutex<HashMap<Key, Entry>>,
    /// Open connections per peer, both directions, all policies.
    open: Mutex<HashMap<PeerId, usize>>,
    next_dial: AtomicU64,
}

impl Pool {
    pub(crate) fn new(
        endpoint: Endpoint,
        idle_close: Duration,
        write_stall: Duration,
    ) -> Arc<Pool> {
        Arc::new(Pool {
            endpoint,
            idle_close,
            write_stall,
            outgoing: Mutex::new(HashMap::new()),
            open: Mutex::new(HashMap::new()),
            next_dial: AtomicU64::new(0),
        })
    }

    /// A new stream to `peer` on the pool's connection for (`peer`, `policy`), dialed with `addrs`
    /// (none: by id through the lookups) when there is none. If the stream cannot be opened because
    /// the connection closed, the entry is dropped and the peer is dialed once more.
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        peer: PeerId,
        addrs: Vec<TransportAddr>,
        policy: PathPolicy,
    ) -> TResult<IrohStream> {
        // An invalid point is no endpoint id.
        let remote =
            iroh::PublicKey::from_bytes(&peer.0).map_err(|_| TransportError::Unreachable)?;
        let key = Key::new(peer, policy);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (conn, state) = self.connection(key, remote, addrs.clone()).await?;
            // Count the stream before it is opened, so the idle timer cannot close the
            // connection while `open_bi` waits for stream credit.
            let slot = StreamSlot::new(&state);
            match conn.open_bi().await {
                Ok((send, recv)) => {
                    return Ok(IrohStream::new(
                        conn,
                        send,
                        recv,
                        peer,
                        slot,
                        self.write_stall,
                    ));
                }
                Err(e) => {
                    drop(slot);
                    self.forget(key, conn.stable_id());
                    debug!(error = %e, attempt, "open_bi failed");
                    if attempt == 2 {
                        return Err(connect_error(Some(&e)));
                    }
                }
            }
        }
    }

    /// The open connection for `key`, or the result of the dial in progress, or a new dial.
    async fn connection(
        self: &Arc<Self>,
        key: Key,
        remote: iroh::EndpointId,
        addrs: Vec<TransportAddr>,
    ) -> Dialed {
        let (id, mut done) = {
            let mut outgoing = lock(&self.outgoing);
            match outgoing.get(&key) {
                Some(Entry::Open { conn, state }) if conn.close_reason().is_none() => {
                    return Ok((conn.clone(), state.clone()));
                }
                // A dial task swaps its entry before it sends and drops its sender, so a closed
                // channel here is a task that ended without a result: dial again.
                Some(Entry::Dialing { id, done }) if !done.is_closed() => (*id, done.clone()),
                _ => {
                    let id = self.next_dial.fetch_add(1, Ordering::Relaxed);
                    let (tx, rx) = watch::channel(None);
                    outgoing.insert(
                        key,
                        Entry::Dialing {
                            id,
                            done: rx.clone(),
                        },
                    );
                    tokio::spawn(self.clone().dial(key, id, remote, addrs, tx));
                    (id, rx)
                }
            }
        };
        match done.wait_for(Option::is_some).await {
            Ok(result) => result.clone().unwrap_or(Err(TransportError::Unreachable)),
            // The dial task ended without a result (panic, abort, runtime shutdown): drop its
            // entry, so the next `connect` dials again.
            Err(_) => {
                let mut outgoing = lock(&self.outgoing);
                if matches!(outgoing.get(&key), Some(Entry::Dialing { id: i, .. }) if *i == id) {
                    outgoing.remove(&key);
                }
                Err(TransportError::Unreachable)
            }
        }
    }

    async fn dial(
        self: Arc<Self>,
        key: Key,
        id: u64,
        remote: iroh::EndpointId,
        addrs: Vec<TransportAddr>,
        done: watch::Sender<Option<Dialed>>,
    ) {
        let dialed = self
            .endpoint
            .connect(EndpointAddr::from_parts(remote, addrs), ALPN)
            .await;
        let result = {
            let mut outgoing = lock(&self.outgoing);
            let ours = matches!(outgoing.get(&key), Some(Entry::Dialing { id: i, .. }) if *i == id);
            match dialed {
                Ok(conn) => {
                    let state = ConnState::new(Some(if key.direct_only {
                        PathPolicy::DirectOnly
                    } else {
                        PathPolicy::AllowRelay
                    }));
                    // Registered under the same lock, so a `connect` that finds the entry also
                    // finds the connection counted. Lock order: `outgoing`, then `open`.
                    self.track(conn.clone(), state.clone(), key.peer);
                    if ours {
                        outgoing.insert(
                            key,
                            Entry::Open {
                                conn: conn.clone(),
                                state: state.clone(),
                            },
                        );
                    }
                    Ok((conn, state))
                }
                Err(e) => {
                    if ours {
                        outgoing.remove(&key);
                    }
                    debug!(error = %e, "dial failed");
                    Err(connect_error(connection_error_of(&e)))
                }
            }
        };
        let _ = done.send(Some(result));
    }

    /// Drops the outgoing entry of `key` if it is the connection `stable_id`.
    fn forget(&self, key: Key, stable_id: usize) {
        let mut outgoing = lock(&self.outgoing);
        if matches!(outgoing.get(&key), Some(Entry::Open { conn, .. }) if conn.stable_id() == stable_id)
        {
            outgoing.remove(&key);
        }
    }

    /// Counts `conn` as open to `peer` from now until it closes, and runs its idle timer.
    fn track(self: &Arc<Self>, conn: Connection, state: Arc<ConnState>, peer: PeerId) {
        let registered = Registered::new(self.clone(), peer);
        let idle = self.idle_close;
        tokio::spawn(async move {
            close_when_idle(&conn, &state, idle).await;
            if let Some(policy) = state.policy {
                registered
                    .pool
                    .forget(Key::new(peer, policy), conn.stable_id());
            }
            drop(registered);
        });
    }

    /// Handshake of one incoming connection, then every bi stream the peer opens on it goes to
    /// `accepted`. A failed handshake or stream ends this task only.
    pub(crate) async fn serve_incoming(
        self: Arc<Self>,
        incoming: Incoming,
        accepted: mpsc::Sender<(PeerId, IrohStream)>,
    ) {
        let conn = match incoming.await {
            Ok(conn) => conn,
            Err(e) => {
                debug!(error = %e, "incoming handshake failed");
                return;
            }
        };
        if conn.alpn() != ALPN {
            conn.close(VarInt::from_u32(0), b"");
            return;
        }
        let peer = PeerId(*conn.remote_id().as_bytes());
        let state = ConnState::new(None);
        self.track(conn.clone(), state.clone(), peer);
        while let Ok((send, recv)) = conn.accept_bi().await {
            let slot = StreamSlot::new(&state);
            let stream = IrohStream::new(conn.clone(), send, recv, peer, slot, self.write_stall);
            if accepted.send((peer, stream)).await.is_err() {
                return; // the transport is gone
            }
        }
    }

    /// Takes every incoming connection until the endpoint closes.
    pub(crate) async fn accept_loop(self: Arc<Self>, accepted: mpsc::Sender<(PeerId, IrohStream)>) {
        while let Some(incoming) = self.endpoint.accept().await {
            tokio::spawn(self.clone().serve_incoming(incoming, accepted.clone()));
        }
    }

    /// Open connections to `peer`, both directions, all policies (dials in progress not included).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn connection_count(&self, peer: PeerId) -> usize {
        lock(&self.open).get(&peer).copied().unwrap_or(0)
    }
}

/// One open connection to a peer in `Pool::open`, from creation to close.
struct Registered {
    pool: Arc<Pool>,
    peer: PeerId,
}

impl Registered {
    fn new(pool: Arc<Pool>, peer: PeerId) -> Registered {
        *lock(&pool.open).entry(peer).or_insert(0) += 1;
        Registered { pool, peer }
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        let mut open = lock(&self.pool.open);
        if let Some(n) = open.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.peer);
            }
        }
    }
}

/// Returns when `conn` is closed: by the peer, by the endpoint, or here after `idle` with no open
/// stream (code 0). Every change of the stream count restarts the wait.
async fn close_when_idle(conn: &Connection, state: &ConnState, idle: Duration) {
    let mut count = state.streams.subscribe();
    let closed = conn.closed();
    tokio::pin!(closed);
    loop {
        tokio::select! {
            _ = &mut closed => return,
            zero = count.wait_for(|n| *n == 0) => if zero.is_err() { return },
        }
        // `wait_for` marked the count as seen: any change from here is a new stream.
        tokio::select! {
            biased;
            _ = &mut closed => return,
            changed = count.changed() => if changed.is_err() { return },
            () = tokio::time::sleep(idle) => {
                conn.close(VarInt::from_u32(0), b"");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_slots_count_raii() {
        let state = ConnState::new(None);
        let a = StreamSlot::new(&state);
        let b = StreamSlot::new(&state);
        assert_eq!(state.stream_count(), 2);
        drop(a);
        assert_eq!(state.stream_count(), 1);
        drop(b);
        assert_eq!(state.stream_count(), 0);
    }

    async fn loopback_endpoint() -> Endpoint {
        Endpoint::builder(iroh::endpoint::presets::Minimal)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(iroh::RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .bind()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_dial_that_ends_without_a_result_is_dropped() {
        let local = loopback_endpoint().await;
        let target = loopback_endpoint().await;
        let (accepted, _keep) = mpsc::channel(8);
        tokio::spawn(
            Pool::new(
                target.clone(),
                Duration::from_secs(60),
                Duration::from_secs(30),
            )
            .accept_loop(accepted),
        );
        let pool = Pool::new(
            local.clone(),
            Duration::from_secs(60),
            Duration::from_secs(30),
        );
        let key = Key::new(PeerId(*target.id().as_bytes()), PathPolicy::AllowRelay);
        let addrs: Vec<TransportAddr> = target.addr().addrs.into_iter().collect();

        // A caller waits on a dial whose task then ends without a result: Unreachable, and the
        // entry goes.
        let (tx, rx) = watch::channel(None);
        lock(&pool.outgoing).insert(key, Entry::Dialing { id: 1000, done: rx });
        let waiter = tokio::spawn({
            let (pool, id, addrs) = (pool.clone(), target.id(), addrs.clone());
            async move { pool.connection(key, id, addrs).await.map(|_| ()) }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(tx);
        assert_eq!(waiter.await.unwrap(), Err(TransportError::Unreachable));
        assert!(lock(&pool.outgoing).get(&key).is_none());

        // A dead entry found by a new caller: a new dial replaces it.
        let (tx, rx) = watch::channel(None);
        drop(tx);
        lock(&pool.outgoing).insert(key, Entry::Dialing { id: 1001, done: rx });
        let (conn, _) = tokio::time::timeout(
            Duration::from_secs(10),
            pool.connection(key, target.id(), addrs),
        )
        .await
        .expect("the new dial ends")
        .expect("the new dial connects");
        assert_eq!(conn.remote_id(), target.id());
        assert!(matches!(
            lock(&pool.outgoing).get(&key),
            Some(Entry::Open { .. })
        ));
        local.close().await;
        target.close().await;
    }

    #[test]
    fn policies_are_separate_keys() {
        let peer = PeerId([1; 32]);
        assert!(Key::new(peer, PathPolicy::DirectOnly) != Key::new(peer, PathPolicy::AllowRelay));
        assert!(Key::new(peer, PathPolicy::DirectOnly) == Key::new(peer, PathPolicy::DirectOnly));
    }
}
