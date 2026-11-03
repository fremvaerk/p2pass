//! Connection pool (connection model, review round 1 I1): one QUIC connection per
//! (peer, `PathPolicy`) per direction, many bidirectional streams on it.
//!
//! - Outgoing: one pool entry per (peer, policy): an open connection, or a dial in progress that
//!   every concurrent `connect` for that key awaits. The dial runs in its own task, so a caller
//!   whose future is dropped does not cancel it for the others.
//! - `DirectOnly` (ADR 0002, fails closed): a stream is opened only while the connection's
//!   selected path is an IP path; `connect` waits up to `direct_upgrade_window` for that and else
//!   returns `RelayOnly` with no stream opened, so no application byte crosses the relay. The
//!   stream-less connection stays until it closes (the accepting side closes it after its
//!   first-stream wait); an upgrade on it is reported as `PathChanged { Direct }` (see `path`).
//! - Incoming: the accept loop counts each `Incoming` by source (see `inbound`; a relayed id is
//!   "known" once this side dialed it) and refuses it above a limit. One task per admitted connection awaits the handshake and hands every bi
//!   stream the peer opens to the accept channel; the first one only after the dialer's first
//!   write (`direct_upgrade_window + 10 s` at most, else the connection is closed).
//! - Each connection counts its open streams ([`StreamSlot`], RAII). A connection with no open
//!   stream for `conn_idle_close` is closed with code 0, on both sides; the timer runs from the
//!   connection's start and again from every drop of the count to 0.
//! - `ConnectionLost` ([`PeerGuards`], RAII; connection model I1): per peer, one guard per dial
//!   in progress and one per open connection, both directions, all policies (an incoming one
//!   from the end of its handshake). A dial's guard passes to the connection it made. When the
//!   peer's last guard drops and it was a connection that ended with an error ([`is_lost`]: not
//!   a local close and not the peer's application close), `ConnectionLost { peer }` goes out:
//!   no open connection to the peer remains, and the network ended the last one.
//!
//! Locks: `std::sync::Mutex` only, never held across an `.await`. Order: `outgoing`, then
//! `peers`; the `ConnState` watch, `dialed`, `Inbound` and `PeerGuards` are leaves.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use iroh::endpoint::{
    Connection, ConnectionError, Incoming, IncomingAddr, LocalTransportAddr, VarInt,
};
use iroh::{Endpoint, EndpointAddr, TransportAddr};
use p2pass_core::{PathKind, PathPolicy, PeerId, TResult, TransportError, TransportEvent};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::debug;

use crate::inbound::{InFlightGuard, Inbound, OpenGuard, Source};
use crate::path::{self, PathAction, Selected, Stop, on_event};
use crate::stream::{IrohStream, connect_error, connection_error_of};
use crate::{ALPN, IrohConfig};

/// Bidirectional streams a peer may have open on one connection at once (core's member
/// handshake cap, `HANDSHAKE_LIMIT / 2`). QUIC enforces it: the extra `open_bi` waits. noq
/// returns stream credit in batches: only after more than 32 / 8 = 4 streams ended.
pub const MAX_STREAMS_PER_CONNECTION: u32 = 32;

/// What the accepting side adds to `direct_upgrade_window` when it waits for a connection's first
/// stream: a `DirectOnly` dialer writes only after its own upgrade wait.
const FIRST_STREAM_EXTRA: Duration = Duration::from_secs(10);

/// `ConnState::stop` values.
const STOP_NONE: u8 = 0;
const STOP_RELAY_ONLY: u8 = 1;
const STOP_NO_PATH: u8 = 2;

/// One accepted stream for `accept()`; the first stream of a connection carries the in-flight
/// guard, which `accept()` drops when it hands the stream to core.
pub(crate) type Accepted = (PeerId, IrohStream, Option<InFlightGuard>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What changes on a connection while it lives.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Live {
    /// Open streams.
    streams: usize,
    /// Streams ever counted; a new stream changes it even when the count returns to the same value.
    opened: u64,
    /// The selected path, kept by the watcher (`path::watch`).
    selected: Selected,
}

/// One per connection; every stream of the connection holds it.
pub(crate) struct ConnState {
    /// The policy of the pool key; None for an incoming connection.
    pub(crate) policy: Option<PathPolicy>,
    /// The stream count and the selected path in one watch: the idle task and the waits wake on
    /// every change, and one lock covers the watcher's violation decision and the count of a new
    /// `DirectOnly` stream (`set_selected`, `StreamSlot::direct`).
    live: watch::Sender<Live>,
    /// Why the watcher stopped the connection (a `DirectOnly` connection that has carried a
    /// stream, on a path that is not direct): `STOP_NONE`, `STOP_RELAY_ONLY` or `STOP_NO_PATH`. The
    /// watcher sets it (under the `live` lock) before it closes the connection; from then on
    /// every stream of the connection fails with `Stop::error` (`RelayOnly` on a relay path,
    /// `Closed` with no path). The first stop stays.
    stop: AtomicU8,
    /// The peer's last reported path is a relay path (one watch for every connection to the
    /// peer, set when the connection is registered; a change wakes the upgrade waits).
    peer_relayed: OnceLock<watch::Receiver<bool>>,
}

impl ConnState {
    pub(crate) fn new(policy: Option<PathPolicy>) -> Arc<ConnState> {
        Arc::new(ConnState {
            policy,
            live: watch::Sender::new(Live {
                streams: 0,
                opened: 0,
                selected: Selected::None,
            }),
            stop: AtomicU8::new(STOP_NONE),
            peer_relayed: OnceLock::new(),
        })
    }

    /// The watcher's stop, if any.
    pub(crate) fn stop(&self) -> Option<Stop> {
        match self.stop.load(Ordering::Acquire) {
            STOP_RELAY_ONLY => Some(Stop::RelayOnly),
            STOP_NO_PATH => Some(Stop::NoPath),
            _ => None,
        }
    }

    /// The path policy was violated: a relay path was selected (`Stop::RelayOnly`).
    pub(crate) fn violated(&self) -> bool {
        self.stop() == Some(Stop::RelayOnly)
    }

    /// The error of every stream of a stopped connection (`Stop::error`).
    pub(crate) fn stopped(&self) -> Option<TransportError> {
        self.stop().map(Stop::error)
    }

    /// Sets the stop `stop` unless one is set already.
    pub(crate) fn set_stop(&self, stop: Stop) {
        let code = match stop {
            Stop::RelayOnly => STOP_RELAY_ONLY,
            Stop::NoPath => STOP_NO_PATH,
        };
        let _ = self
            .stop
            .compare_exchange(STOP_NONE, code, Ordering::AcqRel, Ordering::Acquire);
    }

    pub(crate) fn selected(&self) -> Selected {
        self.live.borrow().selected
    }

    /// The peer's last reported path is a relay path.
    fn peer_relayed(&self) -> bool {
        self.peer_relayed.get().is_some_and(|r| *r.borrow())
    }

    /// `Direct` only when this connection's selected path is direct and the peer's last reported
    /// path is not a relay path: another connection's watcher can report the peer's relay
    /// selection before this connection's watcher has seen it.
    pub(crate) fn path(&self) -> PathKind {
        if self.selected() == Selected::Direct && !self.peer_relayed() {
            PathKind::Direct
        } else {
            PathKind::Relayed
        }
    }

    /// Records the selected path and decides, under the same lock as the stream count, whether
    /// the connection must stop (`on_event`: a used `DirectOnly` connection whose selected path
    /// is not direct); a stop is set before the lock is released. The decision counts every
    /// stream the connection ever carried (`opened`), not only the open ones: a dropped
    /// stream's unacknowledged data stays queued in QUIC (its drop finishes it) and would be
    /// resent over a backup path, the relay one too.
    pub(crate) fn set_selected(&self, selected: Selected) -> PathAction {
        let mut action = PathAction::Continue;
        self.live.send_if_modified(|live| {
            let changed = live.selected != selected;
            live.selected = selected;
            action = on_event(self.policy, live.opened > 0, selected == Selected::Direct);
            if action == PathAction::Violate {
                self.set_stop(Stop::of(selected));
            }
            changed
        });
        action
    }

    /// Waits up to `window` for the selected path to be direct (no wait when it is).
    async fn wait_direct(&self, window: Duration) {
        let mut live = self.live.subscribe();
        let _ =
            tokio::time::timeout(window, live.wait_for(|l| l.selected == Selected::Direct)).await;
    }

    #[cfg(test)]
    pub(crate) fn stream_count(&self) -> usize {
        self.live.borrow().streams
    }
}

/// One open stream of a connection, counted while it lives.
pub(crate) struct StreamSlot {
    state: Arc<ConnState>,
}

impl StreamSlot {
    pub(crate) fn new(state: &Arc<ConnState>) -> StreamSlot {
        state.live.send_modify(|l| {
            l.streams += 1;
            l.opened += 1;
        });
        StreamSlot {
            state: state.clone(),
        }
    }

    /// A slot for a `DirectOnly` stream: only while the selected path is direct, the peer's last
    /// reported path is not a relay path (another connection's watcher can report the relay
    /// selection before this connection's own watcher has stored it) and the connection is not
    /// stopped, checked under the lock that the watcher's decision takes. A stream counted here
    /// before a selection that is not direct is stored is stopped by that store
    /// (`set_selected`). The upgrade wait ([`StreamSlot::wait_direct`]) wakes on both changes.
    fn direct(state: &Arc<ConnState>) -> Option<StreamSlot> {
        let added = state.live.send_if_modified(|l| {
            if l.selected != Selected::Direct || state.peer_relayed() || state.stop().is_some() {
                return false;
            }
            l.streams += 1;
            l.opened += 1;
            true
        });
        added.then(|| StreamSlot {
            state: state.clone(),
        })
    }

    /// Waits until [`StreamSlot::direct`] gives a slot. It checks again on every change of the
    /// connection (`live`) and of the peer's last report, so a report that goes back to direct
    /// while this connection's own path is direct already ends the wait at once.
    async fn wait_direct(state: &Arc<ConnState>) -> StreamSlot {
        let mut live = state.live.subscribe();
        let mut peer = state.peer_relayed.get().cloned();
        if let Some(p) = peer.as_mut() {
            p.mark_unchanged();
        }
        loop {
            if let Some(slot) = StreamSlot::direct(state) {
                return slot;
            }
            // The `live` sender lives in `state`, which this function holds: never an error. The
            // peer's sender goes when no connection to the peer remains: then only `live`.
            let peer_gone = match peer.as_mut() {
                Some(p) => tokio::select! {
                    _ = live.changed() => false,
                    changed = p.changed() => changed.is_err(),
                },
                None => {
                    let _ = live.changed().await;
                    false
                }
            };
            if peer_gone {
                peer = None;
            }
        }
    }

    pub(crate) fn state(&self) -> &Arc<ConnState> {
        &self.state
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.state
            .live
            .send_modify(|l| l.streams = l.streams.saturating_sub(1));
    }
}

/// Whether a connection that ended with `e` was lost to the network: anything but a local close
/// (`close()`, the idle close, a policy violation, the endpoint's close) and the peer's
/// application close (its idle close, or the peer quit). The enum is `#[non_exhaustive]`: a new
/// reason counts as lost.
pub(crate) fn is_lost(e: &ConnectionError) -> bool {
    !matches!(
        e,
        ConnectionError::LocallyClosed | ConnectionError::ApplicationClosed(_)
    )
}

/// Per peer, the guards of the dials in progress and of the open connections (module doc).
pub(crate) struct PeerGuards {
    counts: Mutex<HashMap<PeerId, usize>>,
    events: broadcast::Sender<TransportEvent>,
}

impl PeerGuards {
    pub(crate) fn new(events: broadcast::Sender<TransportEvent>) -> Arc<PeerGuards> {
        Arc::new(PeerGuards {
            counts: Mutex::new(HashMap::new()),
            events,
        })
    }

    /// A guard of `peer`, for a dial that starts or a connection whose handshake ended.
    pub(crate) fn hold(self: &Arc<Self>, peer: PeerId) -> PeerGuard {
        *lock(&self.counts).entry(peer).or_insert(0) += 1;
        PeerGuard {
            guards: self.clone(),
            peer,
            lost: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn count(&self, peer: PeerId) -> usize {
        lock(&self.counts).get(&peer).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        lock(&self.counts).is_empty()
    }
}

/// One dial in progress or one open connection of a peer. Dropped as it is (a dial that ended,
/// a task that was aborted), it never emits; [`PeerGuard::closed`] gives the connection's close
/// reason.
pub(crate) struct PeerGuard {
    guards: Arc<PeerGuards>,
    peer: PeerId,
    /// The connection ended with an error.
    lost: bool,
}

impl PeerGuard {
    /// The connection of this guard ended with `reason`. If it was the peer's last guard and
    /// `reason` is an error, `ConnectionLost { peer }` goes out.
    pub(crate) fn closed(mut self, reason: &ConnectionError) {
        self.lost = is_lost(reason);
    }
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        let mut counts = lock(&self.guards.counts);
        let Some(count) = counts.get_mut(&self.peer) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            counts.remove(&self.peer);
            if self.lost {
                debug!("last connection to the peer lost");
                // Under the lock, so a guard taken after this drop cannot come first.
                let _ = self
                    .guards
                    .events
                    .send(TransportEvent::ConnectionLost { peer: self.peer });
            }
        }
    }
}

/// The result of a `DirectOnly` connection's upgrade wait.
enum Upgrade {
    /// The selected path is direct: the stream is counted.
    Direct(StreamSlot),
    /// Not direct within the window.
    NotDirect,
    /// The connection closed while it waited.
    Closed(ConnectionError),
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

/// A peer with at least one open connection.
struct PeerPaths {
    /// Open connections, both directions, all policies.
    conns: usize,
    /// `last == Some(Relayed)`, watched by the peer's `ConnState`s (`ConnState::path`,
    /// `StreamSlot::wait_direct`).
    relayed: watch::Sender<bool>,
    /// The path kind last reported (or first seen) for the peer.
    last: Option<PathKind>,
}

pub(crate) struct Pool {
    endpoint: Endpoint,
    idle_close: Duration,
    /// `IrohConfig::write_stall` of every stream.
    write_stall: Duration,
    /// `IrohConfig::direct_upgrade_window`.
    upgrade_window: Duration,
    outgoing: Mutex<HashMap<Key, Entry>>,
    /// Peers with open connections. A peer without one has no entry, so no last path kind.
    peers: Mutex<HashMap<PeerId, PeerPaths>>,
    /// Peers this side dialed since it started: their relayed incoming connections are "known"
    /// (see `inbound`). Only this side's own dials add to it, never a peer's connection.
    dialed: Mutex<HashSet<PeerId>>,
    next_dial: AtomicU64,
    inbound: Arc<Inbound>,
    /// Dials in progress and open connections per peer (`ConnectionLost`).
    pub(crate) guards: Arc<PeerGuards>,
    events: broadcast::Sender<TransportEvent>,
}

impl Pool {
    pub(crate) fn new(
        endpoint: Endpoint,
        cfg: &IrohConfig,
        events: broadcast::Sender<TransportEvent>,
    ) -> Arc<Pool> {
        Arc::new(Pool {
            endpoint,
            idle_close: cfg.conn_idle_close,
            write_stall: cfg.write_stall,
            upgrade_window: cfg.direct_upgrade_window,
            outgoing: Mutex::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            dialed: Mutex::new(HashSet::new()),
            next_dial: AtomicU64::new(0),
            inbound: Arc::new(Inbound::default()),
            guards: PeerGuards::new(events.clone()),
            events,
        })
    }

    /// A new stream to `peer` on the pool's connection for (`peer`, `policy`), dialed with `addrs`
    /// (none: by id through the lookups) when there is none. If the connection closed, the entry
    /// is dropped and the peer is dialed once more. Under `DirectOnly` the stream is opened only
    /// on a direct path (see the module doc), else `RelayOnly`.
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
        lock(&self.dialed).insert(peer);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (conn, state) = self.connection(key, remote, addrs.clone()).await?;
            // Count the stream before it is opened, so the idle timer cannot close the
            // connection while `open_bi` waits for stream credit.
            let slot = match policy {
                PathPolicy::AllowRelay => StreamSlot::new(&state),
                PathPolicy::DirectOnly => {
                    match self.direct_slot(&conn, &state).await {
                        Upgrade::Direct(slot) => slot,
                        // No stream exists, so nothing was sent. The connection stays
                        // stream-less in the pool until it closes.
                        Upgrade::NotDirect => return Err(TransportError::RelayOnly),
                        Upgrade::Closed(_) if state.violated() => {
                            return Err(TransportError::RelayOnly);
                        }
                        // Also a no-path stop (`Stop::NoPath`): a new connection may be direct.
                        Upgrade::Closed(e) => {
                            self.forget(key, conn.stable_id());
                            debug!(error = %e, attempt, "connection closed in the upgrade wait");
                            if attempt == 2 {
                                return Err(connect_error(Some(&e)));
                            }
                            continue;
                        }
                    }
                }
            };
            let opened = conn.open_bi().await;
            // A relay violation while `open_bi` waited: the stream would fail at its first poll.
            if state.violated() {
                return Err(TransportError::RelayOnly);
            }
            match opened {
                Ok((send, recv)) if state.stop().is_none() => {
                    return Ok(IrohStream::new(
                        conn,
                        send,
                        recv,
                        peer,
                        slot,
                        self.write_stall,
                    ));
                }
                // A no-path stop while `open_bi` waited: the connection is closed.
                Ok(_) => {
                    drop(slot);
                    self.forget(key, conn.stable_id());
                    debug!(attempt, "connection stopped while open_bi waited");
                    if attempt == 2 {
                        return Err(connect_error(conn.close_reason().as_ref()));
                    }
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

    /// Waits up to `direct_upgrade_window` for `conn`'s selected path to be direct and counts the
    /// stream then (no wait when it is direct already; a zero window checks once, with no timer).
    async fn direct_slot(&self, conn: &Connection, state: &Arc<ConnState>) -> Upgrade {
        if let Some(slot) = StreamSlot::direct(state) {
            return Upgrade::Direct(slot);
        }
        if self.upgrade_window.is_zero() {
            return Upgrade::NotDirect;
        }
        tokio::select! {
            biased;
            slot = StreamSlot::wait_direct(state) => Upgrade::Direct(slot),
            e = conn.closed() => Upgrade::Closed(e),
            () = tokio::time::sleep(self.upgrade_window) => Upgrade::NotDirect,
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
                    // The guard moves into the task: it drops exactly once, also when the
                    // task is aborted or never runs.
                    let guard = self.guards.hold(key.peer);
                    tokio::spawn(self.clone().dial(key, id, remote, addrs, tx, guard));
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
        guard: PeerGuard,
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
                    // Registered (and its selected path read) under the same lock, so a
                    // `connect` that finds the entry also finds the connection counted and its
                    // path known. Lock order: `outgoing`, then `peers`.
                    self.track(conn.clone(), state.clone(), key.peer, None, guard);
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

    /// Drops the `DirectOnly` entry of `peer` if it is the connection `stable_id` (closed by the
    /// path watcher's stop).
    pub(crate) fn forget_violated(&self, peer: PeerId, stable_id: usize) {
        self.forget(Key::new(peer, PathPolicy::DirectOnly), stable_id);
    }

    /// Reports `peer`'s selected path kind when it changed (`PathChanged`). A connection's first
    /// snapshot (`snapshot`) only records the kind when the peer has none; a `Selected` event
    /// reports every change, also the first kind. A peer with no open connection has no kind.
    pub(crate) fn report_path(&self, peer: PeerId, kind: PathKind, snapshot: bool) {
        let mut peers = lock(&self.peers);
        let Some(p) = peers.get_mut(&peer) else {
            return;
        };
        let report = match p.last {
            Some(last) if last == kind => return,
            None if snapshot => false,
            _ => true,
        };
        p.last = Some(kind);
        let relayed = kind == PathKind::Relayed;
        p.relayed
            .send_if_modified(|r| std::mem::replace(r, relayed) != relayed);
        if report {
            debug!(?kind, "selected path changed");
            // Under the lock, so the events keep the order of `last`.
            let _ = self
                .events
                .send(TransportEvent::PathChanged { peer, path: kind });
        }
    }

    /// Counts `conn` as open to `peer` from now until it closes, starts its path watcher (after
    /// the first snapshot of its selected path) and runs its idle timer. `open` (an incoming
    /// connection's slot) drops when the connection closes; `guard` gets the close reason then.
    fn track(
        self: &Arc<Self>,
        conn: Connection,
        state: Arc<ConnState>,
        peer: PeerId,
        open: Option<OpenGuard>,
        guard: PeerGuard,
    ) {
        let (registered, peer_relayed) = Registered::new(self.clone(), peer);
        let _ = state.peer_relayed.set(peer_relayed);
        // Subscribe before the snapshot, so no change falls between them.
        let events = conn.path_events();
        let first = Selected::of_paths(&conn.paths());
        if let Some(kind) = first.kind() {
            self.report_path(peer, kind, true);
        }
        // A new connection has no stream, so this cannot be a violation (and `on_selected` must
        // not run here: `dial` holds the `outgoing` lock).
        let action = state.set_selected(first);
        debug_assert_eq!(action, PathAction::Continue);
        tokio::spawn(path::watch(
            self.clone(),
            conn.clone(),
            state.clone(),
            peer,
            events,
        ));
        let idle = self.idle_close;
        tokio::spawn(async move {
            close_when_idle(&conn, &state, idle).await;
            // Closed: this resolves at once, with `LocallyClosed` after a local close.
            let reason = conn.closed().await;
            drop(open);
            if let Some(policy) = state.policy {
                registered
                    .pool
                    .forget(Key::new(peer, policy), conn.stable_id());
            }
            drop(registered);
            guard.closed(&reason);
        });
    }

    /// Handshake of one admitted incoming connection, then every bi stream the peer opens on it
    /// goes to `accepted`. A failed handshake or stream ends this task only (and drops its
    /// in-flight count). The connection is closed when no first stream comes within
    /// `direct_upgrade_window + 10 s`.
    async fn serve_incoming(
        self: Arc<Self>,
        incoming: Incoming,
        open: OpenGuard,
        in_flight: InFlightGuard,
        accepted: mpsc::Sender<Accepted>,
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
        let guard = self.guards.hold(peer);
        self.track(conn.clone(), state.clone(), peer, Some(open), guard);

        // The first stream exists for this side only after the dialer's first write.
        let first_wait = self.upgrade_window + FIRST_STREAM_EXTRA;
        let (send, recv) = match tokio::time::timeout(first_wait, conn.accept_bi()).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                debug!(error = %e, "connection ended before its first stream");
                return;
            }
            Err(_) => {
                debug!("no first stream in time: closing the connection");
                conn.close(VarInt::from_u32(0), b"");
                return;
            }
        };
        let slot = StreamSlot::new(&state);
        // The dialer wrote because its own selected path is direct; this side may select the
        // direct path a moment later. Core checks the path of the first stream once.
        if state.selected() != Selected::Direct && conn.paths().iter().any(|p| p.is_ip()) {
            state.wait_direct(self.upgrade_window).await;
        }
        let stream = IrohStream::new(conn.clone(), send, recv, peer, slot, self.write_stall);
        if accepted
            .send((peer, stream, Some(in_flight)))
            .await
            .is_err()
        {
            return; // the transport is gone
        }
        while let Ok((send, recv)) = conn.accept_bi().await {
            let slot = StreamSlot::new(&state);
            let stream = IrohStream::new(conn.clone(), send, recv, peer, slot, self.write_stall);
            if accepted.send((peer, stream, None)).await.is_err() {
                return;
            }
        }
    }

    /// Takes every incoming connection until the endpoint closes. An unvalidated IP source gets a
    /// QUIC retry first (the dialer's repeated Initial proves it receives at that address); a
    /// source above a limit is refused before any stream.
    pub(crate) async fn accept_loop(self: Arc<Self>, accepted: mpsc::Sender<Accepted>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let source = match incoming.remote_addr() {
                IncomingAddr::Ip(addr) => {
                    if !incoming.remote_addr_validated() {
                        if let Err(e) = incoming.retry() {
                            e.into_incoming().refuse();
                        }
                        continue;
                    }
                    let local = match incoming.local_addr() {
                        LocalTransportAddr::Ip(local) => local,
                        _ => None,
                    };
                    Source::of_ip(addr.ip(), local)
                }
                IncomingAddr::Relay { endpoint_id, .. } => Source::Relayed {
                    id: endpoint_id,
                    known: lock(&self.dialed).contains(&PeerId(*endpoint_id.as_bytes())),
                },
                _ => {
                    incoming.refuse();
                    continue;
                }
            };
            let Some((open, in_flight)) = self.inbound.admit(source) else {
                debug!("inbound limit reached: refused");
                incoming.refuse();
                continue;
            };
            tokio::spawn(
                self.clone()
                    .serve_incoming(incoming, open, in_flight, accepted.clone()),
            );
        }
    }

    /// The peers with an open connection whose last reported path is a relay path.
    pub(crate) fn relayed_peers(&self) -> Vec<PeerId> {
        lock(&self.peers)
            .iter()
            .filter(|(_, p)| p.last == Some(PathKind::Relayed))
            .map(|(peer, _)| *peer)
            .collect()
    }

    /// Open connections to `peer`, both directions, all policies (dials in progress not included).
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn connection_count(&self, peer: PeerId) -> usize {
        lock(&self.peers).get(&peer).map_or(0, |p| p.conns)
    }
}

/// One open connection to a peer in `Pool::peers`, from creation to close.
struct Registered {
    pool: Arc<Pool>,
    peer: PeerId,
}

impl Registered {
    /// The registration and a watch of the peer's "last reported path is a relay path" flag.
    fn new(pool: Arc<Pool>, peer: PeerId) -> (Registered, watch::Receiver<bool>) {
        let relayed = {
            let mut peers = lock(&pool.peers);
            let p = peers.entry(peer).or_insert_with(|| PeerPaths {
                conns: 0,
                relayed: watch::Sender::new(false),
                last: None,
            });
            p.conns += 1;
            p.relayed.subscribe()
        };
        (Registered { pool, peer }, relayed)
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        let mut peers = lock(&self.pool.peers);
        if let Some(p) = peers.get_mut(&self.peer) {
            p.conns -= 1;
            if p.conns == 0 {
                peers.remove(&self.peer);
            }
        }
    }
}

/// Returns when `conn` is closed: by the peer, by the endpoint, or here after `idle` with no open
/// stream (code 0). A new stream restarts the wait; a change of the selected path does not.
async fn close_when_idle(conn: &Connection, state: &ConnState, idle: Duration) {
    let mut live = state.live.subscribe();
    let closed = conn.closed();
    tokio::pin!(closed);
    loop {
        let opened = tokio::select! {
            _ = &mut closed => return,
            idle_now = live.wait_for(|l| l.streams == 0) => match idle_now {
                Ok(l) => l.opened,
                Err(_) => return,
            },
        };
        let deadline = tokio::time::Instant::now() + idle;
        loop {
            tokio::select! {
                biased;
                _ = &mut closed => return,
                changed = live.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let l = *live.borrow_and_update();
                    if l.opened != opened || l.streams > 0 {
                        break; // a new stream: wait for the count to drop to 0 again
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
                    conn.close(VarInt::from_u32(0), b"");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_streams_only_on_a_direct_path() {
        let state = ConnState::new(Some(PathPolicy::DirectOnly));
        assert!(StreamSlot::direct(&state).is_none(), "no path selected yet");
        assert_eq!(state.set_selected(Selected::Direct), PathAction::Continue);
        let slot = StreamSlot::direct(&state).expect("direct");
        assert_eq!(state.stream_count(), 1);
        // A relay selection with a stream: violated before the lock is released.
        assert_eq!(state.set_selected(Selected::Relayed), PathAction::Violate);
        assert!(state.violated());
        assert!(StreamSlot::direct(&state).is_none());
        drop(slot);
        assert_eq!(state.stream_count(), 0);

        // Used, its last stream ended: still violated (a dropped stream is finished, not reset,
        // so its unacknowledged data stays queued and would be resent over the relay).
        let used = ConnState::new(Some(PathPolicy::DirectOnly));
        used.set_selected(Selected::Direct);
        drop(StreamSlot::direct(&used).expect("direct"));
        assert_eq!(used.stream_count(), 0);
        assert_eq!(used.set_selected(Selected::Relayed), PathAction::Violate);
        assert!(used.violated());

        // Never used: the relay selection keeps the connection; no stream until direct again.
        let kept = ConnState::new(Some(PathPolicy::DirectOnly));
        kept.set_selected(Selected::Direct);
        assert_eq!(kept.set_selected(Selected::Relayed), PathAction::Continue);
        assert!(!kept.violated());
        assert!(StreamSlot::direct(&kept).is_none());
        kept.set_selected(Selected::Direct);
        assert!(StreamSlot::direct(&kept).is_some());

        // Final review I1: no path selected (the selected path was abandoned, or the endpoint
        // selected a path this connection does not have yet). A used connection stops, with
        // `Closed` (not `RelayOnly`: no relay-only mark for a direct → direct switch); its open
        // stream stays counted, and no new stream is opened.
        let lost = ConnState::new(Some(PathPolicy::DirectOnly));
        lost.set_selected(Selected::Direct);
        let slot = StreamSlot::direct(&lost).expect("direct");
        assert_eq!(lost.set_selected(Selected::None), PathAction::Violate);
        assert!(!lost.violated(), "not a relay violation");
        assert_eq!(lost.stopped(), Some(TransportError::Closed));
        assert!(StreamSlot::direct(&lost).is_none());
        assert_eq!(lost.stream_count(), 1);
        drop(slot);
        // The first stop stays: a relay selection after it does not turn it into `RelayOnly`.
        assert_eq!(lost.set_selected(Selected::Relayed), PathAction::Violate);
        assert_eq!(lost.stopped(), Some(TransportError::Closed));
        // A relay violation reads `RelayOnly`.
        assert_eq!(state.stopped(), Some(TransportError::RelayOnly));
        // Never used: no path selected keeps it, as a relay selection does.
        let unused = ConnState::new(Some(PathPolicy::DirectOnly));
        unused.set_selected(Selected::Direct);
        assert_eq!(unused.set_selected(Selected::None), PathAction::Continue);
        assert_eq!(unused.stopped(), None);
        assert!(StreamSlot::direct(&unused).is_none());

        // AllowRelay and incoming connections are never stopped for their path.
        for policy in [Some(PathPolicy::AllowRelay), None] {
            let state = ConnState::new(policy);
            let _slot = StreamSlot::new(&state);
            for selected in [Selected::Relayed, Selected::None] {
                assert_eq!(state.set_selected(selected), PathAction::Continue);
                assert!(!state.violated());
                assert_eq!(state.stopped(), None);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn wait_direct_ends_on_a_direct_selection_or_after_the_window() {
        let window = Duration::from_secs(10);
        let state = ConnState::new(None);
        state.set_selected(Selected::Relayed);
        let start = tokio::time::Instant::now();
        state.wait_direct(window).await;
        assert_eq!(start.elapsed(), window, "no upgrade: the whole window");

        let start = tokio::time::Instant::now();
        let upgrade = tokio::spawn({
            let state = state.clone();
            async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                state.set_selected(Selected::Direct);
            }
        });
        state.wait_direct(window).await;
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(2),
            "ends at the upgrade"
        );
        upgrade.await.unwrap();
        let start = tokio::time::Instant::now();
        state.wait_direct(window).await;
        assert_eq!(start.elapsed(), Duration::ZERO, "no wait when direct");
    }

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
                &IrohConfig::default(),
                broadcast::channel(8).0,
            )
            .accept_loop(accepted),
        );
        let pool = Pool::new(
            local.clone(),
            &IrohConfig::default(),
            broadcast::channel(8).0,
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

    /// Only this side's own dials make a relayed id "known" (`inbound`).
    #[tokio::test]
    async fn a_dialed_peer_is_known() {
        let local = loopback_endpoint().await;
        let pool = Pool::new(
            local.clone(),
            &IrohConfig::default(),
            broadcast::channel(8).0,
        );
        let peer = PeerId(*iroh::SecretKey::generate().public().as_bytes());
        assert!(!lock(&pool.dialed).contains(&peer));
        // No address and no lookup: the dial fails at once, the peer is known all the same.
        let dialed = tokio::time::timeout(
            Duration::from_secs(10),
            pool.open_stream(peer, Vec::new(), PathPolicy::AllowRelay),
        )
        .await
        .expect("the dial ends");
        assert!(dialed.is_err());
        assert!(lock(&pool.dialed).contains(&peer));
        local.close().await;
    }

    fn app_close() -> ConnectionError {
        ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
            error_code: VarInt::from_u32(0),
            reason: Default::default(),
        })
    }

    fn quic_error() -> iroh::endpoint::TransportError {
        iroh::endpoint::TransportError::new(
            iroh::endpoint::TransportErrorCode::PROTOCOL_VIOLATION,
            "bad frame".into(),
        )
    }

    #[test]
    fn conn_guards_are_raii() {
        let (tx, mut rx) = broadcast::channel(16);
        let guards = PeerGuards::new(tx);
        let (p, q) = (PeerId([1; 32]), PeerId([2; 32]));
        let lost = |peer| TransportEvent::ConnectionLost { peer };

        // A cancelled dial: its guard drops, count 0, no event.
        drop(guards.hold(p));
        assert_eq!(guards.count(p), 0);
        assert!(rx.try_recv().is_err());

        // A dial's guard passes to the connection it made; that connection times out.
        let dial = guards.hold(p);
        assert_eq!(guards.count(p), 1);
        let conn = dial;
        conn.closed(&ConnectionError::TimedOut);
        assert_eq!(guards.count(p), 0);
        assert_eq!(rx.try_recv().unwrap(), lost(p));
        assert!(rx.try_recv().is_err(), "one event");

        // Two connections: the first ends with an error, the second with the peer's close.
        let (c1, c2) = (guards.hold(p), guards.hold(p));
        c1.closed(&ConnectionError::Reset);
        assert!(rx.try_recv().is_err(), "another connection remains");
        c2.closed(&app_close());
        assert!(rx.try_recv().is_err(), "the peer's close is no error");
        assert_eq!(guards.count(p), 0);

        // A local close never emits, also for the last connection.
        guards.hold(p).closed(&ConnectionError::LocallyClosed);
        assert!(rx.try_recv().is_err());

        // A dial in progress holds the count: the connection's error is not the last word.
        let dialing = guards.hold(p);
        guards.hold(p).closed(&ConnectionError::TimedOut);
        assert!(rx.try_recv().is_err());
        drop(dialing);
        assert!(rx.try_recv().is_err(), "a dial guard never emits");

        // Peers are counted apart.
        let held_q = guards.hold(q);
        guards
            .hold(p)
            .closed(&ConnectionError::ConnectionClosed(quic_error().into()));
        assert_eq!(rx.try_recv().unwrap(), lost(p));
        assert_eq!(guards.count(q), 1);
        held_q.closed(&ConnectionError::TransportError(quic_error()));
        assert_eq!(rx.try_recv().unwrap(), lost(q));
        assert!(guards.is_empty());

        // The close reasons that are errors.
        for e in [
            ConnectionError::TimedOut,
            ConnectionError::Reset,
            ConnectionError::ConnectionClosed(quic_error().into()),
            ConnectionError::TransportError(quic_error()),
            ConnectionError::VersionMismatch,
            ConnectionError::CidsExhausted,
        ] {
            assert!(is_lost(&e), "{e}");
        }
        for e in [ConnectionError::LocallyClosed, app_close()] {
            assert!(!is_lost(&e), "{e}");
        }
    }

    /// Controller note 5 (Task 4 review): the peer's last reported path counts too, so a
    /// `DirectOnly` stream is not opened in the gap between another connection's relay report
    /// and this connection's own watcher.
    #[test]
    fn direct_streams_refused_while_the_peer_is_relayed() {
        let state = ConnState::new(Some(PathPolicy::DirectOnly));
        let (relayed, rx) = watch::channel(true);
        assert!(state.peer_relayed.set(rx).is_ok());
        state.set_selected(Selected::Direct);
        assert!(
            StreamSlot::direct(&state).is_none(),
            "own path direct, the peer's report relayed"
        );
        assert_eq!(state.stream_count(), 0);
        relayed.send_replace(false);
        assert!(StreamSlot::direct(&state).is_some());
    }

    /// Review (fix round 1): the peer's report wakes the upgrade wait. Another connection's
    /// watcher reported the peer relayed while this connection's own path is direct; its report
    /// of direct (`Pool::report_path`) ends the wait at once, not after the window.
    #[tokio::test]
    async fn the_peer_report_wakes_the_upgrade_wait() {
        let local = loopback_endpoint().await;
        let pool = Pool::new(
            local.clone(),
            &IrohConfig::default(),
            broadcast::channel(8).0,
        );
        let peer = PeerId(*iroh::SecretKey::generate().public().as_bytes());
        let (registered, relayed) = Registered::new(pool.clone(), peer);
        let state = ConnState::new(Some(PathPolicy::DirectOnly));
        assert!(state.peer_relayed.set(relayed).is_ok());
        pool.report_path(peer, PathKind::Relayed, false);
        state.set_selected(Selected::Direct);
        let waiter = tokio::spawn({
            let state = state.clone();
            async move { drop(StreamSlot::wait_direct(&state).await) }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiter.is_finished(), "the peer's report is relayed");
        pool.report_path(peer, PathKind::Direct, false);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the report wakes the wait")
            .unwrap();

        // The peer's last registration goes, and the watch sender with it: a wait goes on with
        // the connection's own changes and ends on a direct selection.
        let (second, relayed) = Registered::new(pool.clone(), peer);
        let other = ConnState::new(Some(PathPolicy::DirectOnly));
        assert!(other.peer_relayed.set(relayed).is_ok());
        drop((registered, second));
        assert_eq!(pool.connection_count(peer), 0);
        let waiter = tokio::spawn({
            let other = other.clone();
            async move { drop(StreamSlot::wait_direct(&other).await) }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiter.is_finished(), "no path selected");
        other.set_selected(Selected::Direct);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the connection's own change wakes the wait")
            .unwrap();
        local.close().await;
    }

    /// A dial holds one guard of its peer while it runs, also when its caller is gone, and
    /// drops it when it ends.
    #[tokio::test]
    async fn a_dial_holds_its_guard_until_it_ends() {
        let local = loopback_endpoint().await;
        let (tx, mut rx) = broadcast::channel(8);
        let pool = Pool::new(local.clone(), &IrohConfig::default(), tx);
        // A UDP socket that never reads: the dial waits for an answer.
        let hole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = PeerId(*iroh::SecretKey::generate().public().as_bytes());
        let caller = tokio::spawn({
            let (pool, addr) = (pool.clone(), hole.local_addr().unwrap());
            async move {
                let _ = pool
                    .open_stream(peer, vec![TransportAddr::Ip(addr)], PathPolicy::AllowRelay)
                    .await;
            }
        });
        let start = tokio::time::Instant::now();
        while pool.guards.count(peer) == 0 {
            assert!(start.elapsed() < Duration::from_secs(5), "the dial starts");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        caller.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            pool.guards.count(peer),
            1,
            "the dial runs on without its caller"
        );
        assert_eq!(pool.connection_count(peer), 0, "a dial is no connection");
        local.close().await;
        let start = tokio::time::Instant::now();
        while pool.guards.count(peer) != 0 {
            assert!(start.elapsed() < Duration::from_secs(5), "the dial ends");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(rx.try_recv().is_err(), "a dial never emits ConnectionLost");

        // A dial that fails at once (no address) leaves no count either.
        let other = loopback_endpoint().await;
        let pool = Pool::new(
            other.clone(),
            &IrohConfig::default(),
            broadcast::channel(8).0,
        );
        assert!(
            pool.open_stream(peer, Vec::new(), PathPolicy::DirectOnly)
                .await
                .is_err()
        );
        assert!(pool.guards.is_empty());
        other.close().await;
    }

    async fn wait_count(guards: &PeerGuards, peer: PeerId, want: usize) {
        let start = tokio::time::Instant::now();
        while guards.count(peer) != want {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "count {} is not {want}",
                guards.count(peer)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Both directions count: each incoming connection holds a guard of its peer from its
    /// handshake until it closes, as each outgoing one does.
    #[tokio::test]
    async fn incoming_connections_hold_guards() {
        let (a_end, b_end) = (loopback_endpoint().await, loopback_endpoint().await);
        let (a_tx, mut a_rx) = broadcast::channel(8);
        let a = Pool::new(a_end.clone(), &IrohConfig::default(), a_tx);
        let (b_tx, mut b_rx) = broadcast::channel(8);
        let b = Pool::new(b_end.clone(), &IrohConfig::default(), b_tx);
        let (accepted, mut a_streams) = mpsc::channel(8);
        tokio::spawn(a.clone().accept_loop(accepted));
        let (pa, pb) = (
            PeerId(*a_end.id().as_bytes()),
            PeerId(*b_end.id().as_bytes()),
        );
        let addrs: Vec<TransportAddr> = a_end.addr().addrs.into_iter().collect();
        let mut held = Vec::new();
        for policy in [PathPolicy::AllowRelay, PathPolicy::DirectOnly] {
            let mut s = tokio::time::timeout(
                Duration::from_secs(10),
                b.open_stream(pa, addrs.clone(), policy),
            )
            .await
            .expect("connect ends")
            .expect("B connects");
            tokio::io::AsyncWriteExt::write_all(&mut s, b"x")
                .await
                .unwrap();
            let (from, sa, _in_flight) =
                tokio::time::timeout(Duration::from_secs(10), a_streams.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(from, pb);
            held.push((s, sa));
        }
        wait_count(&a.guards, pb, 2).await;
        assert_eq!(b.guards.count(pa), 2);
        assert_eq!(a.connection_count(pb), 2);
        // B quits: B's connections close locally, A reads the peer's close (no error); every
        // guard goes, and neither side sends ConnectionLost.
        b_end.close().await;
        wait_count(&a.guards, pb, 0).await;
        wait_count(&b.guards, pa, 0).await;
        assert!(
            a_rx.try_recv().is_err(),
            "a peer that quit is no ConnectionLost"
        );
        assert!(
            b_rx.try_recv().is_err(),
            "this side's own close is no ConnectionLost"
        );
        drop(held);
        a_end.close().await;
    }

    #[test]
    fn policies_are_separate_keys() {
        let peer = PeerId([1; 32]);
        assert!(Key::new(peer, PathPolicy::DirectOnly) != Key::new(peer, PathPolicy::AllowRelay));
        assert!(Key::new(peer, PathPolicy::DirectOnly) == Key::new(peer, PathPolicy::DirectOnly));
    }
}
