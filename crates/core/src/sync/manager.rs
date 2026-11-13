//! The sync manager (§5, ADR 0002): accept dispatch, the scheduler, backoff, relay policy and
//! the sync status of each vault. `Node` owns one.
//!
//! Tasks, all in one `JoinSet` that `shutdown` aborts and awaits:
//! - the accept loop: `Transport::accept`, then one handshake task per stream, so a silent
//!   dialer never blocks the next one. The first frame of a stream comes before anything is
//!   known of the dialer but its `PeerId`: it may be at most `FIRST_FRAME_LIMIT` bytes and
//!   must come within `FIRST_FRAME_WAIT` (10 s). At most `HANDSHAKE_LIMIT` streams in all wait
//!   for it at one time, and at most `peer_handshake_limit` of one dialer: 4 for a dialer that
//!   is not a valid member of a vault this node serves, and for a member the number of vaults
//!   they share plus 2 (a member dials every shared vault at once, one stream each), up to
//!   half of `HANDSHAKE_LIMIT`, so one member cannot hold every slot either (a stream above
//!   either limit is dropped at once, before any read);
//! - the scheduler (`run`): reacts to the triggers of §5 and to its retry timer, and dials.
//!   A member change sends `VaultsChanged` (`Core::members_changed`), so a new member is
//!   dialed at once, and the open sessions of the vault send `Members` to their peers;
//! - one task per dial (connect, `Hello`, then the session) and per accepted stream (first
//!   frame, then `Hello` and the session, or a join request: `join::handle_join_request`);
//! - one task per `join_topic`;
//! - the invite watcher (`Invites::watch`): burns pending invites on a lock and on their local
//!   deadline (plan 1B Task 6).
//!
//! Leave (plan 1B Task 8). `quiesce` marks the vault as leaving, drops its slots (which cancels
//! their tasks), burns its invite and waits until its slot tasks are gone (`Live`). A leaving
//! vault gets no view, no dial and no `Hello` answer. `forget` then drops what the manager keeps
//! of the vault, and `resume` clears the mark when the leave failed. `Node::leave` runs them
//! around `Core::leave_vault`.
//!
//! State. One std `Mutex<State>`, never held across an `.await` and never held while the store
//! mutex, the key store or the transport is used. Each (vault, peer) has at most one `Slot`: a
//! dial in progress or an open session. A slot carries an id; a task reports its outcome only
//! while its slot still has that id, so a replaced slot's task changes nothing. Dropping a slot
//! drops its `cancel` sender, which ends the task that owns it (and drops its stream).
//!
//! Simultaneous dials: the session dialed by the lower `PeerId` stays, unless that dial is
//! still in `connect`. A responder refuses an incoming `Hello` (it closes the stream without an
//! answer) only when the dialer has the higher id and this side has its own dial to it with a
//! stream: its `connect` returned (the `Hello` is on the way), or its session is open for at
//! most `NETWORK_WAIT`. Otherwise the incoming session replaces whatever slot exists, which
//! ends that slot's task. A dial still in `connect` loses because a dial to a stale address can
//! stall there up to the QUIC handshake timeout, and the peer that reached this side must not
//! wait that long. The peer dials only when it has no session, so an open session it dials
//! again is stale (after 30 s also one this side dialed: a peer that restarted is not locked
//! out by a session whose stream has not failed yet here). The losing dialer reads `Closed` and
//! counts one failure, which the session that stays resets when it succeeds.
//! `TransportEvent::ConnectionLost` ends every slot of that peer at once, with the outcome of a
//! session the network ended.
//!
//! Status, per vault, over its valid members (`SyncStatus`):
//! - `Paused { relay_only }` when a member is marked relay-only;
//! - else `Syncing` when a reachable member has not completed a session: an open session
//!   before its `Done` exchange, or a session that ended incomplete and waits for its retry;
//! - else `InSync` when a reachable member exists (each has completed a session);
//! - else `NoPeers`.
//!
//! A member is reachable from its last session start until a connect or a handshake with it
//! fails. A relay-only mark comes from a `RelayOnly` connect error, a session that ends with
//! `RelayOnly`, or a relay refusal (`Hello { vaults: [] }` on a relayed stream, SQ39), on
//! either side. `VaultsChanged`, `PathChanged { Direct }` and `PeerSeen` lift the dial gate of
//! a mark: the member is dialed again, and the mark stays shown until that attempt decides (a
//! session that starts clears it; another refusal keeps it). So the status does not flash
//! `NoPeers` between the trigger and the answer. A relay-only peer may never send a trigger,
//! so the gate also opens `RELAY_ONLY_RETRY` (5 min) after the mark was set: one dial with the
//! vault's policy, shown as `Paused` too until it decides. Another `RelayOnly` result sets the
//! mark again, so a (vault, peer) gets at most one dial per 5 minutes without a trigger. The
//! mark lives in memory only.
//!
//! Health (`Manager::health`, `Node::sync_health`): each session reports what it proves of its
//! peer (`session::Observation`), and the manager keeps the last time of each per (vault, peer)
//! in memory (`HealthMap`). A leave drops them (`forget`).
//!
//! Backoff, per (vault, peer), decided by `verdict`: a failure is a connect error other than
//! `RelayOnly`, a failed handshake, or a session that ends incomplete, degraded or with an
//! error other than `RelayOnly`; a success is a session that ends complete and not degraded,
//! or a completed session that the network ended (a transport error after `on_complete`: sleep,
//! idle timeout, the peer quit; `degraded` is not known then). Nothing else (relay-only, a
//! replaced slot) changes it. Base `min(300 s, max(1 s, 2 × base))`, delay
//! `base × uniform(0.5, 1.0)`; a success sets the base to 0 and the peer is due after
//! `1 s × uniform(0.5, 1.0)` (not at once: no reconnect loop at network speed). Each outcome is
//! persisted in `peers` (`backoff_ms`, `next_attempt` in wall ms of the core clock); `start`
//! converts `next_attempt` back to a tokio instant.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures::StreamExt;
use rand::Rng;
use rand::rngs::OsRng;
use tokio::io::AsyncWriteExt;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::core::{Core, CoreEvent, LocalWrite, SyncStatus};
use crate::invite::Invites;
use crate::join::{self, Confirms};
use crate::members::valid_peers;
use crate::store::Store;
use crate::sync::health::{HealthMap, MemberHealth, VaultHealth};
use crate::sync::session::{Observation, SessionOpts, SessionOutcome, run_session};
use crate::transport::{
    AddrHint, PathKind, PathPolicy, Stream, Transport, TransportError, TransportEvent,
};
use crate::vault::MemberInfo;
use crate::wire::{self, Msg};
use crate::{Error, PeerId, Result, Topic, VaultId};

/// The bound on every network wait of the manager: connect, the `Hello` exchange, the
/// answer to a refused stream (§6, SQ19).
pub(crate) const NETWORK_WAIT: Duration = Duration::from_secs(30);
/// The first retry base, and the lowest.
const BACKOFF_MIN_MS: u64 = 1_000;
/// The highest retry base (§5: 1 s → 5 min).
const BACKOFF_MAX_MS: u64 = 300_000;
/// How long a relay-only mark closes the dial gate of its (vault, peer) when no trigger lifts
/// it: then one dial tries again (a relay-only peer may never send a trigger).
pub(crate) const RELAY_ONLY_RETRY: Duration = Duration::from_secs(300);
/// `write_msg` refuses a longer `device_name`.
const DEVICE_NAME_LIMIT: usize = 512;
/// The largest first frame of an accepted stream: a `Hello` or a `JoinRequest`, read before
/// the peer is known to be a member (both are far smaller).
pub(crate) const FIRST_FRAME_LIMIT: usize = 4_096;
/// Accepted streams that may wait for their first frame at one time, members included. A
/// stream above it is dropped at once.
pub(crate) const HANDSHAKE_LIMIT: usize = 64;
/// Accepted streams of one dialer (the transport-authenticated `PeerId`) that may wait for
/// their first frame at one time, so one stranger cannot hold every slot of
/// `HANDSHAKE_LIMIT`. It is the limit of a dialer that is not a valid member of a vault this
/// node serves, and the least limit of a member (`peer_handshake_limit`). A stream above it is
/// dropped at once.
pub(crate) const PEER_HANDSHAKE_LIMIT: usize = 4;

/// The accepted streams of one dialer that may wait for their first frame at one time, by the
/// number of vaults this node serves in which it is a valid member (`State::shared_vaults`).
/// A member dials every shared vault at once, one stream each, so `shared + 2` (but at least
/// `PEER_HANDSHAKE_LIMIT`, which is also the limit of a non-member, `shared == 0`). At most
/// half of `HANDSHAKE_LIMIT`: a buggy or compromised member cannot hold every slot.
pub(crate) fn peer_handshake_limit(shared: usize) -> usize {
    (shared + 2).clamp(PEER_HANDSHAKE_LIMIT, HANDSHAKE_LIMIT / 2)
}
/// How long an accepted stream may wait for its first frame (a `Hello` or a `JoinRequest`,
/// under 1 KiB). The later waits keep `NETWORK_WAIT`.
const FIRST_FRAME_WAIT: Duration = Duration::from_secs(10);
/// What a peer's device name becomes when nothing of it is left to show.
pub(crate) const UNNAMED_DEVICE: &str = "Unnamed device";

/// The retry base after one more failure.
fn next_backoff(base_ms: u64) -> u64 {
    base_ms
        .saturating_mul(2)
        .clamp(BACKOFF_MIN_MS, BACKOFF_MAX_MS)
}

/// `base × uniform(0.5, 1.0)`, in whole ms.
fn jittered(base_ms: u64) -> u64 {
    OsRng.gen_range(base_ms / 2..=base_ms)
}

/// `name` cut to at most 512 bytes at a char boundary.
pub(crate) fn hello_name(name: &str) -> String {
    let mut end = name.len().min(DEVICE_NAME_LIMIT);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_owned()
}

/// A device name as another device sent it (`Hello`, `JoinRequest`), made safe to store and
/// show. Applied on arrival, before the name is stored (`peers.name`) or put in an event
/// (`JoinConfirm`, `JoinAdmittedNoAck`): another device chooses these bytes.
///
/// Removes the control characters (general category Cc: line breaks, tabs, C1 controls), the
/// line and paragraph separators (U+2028, U+2029) and the bidi formatting characters (U+061C,
/// U+200E, U+200F, U+202A–U+202E, U+2066–U+2069), so a name cannot add a line to a dialog
/// (a false "Code: 123 456") or turn the text around it. Then trims white space and cuts to
/// 512 bytes at a char boundary. A name with nothing left is `UNNAMED_DEVICE`.
pub(crate) fn peer_device_name(received: &str) -> String {
    let kept: String = received
        .chars()
        .filter(|c| !c.is_control() && !is_line_or_bidi_format(*c))
        .collect();
    let name = hello_name(kept.trim());
    let name = name.trim_end();
    if name.is_empty() {
        UNNAMED_DEVICE.to_owned()
    } else {
        name.to_owned()
    }
}

/// U+2028, U+2029 and the bidi formatting characters (marks, embeddings, overrides, isolates).
fn is_line_or_bidi_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// The one answer to a `Hello` this device does not take: unknown topic, not a member, or a
/// relayed stream to a direct-only vault (SQ39). No device name, so a stranger learns nothing.
fn refusal() -> Msg {
    Msg::Hello {
        vaults: Vec::new(),
        device_name: String::new(),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sends `msg`, ends the write side, and lets the caller drop the stream. Best effort, bounded.
pub(crate) async fn answer_and_close(stream: &mut Box<dyn Stream>, msg: &Msg) {
    let _ = tokio::time::timeout(NETWORK_WAIT, async {
        wire::write_msg(stream, msg).await?;
        stream
            .shutdown()
            .await
            .map_err(|e| Error::Transport(crate::transport::classify(&e)))
    })
    .await;
}

/// How many tasks of each vault own a session slot: a dial, or an accepted stream that passed
/// the `Hello` checks. A task holds a [`LiveGuard`] from the moment its slot exists until its
/// future is gone, finished or dropped by a cancel. A poll that runs finishes before its future
/// drops, so when `idle(vault)` returns no task of the vault writes the store any more (Leave).
/// A leaf lock of its own: a guard may drop anywhere, also with the state lock held.
#[derive(Default)]
struct Live {
    counts: Mutex<HashMap<VaultId, usize>>,
    ended: Notify,
}

/// A running slot task of a vault (see [`Live`]).
pub(crate) struct LiveGuard {
    live: Arc<Live>,
    vault: VaultId,
}

impl Live {
    fn enter(live: &Arc<Live>, vault: VaultId) -> LiveGuard {
        *lock(&live.counts).entry(vault).or_default() += 1;
        LiveGuard {
            live: Arc::clone(live),
            vault,
        }
    }

    /// Returns when no slot task of `vault` lives.
    async fn idle(&self, vault: VaultId) {
        loop {
            // Before the check: an end after the check wakes this future.
            let ended = self.ended.notified();
            if !lock(&self.counts).contains_key(&vault) {
                return;
            }
            ended.await;
        }
    }
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        {
            let mut counts = lock(&self.live.counts);
            if let Some(n) = counts.get_mut(&self.vault) {
                *n -= 1;
                if *n == 0 {
                    counts.remove(&self.vault);
                }
            }
        }
        self.live.ended.notify_waiters();
    }
}

/// The accepted streams that wait for their first frame: in all (`HANDSHAKE_LIMIT`) and per
/// dialer (`peer_handshake_limit`). The mutex is a leaf, never held across an `.await`.
#[derive(Default)]
struct Handshakes {
    waiting: Mutex<Waiting>,
}

#[derive(Default)]
struct Waiting {
    total: usize,
    /// Only dialers with a stream in the phase have an entry.
    per_peer: HashMap<PeerId, usize>,
}

/// One accepted stream of `peer` in its first-frame phase. Dropping it (the frame came, the
/// wait timed out, or the task was aborted) frees both slots. The limit it was admitted under
/// is not kept: every guard holds exactly one slot of the total and one of its dialer, so a
/// change of membership meanwhile cannot unbalance the counts.
struct HandshakeGuard {
    handshakes: Arc<Handshakes>,
    peer: PeerId,
}

impl Handshakes {
    /// A guard for one more stream of `peer`; `None` when `HANDSHAKE_LIMIT` streams in all wait
    /// already, or `peer_limit` streams of `peer` do (`peer_handshake_limit`).
    fn enter(
        handshakes: &Arc<Handshakes>,
        peer: PeerId,
        peer_limit: usize,
    ) -> Option<HandshakeGuard> {
        let mut w = lock(&handshakes.waiting);
        let mine = w.per_peer.get(&peer).copied().unwrap_or(0);
        if w.total >= HANDSHAKE_LIMIT || mine >= peer_limit {
            return None;
        }
        w.total += 1;
        w.per_peer.insert(peer, mine + 1);
        Some(HandshakeGuard {
            handshakes: Arc::clone(handshakes),
            peer,
        })
    }
}

impl Drop for HandshakeGuard {
    fn drop(&mut self) {
        let mut w = lock(&self.handshakes.waiting);
        w.total -= 1;
        if let Some(n) = w.per_peer.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                w.per_peer.remove(&self.peer);
            }
        }
    }
}

/// What the scheduler knows of one vault, read from the store at each scan.
struct View {
    topic: Topic,
    allow_relay: bool,
    /// Valid members, this device left out.
    members: BTreeSet<PeerId>,
    names: BTreeMap<PeerId, String>,
    hints: BTreeMap<PeerId, Vec<u8>>,
}

impl View {
    fn policy(&self) -> PathPolicy {
        policy(self.allow_relay)
    }
}

fn policy(allow_relay: bool) -> PathPolicy {
    if allow_relay {
        PathPolicy::AllowRelay
    } else {
        PathPolicy::DirectOnly
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reach {
    Unknown,
    Unreachable,
    Reachable,
}

/// Per (vault, peer) scheduling and status state.
struct Peer {
    /// Un-jittered retry base; 0 after a success.
    backoff_ms: u64,
    /// No dial before this instant.
    due: Instant,
    reach: Reach,
    /// A session with the peer completed since it became reachable.
    synced: bool,
    relay_only: bool,
    /// When the relay-only mark was last set; its dial gate opens `RELAY_ONLY_RETRY` later.
    /// Means nothing while `relay_only` is false.
    relay_only_at: Instant,
    /// A trigger lifted the dial gate of the relay-only mark; the next attempt decides.
    relay_retry: bool,
}

impl Peer {
    fn new(due: Instant) -> Peer {
        Peer {
            backoff_ms: 0,
            due,
            reach: Reach::Unknown,
            synced: false,
            relay_only: false,
            relay_only_at: due,
            relay_retry: false,
        }
    }

    /// A session with the peer starts.
    fn opened(&mut self) {
        self.reach = Reach::Reachable;
        self.synced = false;
        self.relay_only = false;
        self.relay_retry = false;
    }

    /// Sets the relay-only mark at `now`: its dial gate opens on a trigger or at
    /// `now + RELAY_ONLY_RETRY`.
    fn mark_relay_only(&mut self, now: Instant) {
        self.reach = Reach::Unknown;
        self.synced = false;
        self.relay_only = true;
        self.relay_only_at = now;
        self.relay_retry = false;
    }

    /// When the relay-only mark opens its dial gate without a trigger.
    fn relay_retry_at(&self) -> Instant {
        self.relay_only_at + RELAY_ONLY_RETRY
    }

    /// One more failure; returns what to persist.
    fn fail(&mut self, now: Instant, wall_ms: u64) -> (u64, u64) {
        self.backoff_ms = next_backoff(self.backoff_ms);
        let delay = jittered(self.backoff_ms);
        self.due = now + Duration::from_millis(delay);
        (self.backoff_ms, wall_ms.saturating_add(delay))
    }

    /// A success: base 0, next attempt after `1 s × uniform(0.5, 1.0)`; returns what to
    /// persist.
    fn succeed(&mut self, now: Instant, wall_ms: u64) -> (u64, u64) {
        self.backoff_ms = 0;
        let delay = jittered(BACKOFF_MIN_MS);
        self.due = now + Duration::from_millis(delay);
        (0, wall_ms.saturating_add(delay))
    }

    /// Applies `verdict`; returns the retry state to persist, if it changed.
    fn apply(&mut self, verdict: Verdict, now: Instant, wall_ms: u64) -> Option<(u64, u64)> {
        match verdict {
            Verdict::RelayOnly => {
                self.mark_relay_only(now);
                None
            }
            Verdict::Unreachable => {
                self.reach = Reach::Unreachable;
                self.synced = false;
                self.relay_only = false;
                self.relay_retry = false;
                Some(self.fail(now, wall_ms))
            }
            Verdict::Success => {
                self.reach = Reach::Reachable;
                self.synced = true;
                Some(self.succeed(now, wall_ms))
            }
            Verdict::Failure { synced } => {
                self.synced &= synced;
                Some(self.fail(now, wall_ms))
            }
        }
    }

    /// Due, and no relay-only mark closes the gate: none, lifted by a trigger, or older than
    /// `RELAY_ONLY_RETRY`.
    fn dialable(&self, now: Instant) -> bool {
        (!self.relay_only || self.relay_retry || now >= self.relay_retry_at()) && self.due <= now
    }

    /// When the scheduler may dial the peer next (a slot aside): `due`, and for a relay-only
    /// mark without a lift not before its gate opens.
    fn next_dial(&self) -> Instant {
        if self.relay_only && !self.relay_retry {
            self.due.max(self.relay_retry_at())
        } else {
            self.due
        }
    }
}

enum Phase {
    /// `connected`: the `connect` returned and this side sends its `Hello` on the stream.
    Dialing { connected: bool },
    Open {
        path: watch::Sender<PathKind>,
        policy: PathPolicy,
    },
}

/// A dial in progress or an open session with one peer for one vault.
struct Slot {
    id: u64,
    /// This side dialed.
    dialer: bool,
    phase: Phase,
    /// When the slot was created; for an open slot, when its session started.
    since: Instant,
    /// `on_complete` ran for this session.
    completed: bool,
    /// Dropping it ends the task that owns the slot.
    _cancel: oneshot::Sender<()>,
}

impl Slot {
    /// An open session older than `NETWORK_WAIT`: a dial of the peer replaces it even when
    /// this side dialed it (a restarted peer is not locked out by a stream that has not failed
    /// here yet).
    fn replaceable_at(&self, now: Instant) -> bool {
        matches!(self.phase, Phase::Open { .. }) && now.duration_since(self.since) > NETWORK_WAIT
    }

    /// Whether this slot wins over an incoming `Hello` of a peer with a higher id (the
    /// simultaneous-dial rule): a dial of this side with a stream, whose `connect` returned or
    /// whose session is open and not `replaceable_at(now)`. A dial still in `connect` loses.
    fn holds_against_incoming(&self, now: Instant) -> bool {
        self.dialer
            && match self.phase {
                Phase::Dialing { connected } => connected,
                Phase::Open { .. } => !self.replaceable_at(now),
            }
    }
}

#[cfg(test)]
#[derive(Default)]
struct TestLog {
    dials: Vec<(VaultId, PeerId, Instant)>,
    sessions_started: u64,
    /// `scan` calls.
    scans: u64,
    /// `TransportEvent::PeerSeen` events handled.
    peer_seen: u64,
    /// Every settled slot outcome, in order.
    verdicts: Vec<(VaultId, PeerId, Verdict)>,
}

#[derive(Default)]
struct State {
    stopped: bool,
    tasks: JoinSet<()>,
    next_id: u64,
    /// `Core::vault_topics`, read on start, on `VaultsChanged`, on a lag of core events, and by
    /// the next scan after a read failed (`topics_stale`). An unknown topic in a `Hello` does
    /// not read it again (`Manager::vault_of`).
    topics: Vec<(VaultId, Topic)>,
    /// The last read of `topics` failed: the next scan reads them again.
    topics_stale: bool,
    /// Topics joined, or being joined.
    joined: HashSet<Topic>,
    /// Vaults a `Node::leave` works on: no view, no dial, no `Hello` answer.
    leaving: HashSet<VaultId>,
    /// Counts the vaults forgotten (`Manager::forget`). A scan or a topic read that started
    /// before a forget and ends after it holds stale data and is dropped.
    forgets: u64,
    views: BTreeMap<VaultId, View>,
    peers: HashMap<(VaultId, PeerId), Peer>,
    slots: HashMap<(VaultId, PeerId), Slot>,
    /// The last status of each vault in `views`.
    statuses: BTreeMap<VaultId, SyncStatus>,
    /// What the sessions observed of each (vault, peer), for `health` (memory only).
    health: HealthMap,
    lan_blocked: bool,
    #[cfg(test)]
    log: TestLog,
}

impl State {
    fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn peer(&mut self, key: (VaultId, PeerId)) -> &mut Peer {
        self.peers
            .entry(key)
            .or_insert_with(|| Peer::new(Instant::now()))
    }

    /// Whether `vault` is a vault of this node that no leave works on: it has a topic, and the
    /// mark is not set. `hello` asks it under the lock that takes the slot, because the checks
    /// before it ran without the lock.
    fn serves(&self, vault: VaultId) -> bool {
        !self.leaving.contains(&vault) && self.topics.iter().any(|(v, _)| *v == vault)
    }

    /// In how many vaults this node serves `peer` is a valid member, by the views the last scan
    /// read (a vault that is left has no view). A member that no scan has read yet counts as a
    /// stranger (0), and a revoked one as a member, until the next scan (`VaultsChanged` starts
    /// it).
    fn shared_vaults(&self, peer: PeerId) -> usize {
        self.views
            .iter()
            .filter(|(vault, view)| self.serves(**vault) && view.members.contains(&peer))
            .count()
    }

    /// `peer` is a valid member of a vault in the last scan (in memory, no store read).
    fn is_member(&self, peer: PeerId) -> bool {
        self.views.values().any(|view| view.members.contains(&peer))
    }

    /// Removes the slot `key` if it is still the one with `id`.
    fn take_slot(&mut self, key: (VaultId, PeerId), id: u64) -> Option<Slot> {
        if self.slots.get(&key).is_some_and(|s| s.id == id) {
            self.slots.remove(&key)
        } else {
            None
        }
    }

    /// Recomputes every vault's status; returns the changes, in vault order.
    fn refresh_statuses(&mut self) -> Vec<(VaultId, SyncStatus)> {
        let State {
            views,
            peers,
            statuses,
            ..
        } = self;
        statuses.retain(|vault, _| views.contains_key(vault));
        let mut changes = Vec::new();
        for (vault, view) in views.iter() {
            let status = status_of(peers, *vault, view);
            if statuses.get(vault).unwrap_or(&SyncStatus::NoPeers) != &status {
                changes.push((*vault, status.clone()));
            }
            statuses.insert(*vault, status);
        }
        changes
    }

    /// Ends every `AllowRelay` session that runs on a relayed path of a vault that is direct
    /// only now: the relay setting was turned off (SQ5). The member shows as relay-only.
    fn enforce_policy(&mut self) {
        let stale: Vec<(VaultId, PeerId)> = self
            .slots
            .iter()
            .filter(|((vault, _), slot)| match &slot.phase {
                Phase::Open { path, policy } => {
                    *policy == PathPolicy::AllowRelay
                        && *path.borrow() == PathKind::Relayed
                        && self.views.get(vault).is_some_and(|v| !v.allow_relay)
                }
                Phase::Dialing { .. } => false,
            })
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            self.relay_only(key);
        }
    }

    /// The earliest time a member without a slot may be dialed (`Peer::next_dial`): its due
    /// time, and for a relay-only mark without a lift not before `relay_only_at +
    /// RELAY_ONLY_RETRY`. A time that has passed counts too: every member that was dialable
    /// when the last scan ran got a slot then, so a passed time here fell between that scan and
    /// now, and the timer fires at once.
    fn next_due(&self) -> Option<Instant> {
        if self.stopped {
            return None;
        }
        self.views
            .iter()
            .flat_map(|(vault, view)| view.members.iter().map(move |p| (*vault, *p)))
            .filter(|key| !self.slots.contains_key(key))
            .filter_map(|key| self.peers.get(&key))
            .map(Peer::next_dial)
            .min()
    }

    /// Records the outcome of `slot` (already removed) for `key`; returns what to persist.
    fn settle(
        &mut self,
        key: (VaultId, PeerId),
        slot: &Slot,
        outcome: &Outcome,
        now: Instant,
        wall_ms: u64,
    ) -> Option<(u64, u64)> {
        let verdict = verdict(outcome, slot.completed);
        #[cfg(test)]
        self.log.verdicts.push((key.0, key.1, verdict));
        self.peer(key).apply(verdict, now, wall_ms)
    }

    /// `TransportEvent::ConnectionLost`: ends every slot of `peer`. An open session ends as one
    /// the network closed; a dial in progress as a failed connect. Returns what to persist.
    fn lose_connection(
        &mut self,
        peer: PeerId,
        now: Instant,
        wall_ms: u64,
    ) -> Vec<((VaultId, PeerId), (u64, u64))> {
        let keys: Vec<(VaultId, PeerId)> = self
            .slots
            .keys()
            .filter(|(_, p)| *p == peer)
            .copied()
            .collect();
        let mut persist = Vec::new();
        for key in keys {
            let Some(slot) = self.slots.remove(&key) else {
                continue;
            };
            let outcome = match slot.phase {
                Phase::Open { .. } => {
                    Outcome::Session(Err(Error::Transport(TransportError::Closed)))
                }
                Phase::Dialing { .. } => Outcome::Unreachable,
            };
            if let Some(retry) = self.settle(key, &slot, &outcome, now, wall_ms) {
                persist.push((key, retry));
            }
        }
        persist
    }

    /// `key` is reachable only through a relay that a direct-only side refuses. No session
    /// with it can live on that path, so its slot goes too (a peer that dials again over the
    /// relay has no session of its own: the slot is stale, as in `Manager::hello`).
    fn relay_only(&mut self, key: (VaultId, PeerId)) {
        self.slots.remove(&key);
        self.peer(key).mark_relay_only(Instant::now());
    }
}

fn status_of(peers: &HashMap<(VaultId, PeerId), Peer>, vault: VaultId, view: &View) -> SyncStatus {
    let mut relay_only = Vec::new();
    let (mut syncing, mut synced) = (false, false);
    for peer in &view.members {
        let Some(p) = peers.get(&(vault, *peer)) else {
            continue;
        };
        if p.relay_only {
            relay_only.push(MemberInfo {
                peer: *peer,
                name: view.names.get(peer).cloned(),
                is_self: false,
            });
        } else if p.reach == Reach::Reachable {
            if p.synced {
                synced = true;
            } else {
                syncing = true;
            }
        }
    }
    if !relay_only.is_empty() {
        SyncStatus::Paused { relay_only }
    } else if syncing {
        SyncStatus::Syncing
    } else if synced {
        SyncStatus::InSync
    } else {
        SyncStatus::NoPeers
    }
}

/// How a dial or an accepted stream ended before or during its session.
enum Outcome {
    /// Connect or handshake failed.
    Unreachable,
    /// `RelayOnly` connect error or relay refusal.
    RelayOnly,
    /// The session ended.
    Session(Result<SessionOutcome>),
}

/// What an outcome means for the peer's status and retry state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Verdict {
    /// A relay-only mark; the retry state stays.
    RelayOnly,
    /// A failure that also makes the peer unreachable.
    Unreachable,
    Success,
    /// A failure of a reached peer; `synced` false when the session did not complete.
    Failure {
        synced: bool,
    },
}

/// The outcome of a slot whose session called `on_complete` (`completed`) or not.
fn verdict(outcome: &Outcome, completed: bool) -> Verdict {
    match outcome {
        Outcome::RelayOnly | Outcome::Session(Err(Error::Transport(TransportError::RelayOnly))) => {
            Verdict::RelayOnly
        }
        Outcome::Unreachable => Verdict::Unreachable,
        Outcome::Session(Ok(o)) if o.complete && !o.degraded => Verdict::Success,
        Outcome::Session(Ok(o)) => Verdict::Failure { synced: o.complete },
        // The network ended a completed session (quinn reports a lost connection as an error,
        // not as the end of the stream). `degraded` is not known on this path.
        Outcome::Session(Err(Error::Transport(_))) if completed => Verdict::Success,
        Outcome::Session(Err(_)) => Verdict::Failure { synced: false },
    }
}

/// What `hello` made of an incoming `Hello` under the state lock.
enum Claim {
    /// A slot, its path watch and the guard of its task.
    Open(u64, watch::Receiver<PathKind>, LiveGuard),
    /// Answer with the refusal frame: the vault is gone or being left.
    Refuse,
    /// Close the stream without an answer (stopped, or our own dial wins).
    Close,
}

pub(crate) struct Manager<T: Transport> {
    core: Core,
    transport: Arc<T>,
    me: PeerId,
    /// The local device name for `Hello`, at most 512 bytes.
    hello_name: String,
    /// The options of every session (`NodeOptions`).
    session: SessionOpts,
    state: Mutex<State>,
    /// Taken before `state` by every change that can change a status, and held until the
    /// change is broadcast, so `SyncStatus` events go out in the order they were computed.
    /// Nothing else is taken while it is held.
    emit: Mutex<()>,
    /// Scheduler trigger: `sync_now` (after it made the idle members due), every outcome that
    /// changes a due time, and a relay-only mark set outside the scheduler (`hello`).
    wake: Notify,
    /// The slot tasks that live, per vault (Leave waits on it).
    live: Arc<Live>,
    /// The accepted streams that wait for their first frame.
    handshakes: Arc<Handshakes>,
    /// The invites this device issued and has not burned (plan 1B Task 6).
    invites: Invites,
    /// The open confirm dialogs of joins to this device (`InviteApi::confirm`).
    confirms: Confirms,
    #[cfg(test)]
    dialed: Notify,
    /// A pause for the next `Hello` between its checks and its slot (`pause_next_hello`).
    #[cfg(test)]
    hello_gate: Mutex<Option<HelloGate>>,
}

#[cfg(test)]
struct HelloGate {
    reached: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

impl<T: Transport> Manager<T> {
    /// Subscribes to the core and transport events, loads the stored retry state and spawns the
    /// accept loop and the scheduler on the current runtime.
    pub(crate) fn start(core: Core, transport: Arc<T>, session: SessionOpts) -> Arc<Manager<T>> {
        // Before anything runs: events are not replayed.
        let core_events = core.events();
        let local_writes = core.local_writes();
        let transport_events = transport.events();
        let lock_rx = core.lock_watch();
        let peers = load_peers(&core);
        let manager = Arc::new(Manager {
            me: core.peer_id(),
            hello_name: hello_name(core.device_name()),
            core,
            transport,
            session,
            state: Mutex::new(State {
                peers,
                ..State::default()
            }),
            emit: Mutex::new(()),
            wake: Notify::new(),
            live: Arc::default(),
            handshakes: Arc::default(),
            invites: Invites::default(),
            confirms: Confirms::default(),
            #[cfg(test)]
            dialed: Notify::new(),
            #[cfg(test)]
            hello_gate: Mutex::new(None),
        });
        manager.spawn(Arc::clone(&manager).accept_loop());
        manager.spawn(Arc::clone(&manager).run(core_events, local_writes, transport_events));
        let watcher = Arc::clone(&manager);
        manager.spawn(async move { watcher.invites.watch(&watcher.core, lock_rx).await });
        manager
    }

    pub(crate) fn core(&self) -> &Core {
        &self.core
    }

    pub(crate) fn transport(&self) -> &Arc<T> {
        &self.transport
    }

    pub(crate) fn invites(&self) -> &Invites {
        &self.invites
    }

    pub(crate) fn confirms(&self) -> &Confirms {
        &self.confirms
    }

    pub(crate) fn sync_status(&self, vault: VaultId) -> SyncStatus {
        self.state()
            .statuses
            .get(&vault)
            .cloned()
            .unwrap_or(SyncStatus::NoPeers)
    }

    /// Makes every member without a slot due now and wakes the scheduler, which dials them. The
    /// backoff base stays, so a failure of that dial grows from it; a relay-only mark stays
    /// too (its gate opens on `VaultsChanged`, `PathChanged { Direct }` and `PeerSeen`, or
    /// `RELAY_ONLY_RETRY` after the mark).
    pub(crate) fn sync_now(&self) {
        let now = Instant::now();
        {
            let mut st = self.state();
            let idle: Vec<(VaultId, PeerId)> = st
                .views
                .iter()
                .flat_map(|(vault, view)| view.members.iter().map(move |peer| (*vault, *peer)))
                .filter(|key| !st.slots.contains_key(key))
                .collect();
            for key in idle {
                st.peer(key).due = now;
            }
        }
        self.wake.notify_one();
    }

    pub(crate) fn lan_blocked(&self) -> bool {
        self.state().lan_blocked
    }

    /// Stops at once: no new task, every slot dropped, every invite burned, every task aborted.
    /// Does not wait.
    pub(crate) fn stop_now(&self) {
        drop(self.stop());
    }

    pub(crate) async fn shutdown(self: Arc<Self>) {
        let mut tasks = self.stop();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }

    fn stop(&self) -> JoinSet<()> {
        // No task burns invites any more: burn them now, and take no new one.
        self.invites.close();
        let mut st = self.state();
        st.stopped = true;
        st.slots.clear();
        std::mem::take(&mut st.tasks)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Runs `f` on the state, then broadcasts the status changes it caused (after the state
    /// lock is released). `f` must not call `update`, the store or the transport.
    fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let _order = lock(&self.emit);
        let (out, changes) = {
            let mut st = self.state();
            let out = f(&mut st);
            (out, st.refresh_statuses())
        };
        for (vault, status) in changes {
            self.core.broadcast(CoreEvent::SyncStatus { vault, status });
        }
        out
    }

    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut st = self.state();
        spawn_in(&mut st, task);
    }

    // --- scheduler ---

    async fn run(
        self: Arc<Self>,
        mut core_events: broadcast::Receiver<CoreEvent>,
        mut local_writes: broadcast::Receiver<LocalWrite>,
        mut transport_events: impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static,
    ) {
        self.refresh_topics();
        self.scan();
        let (mut local_open, mut transport_open) = (true, true);
        loop {
            let next = self.next_due();
            tokio::select! {
                event = core_events.recv() => match event {
                    Ok(CoreEvent::Unlocked) => self.scan(),
                    // `set_allow_relay` and a member change (`Core::members_changed`: a join
                    // admitted here, new members from a session) send it too, so the scan
                    // dials a new member at once. A lag may have hidden one.
                    Ok(CoreEvent::VaultsChanged) | Err(RecvError::Lagged(_)) => {
                        self.refresh_topics();
                        self.lift_relay(None);
                        self.scan();
                    }
                    Ok(_) => {}
                    // The manager holds the core, so the channel never closes.
                    Err(RecvError::Closed) => return,
                },
                event = transport_events.next(), if transport_open => match event {
                    Some(event) => self.on_transport_event(event),
                    None => transport_open = false,
                },
                write = local_writes.recv(), if local_open => match write {
                    Ok((vault, _)) => {
                        if self.has_idle_member(vault) {
                            self.scan();
                        }
                    }
                    Err(RecvError::Lagged(_)) => self.scan(),
                    Err(RecvError::Closed) => local_open = false,
                },
                () = self.wake.notified() => self.scan(),
                () = sleep_until(next) => self.scan(),
            }
        }
    }

    fn on_transport_event(self: &Arc<Self>, event: TransportEvent) {
        match event {
            // Anyone on the LAN can announce any id (mDNS is not authenticated): only a member
            // of a vault in the last scan, or a peer whose relay-only gate this opened, costs a
            // scan (which reads the store and checks every member signature).
            TransportEvent::PeerSeen { peer, .. } => {
                #[cfg(test)]
                {
                    self.state().log.peer_seen += 1;
                }
                let opened = self.lift_relay(Some(peer));
                if opened || self.state().is_member(peer) {
                    self.scan();
                }
            }
            TransportEvent::PathChanged { peer, path } => {
                self.update(|st| {
                    for ((_, p), slot) in st.slots.iter() {
                        if *p == peer
                            && let Phase::Open { path: tx, .. } = &slot.phase
                        {
                            tx.send_replace(path);
                        }
                    }
                    st.enforce_policy();
                });
                if path == PathKind::Direct {
                    self.lift_relay(Some(peer));
                }
                self.scan();
            }
            TransportEvent::ConnectionLost { peer } => {
                let (now, wall) = (Instant::now(), self.core.now_ms());
                let persist = self.update(|st| st.lose_connection(peer, now, wall));
                for ((vault, peer), (backoff_ms, next_attempt_ms)) in persist {
                    self.persist(vault, peer, backoff_ms, next_attempt_ms);
                }
                self.scan();
            }
            TransportEvent::LanBlocked { blocked } => {
                self.state().lan_blocked = blocked;
                self.core.broadcast(CoreEvent::LanBlocked { blocked });
            }
        }
    }

    /// The topics of every vault, from the key store. A failure keeps the last list and sets
    /// `topics_stale`, so the next scan reads them again. A list read while a leave finished is
    /// stale (it may name the vault): it is read again.
    fn refresh_topics(&self) {
        loop {
            let forgets = self.state().forgets;
            let read = self.core.vault_topics();
            let mut st = self.state();
            match read {
                Err(_) => {
                    st.topics_stale = true;
                    return;
                }
                Ok(topics) if st.forgets == forgets => {
                    st.topics = topics;
                    st.topics_stale = false;
                    return;
                }
                Ok(_) => {}
            }
        }
    }

    /// Opens the relay-only gate of `peer` (every peer for None) in every vault. Returns whether
    /// a gate was closed before.
    fn lift_relay(&self, peer: Option<PeerId>) -> bool {
        let mut st = self.state();
        let mut opened = false;
        for ((_, p), state) in st.peers.iter_mut() {
            if state.relay_only && peer.is_none_or(|peer| peer == *p) {
                opened |= !state.relay_retry;
                state.relay_retry = true;
            }
        }
        opened
    }

    fn has_idle_member(&self, vault: VaultId) -> bool {
        let st = self.state();
        st.views.get(&vault).is_some_and(|view| {
            view.members
                .iter()
                .any(|p| !st.slots.contains_key(&(vault, *p)))
        })
    }

    /// The earliest due time of a member that waits for its retry (`State::next_due`).
    fn next_due(&self) -> Option<Instant> {
        self.state().next_due()
    }

    /// Reads the vaults from the store, joins new topics, and dials every member that has no
    /// slot and is dialable (`Peer::dialable`: due, and no closed relay-only gate). Reads the
    /// topics first when the last read failed.
    fn scan(self: &Arc<Self>) {
        #[cfg(test)]
        {
            self.state().log.scans += 1;
        }
        let stale = self.state().topics_stale;
        if stale {
            self.refresh_topics();
        }
        let (topics, forgets) = {
            let st = self.state();
            (st.topics.clone(), st.forgets)
        };
        let read: Vec<(VaultId, Option<View>)> = topics
            .iter()
            .map(|(vault, topic)| (*vault, self.read_view(*vault, *topic).ok()))
            .collect();
        let now = Instant::now();
        self.update(|st| {
            if st.forgets != forgets {
                // A leave finished while this scan read the store: a view of the left vault may
                // be among them. Scan again.
                self.wake.notify_one();
                return;
            }
            let mut views = BTreeMap::new();
            for (vault, view) in read {
                if st.leaving.contains(&vault) {
                    continue;
                }
                // A failed read keeps the last view of the vault.
                if let Some(view) = view.or_else(|| st.views.remove(&vault)) {
                    views.insert(vault, view);
                }
            }
            st.views = views;
            st.enforce_policy();
            if st.stopped {
                return;
            }
            for (vault, topic) in &topics {
                if !st.leaving.contains(vault) && st.joined.insert(*topic) {
                    let manager = Arc::clone(self);
                    let topic = *topic;
                    spawn_in(st, async move { manager.join(topic).await });
                }
            }
            let mut dials = Vec::new();
            for (vault, view) in &st.views {
                for peer in &view.members {
                    let key = (*vault, *peer);
                    if st.slots.contains_key(&key) {
                        continue;
                    }
                    let dialable = st.peers.get(&key).is_none_or(|p: &Peer| p.dialable(now));
                    if dialable {
                        let hint = view.hints.get(peer).cloned().map(AddrHint);
                        dials.push((key, view.topic, view.policy(), hint));
                    }
                }
            }
            for (key, topic, policy, hint) in dials {
                let id = st.take_id();
                let live = Live::enter(&self.live, key.0);
                let (cancel, cancelled) = oneshot::channel();
                st.peer(key);
                st.slots.insert(
                    key,
                    Slot {
                        id,
                        dialer: true,
                        phase: Phase::Dialing { connected: false },
                        since: now,
                        completed: false,
                        _cancel: cancel,
                    },
                );
                let manager = Arc::clone(self);
                spawn_in(
                    st,
                    cancellable(cancelled, async move {
                        let _live = live;
                        manager.dial(key, id, topic, policy, hint).await;
                    }),
                );
            }
        });
    }

    fn read_view(&self, vault: VaultId, topic: Topic) -> Result<View> {
        let (genesis, records, allow_relay, rows) = {
            let store = self.core.store();
            (
                store.vault_genesis(vault)?,
                store.members(vault)?.0,
                store.allow_relay(vault)?,
                store.peer_rows(vault)?,
            )
        };
        let genesis = genesis.ok_or(Error::NotFound)?;
        let mut members = valid_peers(vault, &genesis, &records);
        members.remove(&self.me);
        let mut names = BTreeMap::new();
        let mut hints = BTreeMap::new();
        for row in rows {
            if let Some(name) = row.name {
                names.insert(row.peer, name);
            }
            if let Some(hint) = row.addr_hint {
                hints.insert(row.peer, hint);
            }
        }
        Ok(View {
            topic,
            allow_relay,
            members,
            names,
            hints,
        })
    }

    /// Joins `topic`; a failure lets the next scan try again.
    async fn join(self: Arc<Self>, topic: Topic) {
        let joined = tokio::time::timeout(NETWORK_WAIT, self.transport.join_topic(topic)).await;
        if !matches!(joined, Ok(Ok(()))) {
            self.state().joined.remove(&topic);
        } else if !self.state().joined.contains(&topic) {
            // A leave forgot the topic while this join ran, and its `leave_topic` may have
            // come first: leave it again.
            let _ = tokio::time::timeout(NETWORK_WAIT, self.transport.leave_topic(topic)).await;
        }
    }

    // --- dialing ---

    async fn dial(
        self: Arc<Self>,
        key: (VaultId, PeerId),
        id: u64,
        topic: Topic,
        policy: PathPolicy,
        hint: Option<AddrHint>,
    ) {
        let (vault, peer) = key;
        #[cfg(test)]
        self.log_dial(key);
        let connected =
            tokio::time::timeout(NETWORK_WAIT, self.transport.connect(peer, hint, policy)).await;
        let mut stream = match connected {
            Ok(Ok(stream)) => stream,
            Ok(Err(TransportError::RelayOnly)) => return self.finish(key, id, Outcome::RelayOnly),
            Ok(Err(_)) | Err(_) => return self.finish(key, id, Outcome::Unreachable),
        };
        // From now on this dial wins over an incoming `Hello` of a higher id (`hello`). A slot
        // that an incoming session replaced meanwhile ends here: the stream drops before any
        // `Hello` goes out.
        let current = {
            let mut st = self.state();
            match st.slots.get_mut(&key) {
                Some(slot) if slot.id == id => {
                    slot.phase = Phase::Dialing { connected: true };
                    true
                }
                _ => false,
            }
        };
        if !current {
            return;
        }
        let hello = Msg::Hello {
            vaults: vec![topic],
            device_name: self.hello_name.clone(),
        };
        // Not cancel-safe: a stream whose exchange timed out is dropped, never read again.
        let reply = tokio::time::timeout(NETWORK_WAIT, async {
            wire::write_msg(&mut stream, &hello).await?;
            wire::read_msg(&mut stream).await
        })
        .await;
        let device_name = match reply {
            Ok(Ok(Msg::Hello {
                vaults,
                device_name,
            })) if vaults == [topic] => peer_device_name(&device_name),
            // SQ39: a member that refuses a relayed stream refuses the relay.
            Ok(Ok(Msg::Hello { vaults, .. }))
                if vaults.is_empty()
                    && stream.path() == PathKind::Relayed
                    && self.is_member(vault, peer) =>
            {
                return self.finish(key, id, Outcome::RelayOnly);
            }
            // A refusal on a direct path (the peer does not hold this device as a member of
            // the vault), any other frame, a closed stream or a timeout.
            _ => return self.finish(key, id, Outcome::Unreachable),
        };
        self.seen(vault, peer, &device_name);
        let path_now = stream.path();
        let opened = self.update(|st| {
            let slot = st.slots.get_mut(&key).filter(|s| s.id == id)?;
            let (path, rx) = watch::channel(path_now);
            slot.phase = Phase::Open { path, policy };
            slot.since = Instant::now();
            st.peer(key).opened();
            #[cfg(test)]
            {
                st.log.sessions_started += 1;
            }
            Some(rx)
        });
        let Some(path) = opened else {
            return;
        };
        self.follow_path(key, id, stream.as_ref());
        self.session(key, id, stream, policy, path).await;
    }

    // --- accepting ---

    async fn accept_loop(self: Arc<Self>) {
        loop {
            match self.transport.accept().await {
                Ok((peer, stream)) => {
                    // Too many streams wait for their first frame (in all, or of this dialer):
                    // drop this one now, before any read. The limit of the dialer comes from
                    // the vaults it shares, counted in the views under the state lock; the
                    // store is not read.
                    let limit = peer_handshake_limit(self.state().shared_vaults(peer));
                    let Some(guard) = Handshakes::enter(&self.handshakes, peer, limit) else {
                        drop(stream);
                        continue;
                    };
                    let manager = Arc::clone(&self);
                    self.spawn(async move { manager.incoming(peer, stream, guard).await });
                }
                Err(TransportError::Closed) => return,
                // Not a busy loop on a broken endpoint.
                Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        }
    }

    async fn incoming(
        self: Arc<Self>,
        peer: PeerId,
        mut stream: Box<dyn Stream>,
        handshake: HandshakeGuard,
    ) {
        // Not cancel-safe: on a timeout the stream is dropped. A `Hello` or a `JoinRequest` is
        // far below the limit; a longer length ends the stream before its body is read.
        let first = tokio::time::timeout(
            FIRST_FRAME_WAIT,
            wire::read_msg_limited(&mut stream, FIRST_FRAME_LIMIT),
        )
        .await;
        // The first-frame phase is over: both slots are free again.
        drop(handshake);
        let Ok(Ok(first)) = first else {
            return;
        };
        match first {
            Msg::JoinRequest {
                vault_id,
                proof,
                enc_key,
                device_name,
            } => {
                let request = join::Request {
                    vault: vault_id,
                    proof: proof.into_array(),
                    enc_key: enc_key.into_array(),
                    device_name: peer_device_name(&device_name),
                };
                join::handle_join_request(
                    &self.core,
                    &self.invites,
                    &self.confirms,
                    peer,
                    stream,
                    request,
                )
                .await;
            }
            Msg::Hello {
                vaults,
                device_name,
            } => {
                let device_name = peer_device_name(&device_name);
                self.hello(peer, stream, &vaults, &device_name).await;
            }
            // Any other first frame is a protocol error: close.
            _ => {}
        }
    }

    async fn hello(
        self: Arc<Self>,
        peer: PeerId,
        mut stream: Box<dyn Stream>,
        vaults: &[Topic],
        device_name: &str,
    ) {
        // Exactly one topic per stream (SQ6); the empty form is only an answer.
        let [topic] = *vaults else {
            return;
        };
        let vault = self.vault_of(topic).filter(|vault| {
            peer != self.me && self.is_member(*vault, peer) && !self.state().leaving.contains(vault)
        });
        let Some(vault) = vault else {
            return answer_and_close(&mut stream, &refusal()).await;
        };
        let key = (vault, peer);
        let allow_relay = self.core.store().allow_relay(vault).unwrap_or(false);
        // A leave may run from here to the state lock below: the checks above ran without it.
        #[cfg(test)]
        self.hello_gap().await;
        let path_now = stream.path();
        if !allow_relay && path_now == PathKind::Relayed {
            let marked = self.update(|st| {
                let serves = st.serves(vault);
                if serves {
                    st.relay_only(key);
                }
                serves
            });
            if marked {
                // The scheduler computed its timer before the mark, maybe without this peer (it
                // had a slot then): the mark's `RELAY_ONLY_RETRY` timer needs a new one. A mark
                // that does not change the status sends no event that would do it.
                self.wake.notify_one();
            }
            return answer_and_close(&mut stream, &refusal()).await;
        }
        let policy = policy(allow_relay);
        let (cancel, cancelled) = oneshot::channel();
        let claimed = self.update(|st| {
            if st.stopped {
                return Claim::Close;
            }
            if !st.serves(vault) {
                // A leave began or ended since the checks. It leaves nothing of the vault: no
                // slot, no retry state, no row.
                return Claim::Refuse;
            }
            let now = Instant::now();
            if peer > self.me
                && st
                    .slots
                    .get(&key)
                    .is_some_and(|s| s.holds_against_incoming(now))
            {
                // Our own dial to the peer wins (lower id): close without an answer.
                return Claim::Close;
            }
            let id = st.take_id();
            let (path, rx) = watch::channel(path_now);
            // Replaces (and so cancels) any slot of this peer.
            st.slots.insert(
                key,
                Slot {
                    id,
                    dialer: false,
                    phase: Phase::Open { path, policy },
                    since: now,
                    completed: false,
                    _cancel: cancel,
                },
            );
            st.peer(key).opened();
            #[cfg(test)]
            {
                st.log.sessions_started += 1;
            }
            Claim::Open(id, rx, Live::enter(&self.live, vault))
        });
        // Held until this stream is done: a leave waits for it.
        let (id, path, _live) = match claimed {
            Claim::Open(id, path, live) => (id, path, live),
            Claim::Refuse => return answer_and_close(&mut stream, &refusal()).await,
            Claim::Close => return,
        };
        self.seen(vault, peer, device_name);
        let manager = Arc::clone(&self);
        cancellable(cancelled, async move {
            let reply = Msg::Hello {
                vaults: vec![topic],
                device_name: manager.hello_name.clone(),
            };
            let sent =
                tokio::time::timeout(NETWORK_WAIT, wire::write_msg(&mut stream, &reply)).await;
            match sent {
                Ok(Ok(())) => {
                    manager.follow_path(key, id, stream.as_ref());
                    manager.session(key, id, stream, policy, path).await;
                }
                Ok(Err(e)) => manager.finish(key, id, Outcome::Session(Err(e))),
                Err(_) => manager.finish(
                    key,
                    id,
                    Outcome::Session(Err(Error::Transport(TransportError::Timeout))),
                ),
            }
        })
        .await;
    }

    /// The vault of `topic` in the topics read last (`State::topics`). An unknown topic is
    /// `None` without a key store read, so a stranger's `Hello` with a random topic costs no
    /// read. A vault created or joined a moment ago, before the scheduler handled its
    /// `VaultsChanged`, is refused once; the peer retries with backoff.
    fn vault_of(&self, topic: Topic) -> Option<VaultId> {
        self.state()
            .topics
            .iter()
            .find(|(_, t)| *t == topic)
            .map(|(vault, _)| *vault)
    }

    /// Whether `peer` is a valid member of `vault` now (§4.2). A store error is "no".
    fn is_member(&self, vault: VaultId, peer: PeerId) -> bool {
        let read = || -> Result<bool> {
            let (genesis, records) = {
                let store = self.core.store();
                (store.vault_genesis(vault)?, store.members(vault)?.0)
            };
            Ok(genesis.is_some_and(|g| valid_peers(vault, &g, &records).contains(&peer)))
        };
        read().unwrap_or(false)
    }

    // --- sessions ---

    /// A path change between the `path()` read and the slot registration went to no slot: send
    /// the current path to the session's watch.
    fn follow_path(&self, key: (VaultId, PeerId), id: u64, stream: &dyn Stream) {
        let now = stream.path();
        let st = self.state();
        if let Some(Slot {
            phase: Phase::Open { path, .. },
            ..
        }) = st.slots.get(&key).filter(|s| s.id == id)
        {
            path.send_if_modified(|p| std::mem::replace(p, now) != now);
        }
    }

    async fn session(
        self: &Arc<Self>,
        key: (VaultId, PeerId),
        id: u64,
        stream: Box<dyn Stream>,
        policy: PathPolicy,
        path: watch::Receiver<PathKind>,
    ) {
        let manager = Arc::clone(self);
        let observer = Arc::clone(self);
        let ended = run_session(
            &self.core,
            stream,
            key.0,
            policy,
            path,
            self.session,
            move || manager.completed(key, id),
            move |o| observer.observed(key, o),
        )
        .await;
        self.finish(key, id, Outcome::Session(ended));
    }

    /// `on_complete`: the status may become `InSync` while the session stays open. Backoff
    /// waits for the end (a degraded session is a failure).
    fn completed(&self, key: (VaultId, PeerId), id: u64) {
        self.update(|st| {
            if let Some(slot) = st.slots.get_mut(&key).filter(|s| s.id == id) {
                slot.completed = true;
                st.peer(key).synced = true;
            }
        });
    }

    /// `observe` of a session with `key.1` in `key.0`: kept in the health map with the time of
    /// the core clock now, except `PeerHadAll`, which keeps the time it carries (the session
    /// read it before its own snapshot). Also from a session whose slot was replaced: what it
    /// saw stays true.
    fn observed(&self, key: (VaultId, PeerId), observation: Observation) {
        let now = self.core.now_ms();
        self.state().health.record(key, observation, now);
    }

    /// `HealthMap::mark` (`Node::observation_mark`), under the state lock that records.
    pub(crate) fn observation_mark(&self) -> u64 {
        self.state().health.mark()
    }

    /// The sync health of every vault in the store (`Node::sync_health`); works while locked.
    /// The store facts are read first, then the status and the times under one state lock (the
    /// state lock is never held while the store is used). A vault that a leave deletes during
    /// the read is left out.
    pub(crate) fn health(&self) -> Result<Vec<VaultHealth>> {
        let mut facts = Vec::new();
        for vault in self.core.vault().ids()? {
            let members = match self.core.vault().members(vault) {
                Ok(members) => members,
                Err(Error::NotFound) => continue,
                Err(e) => return Err(e),
            };
            let forked: Vec<PeerId> = self
                .core
                .store()
                .forked_authors(vault)?
                .into_keys()
                .collect();
            facts.push((vault, forked, members));
        }
        let st = self.state();
        Ok(facts
            .into_iter()
            .map(|(vault, forked, members)| VaultHealth {
                vault,
                status: st
                    .statuses
                    .get(&vault)
                    .cloned()
                    .unwrap_or(SyncStatus::NoPeers),
                forked,
                members: members
                    .into_iter()
                    .filter(|m| !m.is_self)
                    .map(|m| {
                        let times = st.health.times(vault, m.peer);
                        MemberHealth {
                            peer: m.peer,
                            name: m.name,
                            received_all_at: times.received_all_at,
                            peer_had_all_at: times.peer_had_all_at,
                            last_vector: times.last_vector,
                        }
                    })
                    .collect(),
            })
            .collect())
    }

    /// Records the outcome of slot `id`, persists the retry state, and wakes the scheduler.
    /// Nothing happens if the slot was replaced or removed.
    fn finish(&self, key: (VaultId, PeerId), id: u64, outcome: Outcome) {
        let (now, wall) = (Instant::now(), self.core.now_ms());
        let persist = self.update(|st| {
            let slot = st.take_slot(key, id)?;
            st.settle(key, &slot, &outcome, now, wall)
        });
        if let Some((backoff_ms, next_attempt_ms)) = persist {
            self.persist(key.0, key.1, backoff_ms, next_attempt_ms);
        }
        self.wake.notify_one();
    }

    /// Stores the retry state of a peer. Best effort: the state in memory is what schedules.
    fn persist(&self, vault: VaultId, peer: PeerId, backoff_ms: u64, next_attempt_ms: u64) {
        let _ = self
            .core
            .store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, peer, backoff_ms, next_attempt_ms));
    }

    /// `peers` row of a member that completed a `Hello` (SQ4). Best effort.
    fn seen(&self, vault: VaultId, peer: PeerId, device_name: &str) {
        let now = self.core.now_ms();
        let _ = self
            .core
            .store()
            .tx(|tx| Store::upsert_peer_seen(tx, vault, peer, Some(device_name), None, now));
    }

    // --- leave ---

    /// Leave (a): stops everything of `vault` and returns when no slot task of it lives, so no
    /// session writes into the vault afterwards. The vault is marked as leaving first: it gets
    /// no view, no dial and no `Hello` answer, and its slots and its pending invite go. Waits at
    /// most `NETWORK_WAIT`; on a timeout the mark is cleared again (`Transport(Timeout)`).
    pub(crate) async fn quiesce(&self, vault: VaultId) -> Result<()> {
        self.update(|st| {
            st.leaving.insert(vault);
            st.views.remove(&vault);
            st.slots.retain(|(v, _), _| *v != vault);
        });
        self.invites.burn_vault(vault);
        self.confirms.close_vault(vault);
        match tokio::time::timeout(NETWORK_WAIT, self.live.idle(vault)).await {
            Ok(()) => Ok(()),
            Err(_) => {
                self.resume(vault);
                Err(Error::Transport(TransportError::Timeout))
            }
        }
    }

    /// The leave of `vault` failed before it deleted anything: clears the mark, and the next
    /// scan dials the members again.
    pub(crate) fn resume(&self, vault: VaultId) {
        self.update(|st| {
            st.leaving.remove(&vault);
        });
        self.wake.notify_one();
    }

    /// Leave (d), after the vault is deleted: drops what the manager keeps of it (view, retry
    /// state, health times, topic and its pending invite), so no `SyncStatus` is sent for it and
    /// `sync_status(vault)` is `NoPeers`. `topic` is the topic of the vault, if it had one.
    pub(crate) fn forget(&self, vault: VaultId, topic: Option<Topic>) {
        self.update(|st| {
            st.leaving.remove(&vault);
            st.forgets += 1;
            st.views.remove(&vault);
            st.peers.retain(|(v, _), _| *v != vault);
            st.health.forget(vault);
            st.topics.retain(|(v, _)| *v != vault);
            if let Some(topic) = topic {
                st.joined.remove(&topic);
            }
        });
        // An invite made after `quiesce` burned the last one, and a join it let in.
        self.invites.burn_vault(vault);
        self.confirms.close_vault(vault);
    }

    // --- test hooks ---

    /// Makes the next accepted `Hello` that passes its checks stop before it takes its slot.
    /// Returns the receiver that fires when it has stopped, and the sender that lets it go on.
    #[cfg(test)]
    pub(crate) fn pause_next_hello(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (reached, reached_rx) = oneshot::channel();
        let (release_tx, release) = oneshot::channel();
        *lock(&self.hello_gate) = Some(HelloGate { reached, release });
        (reached_rx, release_tx)
    }

    #[cfg(test)]
    async fn hello_gap(&self) {
        let gate = lock(&self.hello_gate).take();
        if let Some(gate) = gate {
            let _ = gate.reached.send(());
            let _ = gate.release.await;
        }
    }

    /// Whether the manager keeps any state of `vault`: a view, retry state or a slot.
    #[cfg(test)]
    pub(crate) fn tracks(&self, vault: VaultId) -> bool {
        let st = self.state();
        st.views.contains_key(&vault)
            || st.peers.keys().any(|(v, _)| *v == vault)
            || st.slots.keys().any(|(v, _)| *v == vault)
    }

    /// A guard as a slot task of `vault` holds one: a leave of `vault` waits until it drops.
    #[cfg(test)]
    pub(crate) fn hold_task(&self, vault: VaultId) -> LiveGuard {
        Live::enter(&self.live, vault)
    }

    #[cfg(test)]
    fn log_dial(&self, (vault, peer): (VaultId, PeerId)) {
        self.state().log.dials.push((vault, peer, Instant::now()));
        self.dialed.notify_waiters();
    }

    /// An open session slot with no task behind it (a stream that never fails), as if this
    /// side had opened it now. Returns its id and the receiver its drop closes.
    #[cfg(test)]
    pub(crate) fn insert_open_slot(
        &self,
        key: (VaultId, PeerId),
        dialer: bool,
    ) -> (u64, oneshot::Receiver<()>) {
        self.update(|st| {
            let id = st.take_id();
            let (cancel, cancelled) = oneshot::channel();
            let (path, _) = watch::channel(PathKind::Direct);
            st.slots.insert(
                key,
                Slot {
                    id,
                    dialer,
                    phase: Phase::Open {
                        path,
                        policy: PathPolicy::DirectOnly,
                    },
                    since: Instant::now(),
                    completed: false,
                    _cancel: cancel,
                },
            );
            st.peer(key).opened();
            (id, cancelled)
        })
    }

    /// `on_complete` of the slot `id` (test access).
    #[cfg(test)]
    pub(crate) fn complete_slot(&self, key: (VaultId, PeerId), id: u64) {
        self.completed(key, id);
    }

    /// Every dial so far: vault, peer and tokio instant of the connect.
    #[cfg(test)]
    pub(crate) fn dial_log(&self) -> Vec<(VaultId, PeerId, Instant)> {
        self.state().log.dials.clone()
    }

    /// Waits until `n` dials happened; returns the log.
    #[cfg(test)]
    pub(crate) async fn wait_dials(&self, n: usize) -> Vec<(VaultId, PeerId, Instant)> {
        loop {
            let dialed = self.dialed.notified();
            let log = self.dial_log();
            if log.len() >= n {
                return log;
            }
            dialed.await;
        }
    }

    /// The open sessions: vault, peer, and whether this side dialed.
    #[cfg(test)]
    pub(crate) fn open_sessions(&self) -> Vec<(VaultId, PeerId, bool)> {
        let mut out: Vec<_> = self
            .state()
            .slots
            .iter()
            .filter(|(_, s)| matches!(s.phase, Phase::Open { .. }))
            .map(|((vault, peer), s)| (*vault, *peer, s.dialer))
            .collect();
        out.sort();
        out
    }

    #[cfg(test)]
    pub(crate) fn sessions_started(&self) -> u64 {
        self.state().log.sessions_started
    }

    /// `scan` calls so far.
    #[cfg(test)]
    pub(crate) fn scans(&self) -> u64 {
        self.state().log.scans
    }

    /// `PeerSeen` events handled so far.
    #[cfg(test)]
    pub(crate) fn peer_seen_handled(&self) -> u64 {
        self.state().log.peer_seen
    }

    /// Tasks that have not been reaped yet.
    #[cfg(test)]
    pub(crate) fn task_count(&self) -> usize {
        self.state().tasks.len()
    }

    /// Every settled slot outcome so far: vault, peer and verdict.
    #[cfg(test)]
    pub(crate) fn verdicts(&self) -> Vec<(VaultId, PeerId, Verdict)> {
        self.state().log.verdicts.clone()
    }

    /// Accepted streams that wait for their first frame now.
    #[cfg(test)]
    pub(crate) fn handshakes_in_flight(&self) -> usize {
        lock(&self.handshakes.waiting).total
    }

    /// In how many vaults the last scan read `peer` as a valid member (`State::shared_vaults`).
    #[cfg(test)]
    pub(crate) fn shared_vaults(&self, peer: PeerId) -> usize {
        self.state().shared_vaults(peer)
    }
}

/// Spawns `task` into the manager's set, unless the manager stopped. Reaps finished tasks.
fn spawn_in(st: &mut State, task: impl Future<Output = ()> + Send + 'static) {
    if st.stopped {
        return;
    }
    while st.tasks.try_join_next().is_some() {}
    st.tasks.spawn(task);
}

/// Runs `task` until it ends or `cancelled` fires (its slot was dropped).
async fn cancellable(cancelled: oneshot::Receiver<()>, task: impl Future<Output = ()>) {
    tokio::select! {
        _ = cancelled => {}
        () = task => {}
    }
}

/// Sleeps until `at`; forever for `None`.
pub(crate) async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The stored retry state of every peer, as due instants (§5). A remaining wait longer than
/// the highest base (a clock moved back) is cut to it. A store error starts from nothing.
fn load_peers(core: &Core) -> HashMap<(VaultId, PeerId), Peer> {
    let now = Instant::now();
    let wall = core.now_ms();
    let rows = {
        let store = core.store();
        store.vault_ids().map(|vaults| {
            vaults
                .into_iter()
                .filter_map(|vault| Some((vault, store.peer_rows(vault).ok()?)))
                .collect::<Vec<_>>()
        })
    };
    let mut peers = HashMap::new();
    for (vault, rows) in rows.unwrap_or_default() {
        for row in rows {
            let wait = row.next_attempt_ms.saturating_sub(wall).min(BACKOFF_MAX_MS);
            let mut peer = Peer::new(now + Duration::from_millis(wait));
            peer.backoff_ms = row.backoff_ms.min(BACKOFF_MAX_MS);
            peers.insert((vault, row.peer), peer);
        }
    }
    peers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_base_doubles_from_one_second_to_five_minutes() {
        let mut base = 0;
        let mut seen = Vec::new();
        for _ in 0..12 {
            base = next_backoff(base);
            seen.push(base);
        }
        assert_eq!(
            seen,
            [
                1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000, 300_000,
                300_000, 300_000
            ]
        );
        assert_eq!(next_backoff(u64::MAX), BACKOFF_MAX_MS);
    }

    #[test]
    fn jitter_stays_between_half_and_full_base() {
        for base in [1_000, 2_000, 300_000] {
            for _ in 0..200 {
                let d = jittered(base);
                assert!((base / 2..=base).contains(&d), "{d} for {base}");
            }
        }
    }

    #[test]
    fn the_handshake_limit_of_a_dialer_follows_the_vaults_it_shares() {
        // A non-member and a member of one or two vaults keep the least limit.
        for (shared, limit) in [
            (0, PEER_HANDSHAKE_LIMIT),
            (1, PEER_HANDSHAKE_LIMIT),
            (2, PEER_HANDSHAKE_LIMIT),
            // shared + 2 above it: one stream per shared vault and 2 more.
            (3, 5),
            (6, 8),
            // Half of the total at most, however many vaults it shares.
            (HANDSHAKE_LIMIT / 2 - 2, HANDSHAKE_LIMIT / 2),
            (HANDSHAKE_LIMIT / 2 - 1, HANDSHAKE_LIMIT / 2),
            (1_000, HANDSHAKE_LIMIT / 2),
        ] {
            assert_eq!(peer_handshake_limit(shared), limit, "{shared} shared");
        }
    }

    #[test]
    fn shared_vaults_counts_the_served_vaults_that_hold_the_peer() {
        let (v1, v2, v3, v4) = (
            VaultId([1; 32]),
            VaultId([2; 32]),
            VaultId([3; 32]),
            VaultId([4; 32]),
        );
        let (member, other, stranger) = (PeerId([1; 32]), PeerId([2; 32]), PeerId([3; 32]));
        let view = |members: &[PeerId]| View {
            topic: Topic([9; 32]),
            allow_relay: false,
            members: members.iter().copied().collect(),
            names: BTreeMap::new(),
            hints: BTreeMap::new(),
        };
        let mut st = State::default();
        for (vault, members) in [
            (v1, &[member, other][..]),
            (v2, &[member][..]),
            (v3, &[member][..]),
            (v4, &[other][..]),
        ] {
            st.views.insert(vault, view(members));
            st.topics.push((vault, Topic([9; 32])));
        }
        assert_eq!(st.shared_vaults(member), 3);
        assert_eq!(st.shared_vaults(other), 2);
        assert_eq!(st.shared_vaults(stranger), 0);
        // A vault that is left does not count, nor one that a leave works on.
        st.leaving.insert(v3);
        assert_eq!(st.shared_vaults(member), 2);
        st.topics.retain(|(vault, _)| *vault != v2);
        assert_eq!(st.shared_vaults(member), 1);
    }

    #[test]
    fn handshakes_are_limited_per_dialer_and_in_all_and_every_guard_frees_what_it_took() {
        let handshakes = Arc::<Handshakes>::default();
        let counts = || {
            let w = lock(&handshakes.waiting);
            (w.total, w.per_peer.len())
        };
        let (member, stranger) = (PeerId([1; 32]), PeerId([2; 32]));
        // A member of 6 vaults may hold its limit, a stranger its own.
        let member_limit = peer_handshake_limit(6);
        assert!(member_limit > PEER_HANDSHAKE_LIMIT);
        let members: Vec<_> = (0..member_limit)
            .map(|_| Handshakes::enter(&handshakes, member, member_limit).expect("below the limit"))
            .collect();
        assert!(Handshakes::enter(&handshakes, member, member_limit).is_none());
        assert_eq!(counts(), (member_limit, 1));
        let strangers: Vec<_> = (0..PEER_HANDSHAKE_LIMIT)
            .map(|_| {
                Handshakes::enter(&handshakes, stranger, PEER_HANDSHAKE_LIMIT)
                    .expect("below the limit")
            })
            .collect();
        assert!(Handshakes::enter(&handshakes, stranger, PEER_HANDSHAKE_LIMIT).is_none());
        assert_eq!(counts(), (member_limit + PEER_HANDSHAKE_LIMIT, 2));
        // The total binds everyone, however high the limit of the dialer.
        let rest: Vec<_> = (0..HANDSHAKE_LIMIT - member_limit - PEER_HANDSHAKE_LIMIT)
            .map(|n| {
                let peer = PeerId([100 + n as u8; 32]);
                Handshakes::enter(&handshakes, peer, PEER_HANDSHAKE_LIMIT).expect("below the total")
            })
            .collect();
        assert_eq!(counts().0, HANDSHAKE_LIMIT);
        assert!(Handshakes::enter(&handshakes, member, usize::MAX).is_none());
        // Every path frees what the guard took, and an empty entry goes.
        drop(rest);
        drop(members);
        assert_eq!(counts(), (PEER_HANDSHAKE_LIMIT, 1));
        drop(strangers);
        assert_eq!(counts(), (0, 0));
    }

    #[tokio::test]
    async fn relay_refusal_by_the_responder_drops_an_open_session() {
        // B holds an open, completed session with A; A dials again over a relay to a vault
        // that is direct only on B (A restarted, or its end of the session died).
        let (vault, a) = (VaultId([1; 32]), PeerId([2; 32]));
        let key = (vault, a);
        let mut st = State::default();
        st.views.insert(
            vault,
            View {
                topic: Topic([3; 32]),
                allow_relay: false,
                members: BTreeSet::from([a]),
                names: BTreeMap::new(),
                hints: BTreeMap::new(),
            },
        );
        let (cancel, mut cancelled) = oneshot::channel();
        let (path, _rx) = watch::channel(PathKind::Direct);
        st.slots.insert(
            key,
            Slot {
                id: 1,
                dialer: false,
                phase: Phase::Open {
                    path,
                    policy: PathPolicy::DirectOnly,
                },
                since: Instant::now(),
                completed: true,
                _cancel: cancel,
            },
        );
        st.peer(key).opened();
        st.peer(key).synced = true;
        assert_eq!(st.refresh_statuses(), [(vault, SyncStatus::InSync)]);
        st.relay_only(key);
        assert!(st.slots.is_empty(), "the stale session goes");
        assert!(
            matches!(
                cancelled.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            ),
            "its task is cancelled"
        );
        let changes = st.refresh_statuses();
        assert!(
            matches!(&changes[..], [(v, SyncStatus::Paused { relay_only })]
                if *v == vault && relay_only.iter().map(|m| m.peer).eq([a])),
            "{changes:?}"
        );
    }

    fn view_of(peer: PeerId) -> View {
        View {
            topic: Topic([3; 32]),
            allow_relay: false,
            members: BTreeSet::from([peer]),
            names: BTreeMap::new(),
            hints: BTreeMap::new(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_due_retry_the_scan_missed_keeps_the_timer() {
        let (vault, peer) = (VaultId([1; 32]), PeerId([2; 32]));
        let key = (vault, peer);
        let mut st = State::default();
        st.views.insert(vault, view_of(peer));
        // The scan read `now` just before `due`, so it did not dial; `next_due` runs after it.
        let due = Instant::now() + Duration::from_millis(1);
        st.peers.insert(key, Peer::new(due));
        tokio::time::advance(Duration::from_millis(2)).await;
        assert!(due < Instant::now());
        assert_eq!(
            st.next_due(),
            Some(due),
            "the timer fires at once, not never"
        );
        // A relay-only mark without a lift has its timer `RELAY_ONLY_RETRY` after the mark (or
        // at `due`, if that is later). No timer for a member with a slot, or once stopped.
        st.peer(key).relay_only = true;
        let marked = Instant::now();
        st.peer(key).relay_only_at = marked;
        assert_eq!(
            st.next_due(),
            Some(due.max(marked + RELAY_ONLY_RETRY)),
            "the mark expires"
        );
        let later = marked + RELAY_ONLY_RETRY + Duration::from_secs(1);
        st.peer(key).due = later;
        assert_eq!(st.next_due(), Some(later), "a later due time wins");
        st.peer(key).due = due;
        st.peer(key).relay_retry = true;
        assert_eq!(st.next_due(), Some(due));
        let (cancel, _cancelled) = oneshot::channel();
        st.slots.insert(
            key,
            Slot {
                id: 1,
                dialer: true,
                phase: Phase::Dialing { connected: false },
                since: Instant::now(),
                completed: false,
                _cancel: cancel,
            },
        );
        assert_eq!(st.next_due(), None);
        st.slots.clear();
        st.stopped = true;
        assert_eq!(st.next_due(), None);
    }

    #[test]
    fn verdict_counts_a_completed_session_ended_by_the_network_as_success() {
        let ok = |complete, degraded| Outcome::Session(Ok(SessionOutcome { complete, degraded }));
        let err = |e: Error| Outcome::Session(Err(e));
        let transport = |e: TransportError| err(Error::Transport(e));
        let lost = || transport(TransportError::Other("connection lost".into()));
        // A lost connection (quinn: `NotConnected` → `Other`) after `on_complete`: success.
        assert_eq!(verdict(&lost(), true), Verdict::Success);
        assert_eq!(
            verdict(&transport(TransportError::Closed), true),
            Verdict::Success
        );
        assert_eq!(
            verdict(&transport(TransportError::Timeout), true),
            Verdict::Success
        );
        // Before completion it is a failure.
        assert_eq!(verdict(&lost(), false), Verdict::Failure { synced: false });
        // Protocol, ingest and fork errors stay failures after completion too.
        for e in [
            Error::Protocol("bad frame".into()),
            Error::UnknownAuthor,
            Error::Forked {
                author: PeerId([4; 32]),
                seq: 1,
            },
        ] {
            assert_eq!(verdict(&err(e), true), Verdict::Failure { synced: false });
        }
        // `RelayOnly` stays a relay-only mark, completed or not.
        for completed in [true, false] {
            assert_eq!(
                verdict(&transport(TransportError::RelayOnly), completed),
                Verdict::RelayOnly
            );
            assert_eq!(verdict(&Outcome::RelayOnly, completed), Verdict::RelayOnly);
            assert_eq!(
                verdict(&Outcome::Unreachable, completed),
                Verdict::Unreachable
            );
        }
        assert_eq!(verdict(&ok(true, false), true), Verdict::Success);
        assert_eq!(
            verdict(&ok(true, true), true),
            Verdict::Failure { synced: true }
        );
        assert_eq!(
            verdict(&ok(false, false), false),
            Verdict::Failure { synced: false }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_waits_half_to_one_second() {
        for _ in 0..200 {
            let now = Instant::now();
            let mut peer = Peer::new(now);
            peer.backoff_ms = 64_000;
            let (base, next) = peer.succeed(now, 1_000);
            let wait = peer.due - now;
            assert_eq!(base, 0);
            assert_eq!(next - 1_000, wait.as_millis() as u64);
            assert!(
                (Duration::from_millis(500)..=Duration::from_secs(1)).contains(&wait),
                "{wait:?}"
            );
        }
    }

    #[test]
    fn peer_device_names_lose_controls_and_bidi_formatting() {
        // Line breaks and other controls (Cc): no false line in a dialog.
        assert_eq!(
            peer_device_name("Laptop\nCode: 123 456"),
            "LaptopCode: 123 456"
        );
        assert_eq!(
            peer_device_name("a\tb\r\u{0}c\u{7f}d\u{85}e\u{9b}"),
            "abcde"
        );
        assert_eq!(peer_device_name("a\u{2028}b\u{2029}c"), "abc");
        // Bidi overrides, embeddings, marks and isolates.
        assert_eq!(peer_device_name("evil\u{202E}txt.exe"), "eviltxt.exe");
        assert_eq!(
            peer_device_name("\u{2066}x\u{2067}y\u{2068}z\u{2069}"),
            "xyz"
        );
        assert_eq!(
            peer_device_name("\u{61C}\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}m"),
            "m"
        );
        // Trimmed; a name with nothing left is the placeholder.
        assert_eq!(peer_device_name("  Phone  "), "Phone");
        assert_eq!(peer_device_name("\u{202E} Phone\n"), "Phone");
        assert_eq!(peer_device_name(""), UNNAMED_DEVICE);
        assert_eq!(peer_device_name(" \n\u{202E}\t\u{2069} "), UNNAMED_DEVICE);
        // Other text stays as it is, cut to 512 bytes at a char boundary.
        assert_eq!(peer_device_name("Ålas MacBook 🍎"), "Ålas MacBook 🍎");
        let long = format!("a{}", "é".repeat(300));
        assert_eq!(peer_device_name(&long), format!("a{}", "é".repeat(255)));
    }

    #[test]
    fn hello_name_is_cut_at_a_char_boundary() {
        assert_eq!(hello_name("laptop"), "laptop");
        let long = "é".repeat(300); // 600 bytes
        let cut = hello_name(&long);
        assert!(cut.len() <= DEVICE_NAME_LIMIT);
        assert_eq!(cut, "é".repeat(256));
        let odd = format!("a{}", "é".repeat(300));
        assert_eq!(hello_name(&odd).len(), 511);
    }
}
