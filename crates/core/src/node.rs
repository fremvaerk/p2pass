//! `Node`: a [`Core`] on a network (plan 1B, index "`Node` and invites"). It runs the sync
//! manager (`sync::manager`): the accept loop and the scheduler, on the caller's tokio runtime.
//! `invite()` gives pairing: the inviter side (`invite`, `join::handle_join_request`) and the
//! joiner side (`join::JoinSession`); plan 1B Task 8 adds `leave()`.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use rand::RngCore;
use rand::rngs::OsRng;
use serde_bytes::ByteArray;
use tokio::time::Instant;

use crate::core::{Core, JoinRequestId, SyncStatus};
use crate::invite::{INVITE_TTL, INVITE_TTL_MS, Invite};
use crate::join::{self, JoinSession};
use crate::sync::manager::Manager;
use crate::transport::Transport;
use crate::{Error, Result, VaultId};

/// A core with its sync manager. Clones share one manager.
///
/// [`Node::shutdown`] stops the accept loop, the scheduler and every open session and waits
/// for them. Dropping the last clone stops them too, without waiting: to wait, await
/// `shutdown` before the last clone drops. A task of the node holds the manager, never a
/// `Node` clone (plan 1B Tasks 6–8): a clone inside a task would keep the node alive.
pub struct Node<T: Transport> {
    handle: Arc<Handle<T>>,
}

/// Stops the manager when the last `Node` clone drops.
struct Handle<T: Transport> {
    manager: Arc<Manager<T>>,
}

impl<T: Transport> Drop for Handle<T> {
    fn drop(&mut self) {
        self.manager.stop_now();
    }
}

impl<T: Transport> Clone for Node<T> {
    fn clone(&self) -> Node<T> {
        Node {
            handle: Arc::clone(&self.handle),
        }
    }
}

impl<T: Transport> Node<T> {
    /// Spawns the accept loop and the sync scheduler on the current tokio runtime (it panics
    /// outside one). Works while the core is locked: sessions exchange ciphertext only.
    pub fn start(core: Core, transport: Arc<T>) -> Node<T> {
        Node {
            handle: Arc::new(Handle {
                manager: Manager::start(core, transport),
            }),
        }
    }

    pub fn core(&self) -> &Core {
        self.handle.manager.core()
    }

    /// The sync status of `vault` now; `NoPeers` for a vault the node does not sync.
    /// `CoreEvent::SyncStatus` announces every change.
    pub fn sync_status(&self, vault: VaultId) -> SyncStatus {
        self.handle.manager.sync_status(vault)
    }

    /// A scheduler trigger (§5): dial every member that has no open session and whose retry
    /// time has come.
    pub fn sync_now(&self) {
        self.handle.manager.sync_now();
    }

    /// The last `TransportEvent::LanBlocked` value; `false` before any.
    pub fn lan_blocked(&self) -> bool {
        self.handle.manager.lan_blocked()
    }

    /// Stops the accept loop, the scheduler and every open session, and waits until they have
    /// stopped. The node does nothing after this. A second call returns at once.
    pub fn shutdown(&self) -> impl Future<Output = ()> + Send + use<T> {
        Arc::clone(&self.handle.manager).shutdown()
    }

    /// Pairing (§6): invites of this device, and joins through invites of other devices.
    pub fn invite(&self) -> InviteApi<'_, T> {
        InviteApi { node: self }
    }

    #[cfg(test)]
    pub(crate) fn manager(&self) -> &Arc<Manager<T>> {
        &self.handle.manager
    }

    /// Whether `vault` has an invite that is not burned (test access).
    #[cfg(test)]
    pub(crate) fn has_pending_invite(&self, vault: VaultId) -> bool {
        self.handle.manager.invites().has(vault)
    }
}

/// Pairing of a [`Node`] (§6): the inviter calls `create`, `cancel` and `confirm`, the joiner
/// `accept`.
pub struct InviteApi<'a, T: Transport> {
    node: &'a Node<T>,
}

impl<T: Transport> InviteApi<'_, T> {
    /// A new invite for `vault`, valid for 10 minutes by the local timer of this node (§6).
    ///
    /// The vault has at most one pending invite: this one replaces (burns) the last. The secret
    /// stays in the memory of the node. The invite is burned on `cancel`, on its deadline, on a
    /// lock of the core, and on shutdown.
    ///
    /// Errors: `Locked` when the core is locked, `NotFound` when this device has no key of
    /// `vault`, `Transport(Closed)` after shutdown.
    pub fn create(&self, vault: VaultId) -> Result<InviteTicket> {
        let manager = &self.node.handle.manager;
        let core = manager.core();
        let mut invite = Invite {
            vault_id: vault,
            inviter: core.peer_id(),
            addr_hints: manager.transport().addr_hints(),
            secret: ByteArray::new([0; 32]),
            expires_at: core.now_ms().saturating_add(INVITE_TTL_MS),
        };
        OsRng.fill_bytes(&mut *invite.secret);
        let deadline = Instant::now() + INVITE_TTL;
        // The table takes the invite inside `with_unlocked`. A lock before the call is an
        // error. A lock during it makes the call return `Locked`, and the invite goes then. A
        // lock after it moves the lock watch, and the watcher burns the invite.
        let added = core.with_unlocked(|u| {
            if !u.vault_keys().contains_key(&vault) {
                return Err(Error::NotFound);
            }
            manager.invites().add(vault, &invite.secret, deadline)
        });
        if added.is_err() {
            manager.invites().cancel(vault, &invite.secret);
        }
        added?;
        Ok(InviteTicket {
            code: invite.encode(),
            expires_at: invite.expires_at,
        })
    }

    /// Burns the invite of `ticket`, if it is still the pending invite of its vault. A ticket
    /// that is not an invite, and a ticket whose invite a newer one replaced, change nothing.
    pub fn cancel(&self, ticket: &InviteTicket) {
        if let Ok(invite) = Invite::decode(&ticket.code) {
            self.node
                .handle
                .manager
                .invites()
                .cancel(invite.vault_id, &invite.secret);
        }
    }

    /// The answer to `CoreEvent::JoinConfirm { request, .. }`: `allow` only if the joining
    /// device shows the same code. An answer after the dialog closed
    /// (`CoreEvent::JoinConfirmClosed`), or to an unknown request, does nothing.
    pub fn confirm(&self, request: JoinRequestId, allow: bool) {
        self.node.handle.manager.confirms().answer(request, allow);
    }

    /// Joins a vault through the invite `code` of another device (§6 steps 1–2): connects to
    /// the inviter direct only, sends the join request and returns the session with its code
    /// (`JoinSession::sas`). Show the code, then await `JoinSession::finish`.
    ///
    /// Errors: `Locked`, `Schema` for a `code` that is no invite, `JoinRejected` for an invite
    /// of this device, `Transport(..)` when the inviter is not reachable (`RelayOnly`: only
    /// through a relay, which a join never uses).
    pub fn accept(&self, code: &str) -> impl Future<Output = Result<JoinSession>> + Send + use<T> {
        let manager = Arc::clone(&self.node.handle.manager);
        let invite = Invite::decode(code);
        async move {
            let invite = invite?;
            join::accept(manager.core(), manager.transport().as_ref(), invite).await
        }
    }
}

/// What the inviter shows: the invite as text (and as a QR code), and when it expires.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteTicket {
    /// `P2PASS1:` and base32 (`Invite::encode`). Holds the secret of the invite.
    pub code: String,
    /// Wall time in ms, advisory (`Invite::expires_at`).
    pub expires_at: u64,
}

impl fmt::Debug for InviteTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteTicket")
            .field("code", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::Arc;
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;
    use tokio::sync::broadcast::error::RecvError;
    use tokio::sync::oneshot::error::TryRecvError;
    use tokio::time::Instant;

    use super::*;
    use crate::core::CoreEvent;
    use crate::model::{Entry, EntryBody, Login};
    use crate::store::Store;
    use crate::testutil::{
        PAIRED_PASSWORD, TEST_NOW_MS, add_peer_member, core_in, install_from, paired_cores,
    };
    use crate::transport::mem::{MemNetwork, MemTransport};
    use crate::transport::{PathKind, PathPolicy};
    use crate::wire::{self, Msg};
    use crate::{EntryId, PeerId, Topic, codec, failpoint};

    /// Bound on every wait, so a broken node fails a test instead of hanging it.
    const WAIT: Duration = Duration::from_secs(30);

    fn dirs<const N: usize>() -> [TempDir; N] {
        std::array::from_fn(|_| tempfile::tempdir().unwrap())
    }

    fn login(title: &str) -> Entry {
        Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: "user".into(),
            password: "pw".into(),
            urls: vec![],
            totp_secret: None,
            notes: String::new(),
        }))
    }

    fn start(net: &MemNetwork, core: &Core) -> Node<MemTransport> {
        Node::start(core.clone(), net.transport(core.peer_id()))
    }

    async fn bounded<T>(what: &str, f: impl Future<Output = T>) -> T {
        tokio::time::timeout(WAIT, f)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    /// Waits until `pred` holds for the status of `vault`, woken by core events.
    async fn wait_status(
        node: &Node<MemTransport>,
        vault: VaultId,
        what: &str,
        pred: impl Fn(&SyncStatus) -> bool,
    ) -> SyncStatus {
        let mut events = node.core().events();
        bounded(what, async {
            loop {
                let status = node.sync_status(vault);
                if pred(&status) {
                    return status;
                }
                match events.recv().await {
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => panic!("core events closed"),
                }
            }
        })
        .await
    }

    async fn in_sync(node: &Node<MemTransport>, vault: VaultId) {
        wait_status(node, vault, "in sync", |s| *s == SyncStatus::InSync).await;
    }

    /// Waits until the status of `vault` is `Paused` naming exactly `peers`.
    async fn paused(node: &Node<MemTransport>, vault: VaultId, peers: &[PeerId]) {
        wait_status(node, vault, "paused", |s| {
            paused_peers(s) == Some(peers.to_vec())
        })
        .await;
    }

    fn paused_peers(s: &SyncStatus) -> Option<Vec<PeerId>> {
        match s {
            SyncStatus::Paused { relay_only } => Some(relay_only.iter().map(|m| m.peer).collect()),
            _ => None,
        }
    }

    /// Yields until `cond` holds. Paused time does not move meanwhile (the runtime is never
    /// idle), so no retry timer fires.
    async fn settle_until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..100_000 {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("never happened: {what}");
    }

    /// Polls `cond` every 5 ms (of tokio time).
    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        bounded(what, async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
    }

    fn has(core: &Core, vault: VaultId, id: EntryId) -> bool {
        core.entry().get(vault, id).is_ok()
    }

    fn mark(core: &Core, vault: VaultId, author: PeerId) -> u64 {
        core.store().contiguous_mark(vault, author).unwrap()
    }

    fn topic_of(core: &Core, vault: VaultId) -> Topic {
        core.vault_topics()
            .unwrap()
            .into_iter()
            .find(|(v, _)| *v == vault)
            .expect("the vault has a topic")
            .1
    }

    fn peer_row(core: &Core, vault: VaultId, peer: PeerId) -> Option<crate::store::PeerRow> {
        core.store()
            .peer_rows(vault)
            .unwrap()
            .into_iter()
            .find(|r| r.peer == peer)
    }

    fn backoff_of(core: &Core, vault: VaultId, peer: PeerId) -> u64 {
        peer_row(core, vault, peer).map_or(0, |r| r.backoff_ms)
    }

    /// Every frame in `bytes` (a stream read to its end).
    fn frames(mut bytes: &[u8]) -> Vec<Msg> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let len = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            out.push(codec::from_canonical(&bytes[4..4 + len]).expect("a canonical frame"));
            bytes = &bytes[4 + len..];
        }
        out
    }

    /// Sends `first` on a new stream from `from` to `to` and reads everything the node answers
    /// until it closes the stream.
    async fn answer_to(
        net: &MemNetwork,
        from: PeerId,
        to: PeerId,
        policy: PathPolicy,
        first: &Msg,
    ) -> Vec<u8> {
        let mut stream = net
            .transport(from)
            .connect(to, None, policy)
            .await
            .expect("the dial opens a stream");
        wire::write_msg(&mut stream, first).await.unwrap();
        let mut bytes = Vec::new();
        bounded("the node closes the stream", stream.read_to_end(&mut bytes))
            .await
            .expect("the stream ends cleanly");
        bytes
    }

    fn hello(topic: Topic, name: &str) -> Msg {
        Msg::Hello {
            vaults: vec![topic],
            device_name: name.into(),
        }
    }

    fn refusal() -> Msg {
        Msg::Hello {
            vaults: vec![],
            device_name: String::new(),
        }
    }

    /// Waits until `node` has dialed `n` times. Longer than the highest retry base (5 min).
    async fn dials(node: &Node<MemTransport>, n: usize) -> Vec<(VaultId, PeerId, Instant)> {
        tokio::time::timeout(Duration::from_secs(600), node.manager().wait_dials(n))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for dial {n}"))
    }

    #[tokio::test]
    async fn two_nodes_sync_on_start() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let ea = a.entry().save(vault, &login("from a")).unwrap();
        let eb = b.entry().save(vault, &login("from b")).unwrap();
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        // A complete session holds everything both sides named.
        assert!(has(&a, vault, eb) && has(&b, vault, ea));
        // A live session pushes later writes.
        let later = a.entry().save(vault, &login("later")).unwrap();
        wait_until("the live push arrives", || has(&b, vault, later)).await;
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn partition_then_heal_converges() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        net.set_reachable(a.peer_id(), b.peer_id(), false);
        // The sessions end and the next dial fails: nobody is reachable.
        wait_status(&na, vault, "A sees no peer", |s| *s == SyncStatus::NoPeers).await;
        wait_status(&nb, vault, "B sees no peer", |s| *s == SyncStatus::NoPeers).await;
        let x = a.entry().save(vault, &login("a offline")).unwrap();
        let y = b.entry().save(vault, &login("b offline")).unwrap();
        // A heal sends no event: the backoff timer drives the retry.
        net.set_reachable(a.peer_id(), b.peer_id(), true);
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        wait_until("both offline writes cross", || {
            has(&a, vault, y) && has(&b, vault, x)
        })
        .await;
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_grows_jittered_and_resets() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let net = MemNetwork::new();
        // B has no endpoint yet: every dial fails at once (`Unreachable`).
        let na = start(&net, &a);
        let mut seen = dials(&na, 1).await;
        for n in 0..10u32 {
            // The failed dial `n + 1` stored the base and the jittered next attempt. The core
            // clock stands still, so `next_attempt - now` is the jittered delay.
            let base = 300_000.min(1_000u64 << n);
            let row = peer_row(&a, vault, pb).expect("the failure is stored");
            assert_eq!(row.backoff_ms, base, "base after {} failures", n + 1);
            let stored = row.next_attempt_ms - TEST_NOW_MS;
            assert!(
                (base / 2..=base).contains(&stored),
                "{stored} ms for base {base}"
            );
            seen = dials(&na, n as usize + 2).await;
            let d = seen[n as usize + 1].2 - seen[n as usize].2;
            assert_eq!(
                d,
                Duration::from_millis(stored),
                "dial {} waits its delay",
                n + 2
            );
        }
        assert!(seen.iter().all(|(v, p, _)| (*v, *p) == (vault, pb)));
        // B comes up: its node dials A at start, and the session completes.
        let nb = start(&net, &b);
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        // The link drops: a complete session is a success, so A dials again after 0.5–1 s,
        // fails, and waits 0.5–1 s more.
        let before = na.manager().dial_log().len();
        let cut = Instant::now();
        net.set_reachable(pa, pb, false);
        settle_until("the session ends", || {
            na.manager().open_sessions().is_empty()
        })
        .await;
        let row = peer_row(&a, vault, pb).unwrap();
        assert_eq!(row.backoff_ms, 0, "a success resets the base");
        let wait = Duration::from_millis(row.next_attempt_ms - TEST_NOW_MS);
        assert!(
            (Duration::from_millis(500)..=Duration::from_millis(1_000)).contains(&wait),
            "{wait:?} after a success"
        );
        let first = dials(&na, before + 1).await[before].2;
        assert_eq!(first - cut, wait, "no dial before the wait after a success");
        let row = peer_row(&a, vault, pb).unwrap();
        assert_eq!(row.backoff_ms, 1_000, "the base starts over");
        let d = dials(&na, before + 2).await[before + 1].2 - first;
        assert_eq!(d, Duration::from_millis(row.next_attempt_ms - TEST_NOW_MS));
        assert!(
            (Duration::from_millis(500)..=Duration::from_millis(1_000)).contains(&d),
            "{d:?} after a reset"
        );
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn persisted_backoff_survives_restart() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let pb = b.peer_id();
        a.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, pb, 8_000, TEST_NOW_MS + 5_000))
            .unwrap();
        let net = MemNetwork::new();
        // B's endpoint takes the dials; no node answers them.
        let tb = net.transport(pb);
        let t0 = Instant::now();
        let na = start(&net, &a);
        assert!(
            tokio::time::timeout(Duration::from_millis(4_999), tb.accept())
                .await
                .is_err(),
            "no dial before the stored retry time"
        );
        let (from, _held) = bounded("the dial at 5 s", tb.accept()).await.unwrap();
        assert_eq!(from, a.peer_id());
        assert_eq!(Instant::now() - t0, Duration::from_secs(5));
        // That dial waits 30 s for B's Hello, fails, and the next base is 2 × 8 s: one dial
        // only in the next 31 s.
        assert!(
            tokio::time::timeout(Duration::from_secs(31), tb.accept())
                .await
                .is_err(),
            "one dial only"
        );
        let row = peer_row(&a, vault, pb).unwrap();
        assert_eq!(row.backoff_ms, 16_000);
        assert!((8_000..=16_000).contains(&(row.next_attempt_ms - TEST_NOW_MS)));
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn degraded_session_counts_as_a_backoff_failure() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        a.entry().save(vault, &login("one")).unwrap();
        // B's retry state for A: base 4 s, due now. A waits 5 minutes, so B alone dials (no
        // simultaneous dial, whose loser counts one failure).
        b.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, pa, 4_000, TEST_NOW_MS))
            .unwrap();
        a.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, pb, 300_000, TEST_NOW_MS + 300_000))
            .unwrap();
        let net = MemNetwork::new();
        // Thread-local: every task runs on this thread (current-thread runtime). Only B
        // ingests (A lacks nothing), so B's ingest hits it: complete but degraded.
        failpoint::arm("process_entries");
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&nb, vault).await;
        in_sync(&na, vault).await;
        assert_eq!(mark(&b, vault, pa), mark(&a, vault, pa));
        assert_eq!(
            backoff_of(&b, vault, pa),
            4_000,
            "nothing counts before the end"
        );
        let dialed = nb.manager().dial_log().len();
        // The outcome counts when the session ends: A goes away and its stream ends. (A lost
        // connection would end the session before its outcome is known: `degraded` is lost on
        // that path, which counts a completed session as a success.)
        na.shutdown().await;
        wait_until("B stores the end of the session", || {
            backoff_of(&b, vault, pa) != 4_000
        })
        .await;
        assert_eq!(
            backoff_of(&b, vault, pa),
            8_000,
            "a degraded session is a failure"
        );
        assert_eq!(
            nb.manager().dial_log().len(),
            dialed,
            "a failure delays the next dial"
        );
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn non_member_hello_gets_nothing() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        a.entry().save(vault, &login("secret title")).unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let stranger = PeerId([0x77; 32]);
        let topic = topic_of(&a, vault);
        let bytes = answer_to(
            &net,
            stranger,
            a.peer_id(),
            PathPolicy::DirectOnly,
            &hello(topic, "stranger"),
        )
        .await;
        assert_eq!(frames(&bytes), [refusal()], "no Members, no records");
        // A topic the node does not hold gets the same bytes.
        let other = answer_to(
            &net,
            stranger,
            a.peer_id(),
            PathPolicy::DirectOnly,
            &hello(Topic([5; 32]), "stranger"),
        )
        .await;
        assert_eq!(other, bytes);
        // A Hello with two topics is a protocol error: closed with no answer.
        let two = Msg::Hello {
            vaults: vec![topic, topic],
            device_name: "stranger".into(),
        };
        assert!(
            answer_to(&net, stranger, a.peer_id(), PathPolicy::DirectOnly, &two)
                .await
                .is_empty()
        );
        assert!(peer_row(&a, vault, stranger).is_none(), "nothing stored");
        na.shutdown().await;
    }

    #[tokio::test]
    async fn relay_only_peer_pauses_vault() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        net.set_path(a.peer_id(), b.peer_id(), PathKind::Relayed);
        let (na, nb) = (start(&net, &a), start(&net, &b));
        paused(&na, vault, &[b.peer_id()]).await;
        paused(&nb, vault, &[a.peer_id()]).await;
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn relay_refusal_seen_by_opted_in_dialer_as_paused() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        a.vault().set_allow_relay(vault, true).unwrap();
        let net = MemNetwork::new();
        net.set_path(a.peer_id(), b.peer_id(), PathKind::Relayed);
        // A dials over the relay; B (direct only) answers Hello{vaults: []} on a relayed
        // stream, which A reads as a relay refusal.
        let (na, nb) = (start(&net, &a), start(&net, &b));
        paused(&na, vault, &[b.peer_id()]).await;
        paused(&nb, vault, &[a.peer_id()]).await;
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn relay_refusal_frame_equals_non_member_frame() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        net.set_path(a.peer_id(), b.peer_id(), PathKind::Relayed);
        let nb = start(&net, &b);
        let topic = topic_of(&b, vault);
        // A member over a relayed path, to a vault that is direct only.
        let relay = answer_to(
            &net,
            a.peer_id(),
            b.peer_id(),
            PathPolicy::AllowRelay,
            &hello(topic, "test device"),
        )
        .await;
        let stranger = answer_to(
            &net,
            PeerId([0x77; 32]),
            b.peer_id(),
            PathPolicy::DirectOnly,
            &hello(topic, "test device"),
        )
        .await;
        assert_eq!(relay, stranger, "no oracle");
        assert_eq!(frames(&relay), [refusal()]);
        assert_eq!(
            relay,
            [
                &(stranger.len() as u32 - 4).to_le_bytes()[..],
                &codec::to_canonical(&refusal()).unwrap()
            ]
            .concat()
        );
        // The responder marks the member relay-only.
        paused(&nb, vault, &[a.peer_id()]).await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn opt_in_on_one_side_only_stays_paused() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let x = a.entry().save(vault, &login("x")).unwrap();
        let net = MemNetwork::new();
        net.set_path(pa, pb, PathKind::Relayed);
        let (na, nb) = (start(&net, &a), start(&net, &b));
        paused(&na, vault, &[pb]).await;
        paused(&nb, vault, &[pa]).await;
        // Everything that does not wait on a timer happens before a sleep ends (paused time).
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = na.manager().dial_log().len();
        a.vault().set_allow_relay(vault, true).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        // A tried again, now over the relay, and B refused it: SQ5, both must allow.
        let log = na.manager().dial_log();
        assert_eq!(log.len(), before + 1, "A dials once after its opt-in");
        assert_eq!(paused_peers(&na.sync_status(vault)), Some(vec![pb]));
        assert_eq!(paused_peers(&nb.sync_status(vault)), Some(vec![pa]));
        // It stays that way.
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(na.manager().dial_log().len(), before + 1);
        assert_eq!(paused_peers(&na.sync_status(vault)), Some(vec![pb]));
        assert_eq!(paused_peers(&nb.sync_status(vault)), Some(vec![pa]));
        assert!(!has(&b, vault, x), "nothing crossed");
        assert!(na.manager().open_sessions().is_empty());
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn path_change_to_relay_pauses_then_opt_in_resumes() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        // Hole punch lost: the direct-only session stops at once.
        net.set_path(pa, pb, PathKind::Relayed);
        paused(&na, vault, &[pb]).await;
        paused(&nb, vault, &[pa]).await;
        assert!(na.manager().open_sessions().is_empty());
        let x = a.entry().save(vault, &login("while paused")).unwrap();
        // "Allow relayed sync" on both devices.
        a.vault().set_allow_relay(vault, true).unwrap();
        b.vault().set_allow_relay(vault, true).unwrap();
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        assert!(has(&b, vault, x));
        let y = a.entry().save(vault, &login("over the relay")).unwrap();
        wait_until("a new edit crosses", || has(&b, vault, y)).await;
        na.shutdown().await;
        nb.shutdown().await;
    }

    /// Size of one `Hello` frame of a test core.
    fn hello_frame_len(topic: Topic) -> usize {
        4 + codec::to_canonical(&hello(topic, "test device"))
            .unwrap()
            .len()
    }

    #[tokio::test(start_paused = true)]
    async fn in_sync_only_after_complete_session_with_every_reachable_peer() {
        let [da, db, dc] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (c, _, _) = core_in(dc.path());
        c.setup(PAIRED_PASSWORD).unwrap();
        add_peer_member(&a, &c, vault);
        install_from(&a, &c, vault).unwrap();
        let (pa, pb, pc) = (a.peer_id(), b.peer_id(), c.peer_id());
        let from_c = c.entry().save(vault, &login("from c")).unwrap();
        let net = MemNetwork::new();
        // C's records reach A only directly. The first A–C stream is cut after both Hellos:
        // that session starts and fails before completion.
        net.set_reachable(pb, pc, false);
        let topic = topic_of(&a, vault);
        net.cut_after_bytes(pa, pc, 2 * hello_frame_len(topic) + 8);
        // C has no endpoint yet: unreachable, so it does not count.
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        assert!(!has(&a, vault, from_c));
        let mut events = a.events();
        let nc = start(&net, &c);
        // A must not report InSync again before its session with C completed.
        let mut seen = Vec::new();
        bounded("A in sync with C", async {
            loop {
                match events.recv().await {
                    Ok(CoreEvent::SyncStatus { vault: v, status }) if v == vault => {
                        seen.push(status.clone());
                        if status == SyncStatus::InSync {
                            assert!(has(&a, vault, from_c), "InSync before C completed");
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => panic!("{e}"),
                }
            }
        })
        .await;
        assert_eq!(seen, [SyncStatus::Syncing, SyncStatus::InSync]);
        // The cut session was a failure: C's retry state on A grew.
        assert!(backoff_of(&a, vault, pc) >= 1_000);
        na.shutdown().await;
        nb.shutdown().await;
        nc.shutdown().await;
    }

    #[tokio::test]
    async fn lan_blocked_event_forwarded() {
        let [da, db] = dirs();
        let (a, _b, _vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let mut events = a.events();
        let na = start(&net, &a);
        assert!(!na.lan_blocked());
        for blocked in [true, false] {
            net.set_lan_blocked(a.peer_id(), blocked);
            bounded("the event is forwarded", async {
                loop {
                    if let CoreEvent::LanBlocked { blocked: b } = events.recv().await.unwrap() {
                        assert_eq!(b, blocked);
                        break;
                    }
                }
            })
            .await;
            assert_eq!(na.lan_blocked(), blocked);
        }
        na.shutdown().await;
    }

    #[tokio::test]
    async fn sync_continues_while_locked() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let pa = a.peer_id();
        b.lock();
        let x = a.entry().save(vault, &login("while locked")).unwrap();
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&nb, vault).await;
        in_sync(&na, vault).await;
        assert_eq!(mark(&b, vault, pa), mark(&a, vault, pa));
        // Live pushes arrive while locked too.
        let y = a
            .entry()
            .save(vault, &login("pushed while locked"))
            .unwrap();
        let want = mark(&a, vault, pa);
        wait_until("the push is stored", || mark(&b, vault, pa) == want).await;
        assert_eq!(b.lock_state(), crate::LockState::Locked);
        b.unlock(PAIRED_PASSWORD).unwrap();
        assert!(has(&b, vault, x) && has(&b, vault, y));
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn simultaneous_dial_converges_to_one_session() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let net = MemNetwork::new();
        // Both nodes dial at start, before either answers.
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        assert_eq!(dials(&na, 1).await[0].1, pb);
        assert_eq!(dials(&nb, 1).await[0].1, pa);
        // One session per side; the dial of the lower peer id won.
        let lower_dialed = |me: PeerId| me == pa.min(pb);
        assert_eq!(
            na.manager().open_sessions(),
            [(vault, pb, lower_dialed(pa))]
        );
        assert_eq!(
            nb.manager().open_sessions(),
            [(vault, pa, lower_dialed(pb))]
        );
        let started = (
            na.manager().sessions_started(),
            nb.manager().sessions_started(),
        );
        assert_eq!(started, (1, 1));
        // No churn: re-checks run, the session stays.
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(
            na.manager().open_sessions(),
            [(vault, pb, lower_dialed(pa))]
        );
        assert_eq!(
            (
                na.manager().sessions_started(),
                nb.manager().sessions_started()
            ),
            started
        );
        assert_eq!(na.sync_status(vault), SyncStatus::InSync);
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn completed_session_cut_by_the_network_counts_as_success() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        for (core, peer) in [(&a, pb), (&b, pa)] {
            core.store()
                .tx(|tx| Store::set_peer_backoff(tx, vault, peer, 8_000, TEST_NOW_MS))
                .unwrap();
        }
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        let dialed = (na.manager().dial_log().len(), nb.manager().dial_log().len());
        // The live session is lost (sleep, idle timeout): a success, not a failure.
        net.set_reachable(pa, pb, false);
        settle_until("both sessions end", || {
            na.manager().open_sessions().is_empty() && nb.manager().open_sessions().is_empty()
        })
        .await;
        for (core, peer) in [(&a, pb), (&b, pa)] {
            let row = peer_row(core, vault, peer).unwrap();
            assert_eq!(row.backoff_ms, 0, "the base resets");
            assert!((500..=1_000).contains(&(row.next_attempt_ms - TEST_NOW_MS)));
        }
        assert_eq!(na.sync_status(vault), SyncStatus::InSync);
        assert_eq!(
            (na.manager().dial_log().len(), nb.manager().dial_log().len()),
            dialed,
            "no dial at once after a success"
        );
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn restarted_peer_replaces_a_stale_session_after_30_s() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (lo, hi) = if a.peer_id() < b.peer_id() {
            (a, b)
        } else {
            (b, a)
        };
        let ph = hi.peer_id();
        let from_hi = hi.entry().save(vault, &login("after the restart")).unwrap();
        let net = MemNetwork::new();
        let nl = start(&net, &lo);
        // The lower side holds a session it dialed whose stream never fails here: the higher
        // side lost its end (it restarted).
        let (_, mut stale) = nl.manager().insert_open_slot((vault, ph), true);
        let nh = start(&net, &hi);
        // Inside 30 s the simultaneous-dial rule closes the higher side's dials.
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert_eq!(nl.manager().open_sessions(), [(vault, ph, true)]);
        assert!(nh.manager().open_sessions().is_empty());
        assert!(
            nh.manager().dial_log().len() >= 2,
            "the higher side kept trying"
        );
        assert!(matches!(stale.try_recv(), Err(TryRecvError::Empty)));
        // A dial after 30 s replaces the stale session.
        tokio::time::timeout(Duration::from_secs(120), async {
            while nh.sync_status(vault) != SyncStatus::InSync {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the restarted peer gets a session");
        assert!(
            matches!(stale.try_recv(), Err(TryRecvError::Closed)),
            "the stale session was cancelled"
        );
        assert_eq!(nl.manager().open_sessions(), [(vault, ph, false)]);
        in_sync(&nl, vault).await;
        assert!(has(&lo, vault, from_hi));
        nl.shutdown().await;
        nh.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn connection_lost_cancels_the_peer_slots() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let key = (vault, pb);
        let net = MemNetwork::new();
        // B has no endpoint. A's sessions with B have streams that never fail by themselves.
        let na = start(&net, &a);
        let (_, mut first) = na.manager().insert_open_slot(key, true);
        net.set_reachable(pa, pb, false);
        settle_until("the slot is gone", || {
            na.manager().open_sessions().is_empty()
        })
        .await;
        assert!(matches!(first.try_recv(), Err(TryRecvError::Closed)));
        assert_eq!(
            backoff_of(&a, vault, pb),
            1_000,
            "a session lost before completion is a failure"
        );
        // A completed session that loses its connection is a success.
        net.set_reachable(pa, pb, true);
        let (id, mut second) = na.manager().insert_open_slot(key, false);
        na.manager().complete_slot(key, id);
        assert_eq!(na.sync_status(vault), SyncStatus::InSync);
        net.set_reachable(pa, pb, false);
        settle_until("the slot is gone", || {
            na.manager().open_sessions().is_empty()
        })
        .await;
        assert!(matches!(second.try_recv(), Err(TryRecvError::Closed)));
        let row = peer_row(&a, vault, pb).unwrap();
        assert_eq!(row.backoff_ms, 0);
        assert!((500..=1_000).contains(&(row.next_attempt_ms - TEST_NOW_MS)));
        assert_eq!(na.sync_status(vault), SyncStatus::InSync);
        na.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_stops_every_task_and_session() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        assert!(
            na.manager().task_count() >= 3,
            "accept loop, scheduler, session"
        );
        na.clone().shutdown().await;
        assert_eq!(na.manager().task_count(), 0);
        assert!(na.manager().open_sessions().is_empty());
        // The other side sees the session end; a second shutdown returns at once.
        wait_until("B's session ended", || {
            nb.manager().open_sessions().is_empty()
        })
        .await;
        na.shutdown().await;
        nb.shutdown().await;
        assert_eq!(nb.manager().task_count(), 0);
    }

    #[tokio::test]
    async fn dropping_the_last_node_stops_its_tasks() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        let manager = Arc::downgrade(na.manager());
        let clone = na.clone();
        drop(na);
        assert!(manager.upgrade().is_some(), "a clone keeps the node");
        drop(clone);
        // The tasks are aborted; each held the manager.
        wait_until("every task is gone", || manager.upgrade().is_none()).await;
        wait_until("B's session ended", || {
            nb.manager().open_sessions().is_empty()
        })
        .await;
        nb.shutdown().await;
    }
}
