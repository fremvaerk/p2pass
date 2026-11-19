//! `Node`: a [`Core`] on a network (plan 1B, index "`Node` and invites"). It runs the sync
//! manager (`sync::manager`): the accept loop and the scheduler, on the caller's tokio runtime.
//! `invite()` gives pairing: the inviter side (`invite`, `join::handle_join_request`) and the
//! joiner side (`join::JoinSession`). `leave()` removes a vault from this device.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use rand::rngs::OsRng;
use serde_bytes::ByteArray;
use tokio::time::Instant;

use crate::core::{Core, JoinRequestId, SyncStatus};
use crate::crypto;
use crate::invite::{INVITE_TTL, INVITE_TTL_MS, Invite};
use crate::join::{self, JoinSession};
use crate::sync::health::VaultHealth;
use crate::sync::manager::{Manager, NETWORK_WAIT};
use crate::sync::session::{RECHECK_AFTER, SessionOpts, capped_vector};
use crate::transport::{PathPolicy, Transport};
use crate::{Error, PeerId, Result, VaultId};

/// A core with its sync manager. Clones share one manager.
///
/// [`Node::shutdown`] stops the accept loop, the scheduler and every open session and waits
/// for them. Dropping the last clone stops them too, without waiting: to wait, await
/// `shutdown` before the last clone drops. A task of the node holds the manager, never a
/// `Node` clone (plan 1B Tasks 6–8): a clone inside a task would keep the node alive.
pub struct Node<T: Transport> {
    handle: Arc<Handle<T>>,
}

/// How a [`Node`] runs its sessions (`Node::start_with`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NodeOptions {
    /// Time with no frame out and no `Records` frame in before a session sends its version
    /// vector again (the re-check; at least 1 s). Default 5 minutes, as on the desktop.
    ///
    /// Each side of an idle session sends its own re-check vectors: a `Members` or
    /// `VersionVector` frame in does not reset the timer (design 2026-11-13 §3.1). So both
    /// sides get a fresh vector of the other at least once per the other's interval, whatever
    /// the two intervals are. The headless node's longer interval (6 minutes, ruling R8) is not
    /// needed for that any more and stays harmless. A peer on an older build resets its timer
    /// on every frame in: it sends a re-check only when its timer fires before this side's.
    pub recheck_after: Duration,
}

impl Default for NodeOptions {
    fn default() -> NodeOptions {
        NodeOptions {
            recheck_after: RECHECK_AFTER,
        }
    }
}

/// The own version vector of a vault (`Node::own_vector`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OwnVector {
    /// The marks this device sends in a session (forked authors capped).
    pub marks: BTreeMap<PeerId, u64>,
    /// The marks name every record of the vault in the store: no author holds a record above
    /// its contiguous mark (an interrupted checkpoint can leave records past a gap), and no
    /// row has a damaged author value (`Store::version_vector` skips those). When `false`, a
    /// vector that covers `marks` does not prove that its sender holds every record of this
    /// device (design §4.4: damaged records make a full copy impossible to prove).
    pub complete: bool,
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
    /// `start_with` with `NodeOptions::default()`.
    pub fn start(core: Core, transport: Arc<T>) -> Node<T> {
        Node::start_with(core, transport, NodeOptions::default())
    }

    /// `start`, with the session options in `opts`.
    pub fn start_with(core: Core, transport: Arc<T>, opts: NodeOptions) -> Node<T> {
        let session = SessionOpts {
            recheck_after: opts.recheck_after,
            ..SessionOpts::default()
        };
        Node {
            handle: Arc::new(Handle {
                manager: Manager::start(core, transport, session),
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

    /// The sync health of every vault on this device, in vault id order (`VaultHealth`): the
    /// status as `sync_status`, the forked authors, and for every other valid member the last
    /// time this device held every record the member offered (`received_all_at`), the last
    /// time a vector of the member, received at that time, covered this device's own copy,
    /// which was complete and had no forked author (`peer_had_all_at`), and the member's last
    /// `VersionVector` (`last_vector`). The times live in memory: after a start they are `None`
    /// until a session reports them. Works while the core is locked.
    pub fn sync_health(&self) -> Result<Vec<VaultHealth>> {
        self.handle.manager.health()
    }

    /// The version vector of `vault` that this device sends in a session (`OwnVector::marks`):
    /// the highest contiguous `seq` per author, each forked author capped below its fork seq (a
    /// fork at `seq` 1 leaves the author out). When it is `complete`, a member whose
    /// `last_vector` covers the marks (`covers`) holds every record of this device. Works while
    /// the core is locked; `NotFound` for a vault this device does not hold.
    pub fn own_vector(&self, vault: VaultId) -> Result<OwnVector> {
        // One store guard: the marks and the completeness describe the same rows.
        let store = self.core().store();
        if store.vault_genesis(vault)?.is_none() {
            return Err(Error::NotFound);
        }
        let (marks, malformed) = capped_vector(&store, vault)?;
        let complete = malformed == 0 && !store.has_gaps(vault)?;
        Ok(OwnVector { marks, complete })
    }

    /// The fingerprint of `vault` (`Fingerprint`): the number of records this device keeps for
    /// it (`records` and `quarantine`) and a hash over their identities. Two devices that keep
    /// the same records show the same value; the values differ for a short time while a record
    /// is in transfer. It reads the store on each call. Works while the core is locked;
    /// `NotFound` for a vault this device does not hold.
    pub fn fingerprint(&self, vault: VaultId) -> Result<crate::Fingerprint> {
        let store = self.core().store();
        if store.vault_genesis(vault)?.is_none() {
            return Err(Error::NotFound);
        }
        store.fingerprint(vault)
    }

    /// The number of the last observation that `sync_health` holds (`PeerVector::seq`; 0
    /// before any): every vector that this node records after the call has a higher `seq`.
    /// Unlike the wall time, a step of the clock does not change the order.
    pub fn observation_mark(&self) -> u64 {
        self.handle.manager.observation_mark()
    }

    /// A scheduler trigger (§5): dial every member that has no open session now, also one whose
    /// retry time has not come (the user asked). The backoff base of each member stays, so a
    /// dial that fails waits longer than the last one. A relay-only member is not dialed (turn
    /// on "Allow relayed sync"); the 5-minute retry of its relay-only mark dials it again.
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

    /// Leaves `vault` (§6 Leave): this device deletes the vault and stops syncing it. The other
    /// devices still list this device as a member and dial it, and it answers their `Hello`
    /// without the topic, so nothing is exchanged.
    ///
    /// In this order:
    ///
    /// 1. The node stops the vault: no dial, no `Hello` answer, its sessions end, its pending
    ///    invite is burned, and the call waits (at most 30 s) until no session task of the vault
    ///    lives. So no session writes into the vault after step 2.
    /// 2. `Core::leave_vault`: one transaction deletes the rows, then the key and the index rows
    ///    leave memory, the topic key leaves the key store and `VaultsChanged` goes out.
    /// 3. The node drops its state of the vault (no more `SyncStatus` for it), and the transport
    ///    leaves the topic (at most 30 s).
    ///
    /// A transport that fails to leave the topic does not undo step 2: the local data is gone, so
    /// the call returns `Ok`. A device that stays on the topic holds no vault and answers nobody.
    ///
    /// Errors, with nothing changed: `Locked` when the core is locked, `NotFound` for a vault
    /// this device does not hold, and `Transport(Timeout)` when a session task of the vault does
    /// not end in 30 s (the node syncs the vault again). A confirm dialog of a join to this
    /// vault is closed (`CoreEvent::JoinConfirmClosed`) and the join is rejected.
    pub fn leave(&self, vault: VaultId) -> impl Future<Output = Result<()>> + Send + use<T> {
        let manager = Arc::clone(&self.handle.manager);
        async move {
            let core = manager.core();
            // The topic, before step 2 drops the key and the topic key item. From the vault key in
            // memory, so the key store items of other vaults are not read (one that fails to
            // read cannot stop this leave). A vault whose key did not unwrap at unlock has none
            // in memory: its own topic key item then, best effort.
            let in_memory = core.with_unlocked(|u| {
                Ok(u.vault_keys()
                    .get(&vault)
                    .map(|vk| crypto::topic(&crypto::topic_key(vk))))
            })?;
            if core.store().vault_genesis(vault)?.is_none() {
                return Err(Error::NotFound);
            }
            let topic = in_memory.or_else(|| core.vault_topic(vault).ok().flatten());
            manager.quiesce(vault).await?;
            if let Err(e) = core.leave_vault(vault) {
                manager.resume(vault);
                return Err(e);
            }
            manager.forget(vault, topic);
            if let Some(topic) = topic {
                let _ = tokio::time::timeout(NETWORK_WAIT, manager.transport().leave_topic(topic))
                    .await;
            }
            Ok(())
        }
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
/// `accept` (and `accept_relayed` after the relay consent, §4.8).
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
    /// of this device, `RelayConsentRequired` when the inviter is reachable only through a
    /// relay (no request went out, the invite is still pending: ask the user, then call
    /// `accept_relayed` with the same code, §4.8), `Transport(..)` when the inviter is not
    /// reachable.
    pub fn accept(&self, code: &str) -> impl Future<Output = Result<JoinSession>> + Send + use<T> {
        self.join(code, PathPolicy::DirectOnly)
    }

    /// `accept` after the user's relay consent (§4.8 step 2): connects with
    /// `PathPolicy::AllowRelay`, so the join may go through a relay, and `JoinSession::finish`
    /// installs the vault with "Allow relayed sync" on, also when the path was direct. The
    /// inviter's dialog shows the relay line when the path is relayed as it opens.
    ///
    /// Errors: as `accept`, without `RelayConsentRequired`.
    pub fn accept_relayed(
        &self,
        code: &str,
    ) -> impl Future<Output = Result<JoinSession>> + Send + use<T> {
        self.join(code, PathPolicy::AllowRelay)
    }

    fn join(
        &self,
        code: &str,
        policy: PathPolicy,
    ) -> impl Future<Output = Result<JoinSession>> + Send + use<T> {
        let manager = Arc::clone(&self.node.handle.manager);
        let invite = Invite::decode(code);
        async move {
            let invite = invite?;
            join::accept(manager.core(), manager.transport().as_ref(), invite, policy).await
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

    use serde_bytes::ByteBuf;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::broadcast::error::{RecvError, TryRecvError as EventTryRecvError};
    use tokio::sync::oneshot::error::TryRecvError;
    use tokio::time::Instant;

    use super::*;
    use crate::core::CoreEvent;
    use crate::hlc::Hlc;
    use crate::keystore::KeyStore;
    use crate::model::{Entry, EntryBody, Login};
    use crate::store::Store;
    use crate::sync::health::{MemberHealth, PeerVector, VaultHealth, covers};
    use crate::sync::manager::{
        FIRST_FRAME_LIMIT, HANDSHAKE_LIMIT, PEER_HANDSHAKE_LIMIT, RELAY_ONLY_RETRY, Verdict,
        peer_handshake_limit,
    };
    use crate::testutil::{
        PAIRED_PASSWORD, TEST_NOW_MS, add_peer_member, core_in, foreign_record,
        insert_foreign_record, install_from, padded_entry, paired_cores, vault_key,
    };
    use crate::transport::mem::{MemNetwork, MemTransport};
    use crate::transport::{AddrHint, PathKind, PathPolicy, Stream, TResult, TransportEvent};
    use crate::vault::topic_key_account;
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
        // It stays that way. Without another trigger A dials again only when its mark expires:
        // at most one dial per `RELAY_ONLY_RETRY` (at about 5 and 10 minutes here).
        tokio::time::sleep(Duration::from_secs(600)).await;
        let log = na.manager().dial_log();
        assert!(
            log.len() <= before + 1 + 2,
            "{} dials after the opt-in",
            log.len() - before
        );
        for pair in log[before..].windows(2) {
            assert!(
                pair[1].2 - pair[0].2 >= RELAY_ONLY_RETRY,
                "dials {:?} apart",
                pair[1].2 - pair[0].2
            );
        }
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

    // --- sync health ---

    /// `core` does not dial `peer` in `vault` for 5 minutes: only the other side dials.
    fn no_dial(core: &Core, vault: VaultId, peer: PeerId) {
        core.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, peer, 300_000, TEST_NOW_MS + 300_000))
            .unwrap();
    }

    #[tokio::test]
    async fn sync_health_sets_received_all_after_a_completed_session() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        a.entry().save(vault, &login("from a")).unwrap();
        let (first_a, first_b) = (
            a.store().version_vector(vault).unwrap().0,
            b.store().version_vector(vault).unwrap().0,
        );
        // One session: B dials.
        no_dial(&a, vault, pb);
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        let seen_by = |peer: PeerId, first: &BTreeMap<PeerId, u64>, had_all| MemberHealth {
            peer,
            name: Some("test device".into()),
            received_all_at: Some(TEST_NOW_MS),
            peer_had_all_at: had_all,
            last_vector: Some(PeerVector {
                at: TEST_NOW_MS,
                seq: 1,
                marks: first.clone(),
            }),
        };
        assert_eq!(
            na.sync_health().unwrap(),
            [VaultHealth {
                vault,
                status: SyncStatus::InSync,
                forked: vec![],
                // B's first vector lacks A's record, and a `Done` is no proof.
                members: vec![seen_by(pb, &first_b, None)],
            }]
        );
        // A's first vector covers B's copy.
        assert_eq!(
            nb.sync_health().unwrap()[0].members,
            [seen_by(pa, &first_a, Some(TEST_NOW_MS))]
        );
        // B's first vector came before the session: it does not cover A's records.
        let own = na.own_vector(vault).unwrap();
        assert!(own.complete);
        assert!(!covers(&first_b, &own.marks));
        // One vector was recorded on each side: the marks name it.
        assert_eq!((na.observation_mark(), nb.observation_mark()), (1, 1));
        na.shutdown().await;
        nb.shutdown().await;
    }

    /// Waits until both nodes show one fingerprint of `vault`; returns it.
    async fn equal_fingerprints(
        a: &Node<MemTransport>,
        b: &Node<MemTransport>,
        vault: VaultId,
    ) -> crate::Fingerprint {
        bounded("equal fingerprints", async {
            loop {
                let (fa, fb) = (a.fingerprint(vault).unwrap(), b.fingerprint(vault).unwrap());
                if fa == fb {
                    return fa;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }

    #[tokio::test]
    async fn fingerprints_match_after_a_sync() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        a.entry().save(vault, &login("from a")).unwrap();
        b.entry().save(vault, &login("from b")).unwrap();
        no_dial(&a, vault, b.peer_id());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        let f = equal_fingerprints(&na, &nb, vault).await;
        assert!(f.records >= 2);
        assert_eq!(na.fingerprint(vault).unwrap().hash, f.hash);
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn one_more_record_changes_the_fingerprint() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        let before = equal_fingerprints(&na, &nb, vault).await;
        a.entry().save(vault, &login("only on a")).unwrap();
        let after = na.fingerprint(vault).unwrap();
        assert_eq!(after.records, before.records + 1);
        assert_ne!(after.hash, before.hash);
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn fingerprint_works_while_locked() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        a.entry().save(vault, &login("x")).unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let before = na.fingerprint(vault).unwrap();
        a.lock();
        assert_eq!(na.fingerprint(vault).unwrap(), before);
        assert!(matches!(
            na.fingerprint(VaultId([0xee; 32])),
            Err(Error::NotFound)
        ));
        na.shutdown().await;
    }

    #[tokio::test]
    async fn an_undetected_fork_records_peer_had_all_but_differs_in_fingerprint() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        // Both hold A's first record (the vault meta). B holds a second, validly signed record
        // of A under the same (author, seq) instead: other wire bytes (BLOB), no fork mark, so
        // the vectors cover each other.
        let second = crate::testutil::foreign_record(
            a.identity(),
            vault,
            &login("a second record at seq 1"),
            Hlc {
                wall_ms: TEST_NOW_MS,
                counter: 0,
            },
            1,
            None,
            &crate::testutil::vault_key(&a, vault),
        );
        {
            let mut store = b.store();
            let deleted = store
                .conn_for_test()
                .execute(
                    "DELETE FROM records WHERE author = ?1 AND seq = 1",
                    [pa.0.as_slice()],
                )
                .unwrap();
            assert_eq!(deleted, 1);
            store.tx(|tx| Store::insert_record(tx, &second)).unwrap();
            let kind: String = store
                .conn_for_test()
                .query_row(
                    "SELECT typeof(wire) FROM records WHERE author = ?1 AND seq = 1",
                    [pa.0.as_slice()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(kind, "blob");
            assert!(store.forked_authors(vault).unwrap().is_empty());
        }
        assert_ne!(
            a.store().fingerprint(vault).unwrap().hash,
            b.store().fingerprint(vault).unwrap().hash
        );
        no_dial(&a, vault, pb);
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        let had_all = |node: &Node<MemTransport>, peer: PeerId| {
            node.sync_health().unwrap()[0]
                .members
                .iter()
                .find(|m| m.peer == peer)
                .and_then(|m| m.peer_had_all_at)
        };
        bounded("PeerHadAll on both sides", async {
            while had_all(&na, pb).is_none() || had_all(&nb, pa).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let (fa, fb) = (
            na.fingerprint(vault).unwrap(),
            nb.fingerprint(vault).unwrap(),
        );
        assert_eq!(fa.records, fb.records);
        assert_ne!(fa.hash, fb.hash, "the documented limit, design 3.2");
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn sync_health_reports_peer_had_all_at() {
        let [da, db] = dirs();
        // `paired_cores`, with the handles of both manual clocks.
        let (a, _, clock_a) = core_in(da.path());
        let (b, _, clock_b) = core_in(db.path());
        for core in [&a, &b] {
            core.setup(PAIRED_PASSWORD).unwrap();
        }
        let vault = a.vault().create("paired vault").unwrap();
        add_peer_member(&a, &b, vault);
        install_from(&a, &b, vault).unwrap();
        let (pa, pb) = (a.peer_id(), b.peer_id());
        // Each side holds a record the other lacks: no first vector covers, and the completion
        // records nothing (a `Done` is a promise, not proof).
        a.entry().save(vault, &login("from a")).unwrap();
        b.entry().save(vault, &login("from b")).unwrap();
        no_dial(&a, vault, pb);
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        let member = |node: &Node<MemTransport>, peer: PeerId| {
            let health = node.sync_health().unwrap();
            health[0]
                .members
                .iter()
                .find(|m| m.peer == peer)
                .unwrap()
                .clone()
        };
        assert_eq!(member(&na, pb).peer_had_all_at, None);
        assert_eq!(member(&nb, pa).peer_had_all_at, None);
        // One idle cycle: the re-check vector of each side covers the other's copy.
        let later = TEST_NOW_MS + 60_000;
        for clock in [&clock_a, &clock_b] {
            clock.store(later, std::sync::atomic::Ordering::SeqCst);
        }
        tokio::time::sleep(RECHECK_AFTER + Duration::from_secs(30)).await;
        for (node, peer) in [(&na, pb), (&nb, pa)] {
            let m = member(node, peer);
            assert_eq!(m.peer_had_all_at, Some(later), "{m:?}");
            // It takes no number of the observation counter: the last number is the vector's.
            let last = m.last_vector.unwrap();
            assert_eq!(last.at, later);
            assert_eq!(node.observation_mark(), last.seq);
        }
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn sync_health_of_an_open_session_that_has_not_completed_has_no_received_all() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let topic = topic_of(&a, vault);
        no_dial(&a, vault, pb);
        let net = MemNetwork::new();
        let na = start(&net, &a);
        settle_until("A read its vaults", || na.manager().scans() >= 1).await;
        // B, driven by hand: `Hello`, its `Members` and `VersionVector`, and never its `Done`.
        let mut s = net
            .transport(pb)
            .connect(pa, None, PathPolicy::AllowRelay)
            .await
            .expect("B dials A");
        wire::write_msg(&mut s, &hello(topic, "b")).await.unwrap();
        let answer = bounded("A answers", wire::read_msg(&mut s)).await.unwrap();
        assert!(matches!(answer, Msg::Hello { vaults, .. } if vaults == [topic]));
        let (members, _) = b.store().members(vault).unwrap();
        let records = members.iter().map(|m| ByteBuf::from(m.to_wire())).collect();
        wire::write_msg(&mut s, &Msg::Members { records })
            .await
            .unwrap();
        let marks = b.store().version_vector(vault).unwrap().0;
        let vector = marks.iter().map(|(p, m)| (*p, *m)).collect();
        wire::write_msg(&mut s, &Msg::VersionVector { vector })
            .await
            .unwrap();
        wait_until("A has B's vector", || {
            na.sync_health().unwrap()[0].members[0]
                .last_vector
                .is_some()
        })
        .await;
        let health = na.sync_health().unwrap();
        assert_eq!(na.manager().open_sessions(), [(vault, pb, false)]);
        assert_eq!(health[0].status, SyncStatus::Syncing);
        assert_eq!(
            health[0].members,
            [MemberHealth {
                peer: pb,
                name: Some("b".into()),
                received_all_at: None,
                // B's first vector names A's one record (its `VaultMeta`).
                peer_had_all_at: Some(TEST_NOW_MS),
                last_vector: Some(PeerVector {
                    at: TEST_NOW_MS,
                    seq: 1,
                    marks
                }),
            }]
        );
        drop(s);
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn sync_health_reports_recheck_vectors_at_receipt_while_the_queue_is_full() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        // About 80 KiB of records: the checkpoint for B fills the 64 KiB stream buffer, and A's
        // queue stays full while B reads nothing.
        for _ in 0..20 {
            a.entry()
                .save(vault, &padded_entry(EntryId::random(), 4_000))
                .unwrap();
        }
        let topic = topic_of(&a, vault);
        no_dial(&a, vault, pb);
        let net = MemNetwork::new();
        let na = start(&net, &a);
        settle_until("A read its vaults", || na.manager().scans() >= 1).await;
        // B, driven by hand: `Hello`, then `Members`, its first vector and two re-check vectors
        // that A covers. It never sends `Done` and reads nothing after A's `Hello`.
        let mut s = net
            .transport(pb)
            .connect(pa, None, PathPolicy::AllowRelay)
            .await
            .expect("B dials A");
        wire::write_msg(&mut s, &hello(topic, "b")).await.unwrap();
        let answer = bounded("A answers", wire::read_msg(&mut s)).await.unwrap();
        assert!(matches!(answer, Msg::Hello { .. }));
        let (members, _) = b.store().members(vault).unwrap();
        let records = members.iter().map(|m| ByteBuf::from(m.to_wire())).collect();
        wire::write_msg(&mut s, &Msg::Members { records })
            .await
            .unwrap();
        for mark in [1, 5, 21] {
            let vector = vec![(pa, mark)];
            wire::write_msg(&mut s, &Msg::VersionVector { vector })
                .await
                .unwrap();
        }
        let marks = |m: u64| BTreeMap::from([(pa, m)]);
        let member = || na.sync_health().unwrap()[0].members[0].clone();
        let want = MemberHealth {
            peer: pb,
            name: Some("b".into()),
            received_all_at: Some(TEST_NOW_MS),
            // The third vector covers A's 21 records.
            peer_had_all_at: Some(TEST_NOW_MS),
            // The third vector that A recorded.
            last_vector: Some(PeerVector {
                at: TEST_NOW_MS,
                seq: 3,
                marks: marks(21),
            }),
        };
        wait_until("A has B's last re-check vector", || member() == want).await;
        assert_eq!(na.manager().open_sessions(), [(vault, pb, false)]);
        // A disconnect before the queue drains keeps them.
        drop(s);
        wait_until("the session ends", || {
            na.manager().open_sessions().is_empty()
        })
        .await;
        assert_eq!(member(), want);
        na.shutdown().await;
    }

    #[tokio::test]
    async fn sync_health_lists_a_member_never_seen_with_no_times() {
        let [da, db, dc] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (c, _, _) = core_in(dc.path());
        c.setup(PAIRED_PASSWORD).unwrap();
        add_peer_member(&a, &c, vault);
        let (pa, pb, pc) = (a.peer_id(), b.peer_id(), c.peer_id());
        // C never starts a node.
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        let health = na.sync_health().unwrap();
        assert_eq!(health.len(), 1);
        let members = &health[0].members;
        let mut peers: Vec<PeerId> = members.iter().map(|m| m.peer).collect();
        peers.sort();
        let mut want = vec![pb, pc];
        want.sort();
        assert_eq!(peers, want, "every valid member but this device ({pa})");
        let member = |p: PeerId| members.iter().find(|m| m.peer == p).unwrap().clone();
        assert_eq!(
            member(pc),
            MemberHealth {
                peer: pc,
                name: None,
                received_all_at: None,
                peer_had_all_at: None,
                last_vector: None,
            }
        );
        assert_eq!(member(pb).received_all_at, Some(TEST_NOW_MS));
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn sync_health_reports_a_fork() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        // A holds B's seq 1..=3, then marks B forked at seq 2 (as ingest does on a collision;
        // the setup of `list_reports_forked_authors`).
        for i in 0..3 {
            let id = b.entry().save(vault, &login(&format!("b{i}"))).unwrap();
            let record = b.store().records_for_entry(vault, id).unwrap().remove(0);
            insert_foreign_record(&a, vault, &record);
        }
        a.store()
            .tx(|tx| Store::mark_forked(tx, vault, pb, 2))
            .unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let health = na.sync_health().unwrap();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].forked, [pb]);
        // The own vector caps a forked author below its fork seq, as a session does.
        assert_eq!(a.store().version_vector(vault).unwrap().0[&pb], 3);
        let own = na.own_vector(vault).unwrap();
        assert_eq!(own.marks, BTreeMap::from([(pa, 1), (pb, 1)]));
        // A fork is no gap: its own reason (`VaultHealth::forked`).
        assert!(own.complete);
        na.shutdown().await;
    }

    // F1: the own vector is complete only when it names every record of the vault: a record
    // past a gap (an interrupted checkpoint) or a row with a damaged author makes it incomplete.
    #[tokio::test]
    async fn own_vector_is_complete_only_without_gaps_or_damaged_rows() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        a.entry().save(vault, &login("one")).unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let normal = na.own_vector(vault).unwrap();
        assert!(normal.complete, "{normal:?}");
        // B's seq 2 without its seq 1: A's marks name B with 0.
        let records: Vec<crate::record::Record> = (0..2)
            .map(|i| {
                let id = b.entry().save(vault, &login(&format!("b{i}"))).unwrap();
                b.store().records_for_entry(vault, id).unwrap().remove(0)
            })
            .collect();
        insert_foreign_record(&a, vault, &records[1]);
        let gap = na.own_vector(vault).unwrap();
        assert_eq!(gap.marks.get(&pb), Some(&0));
        assert!(!gap.complete, "{gap:?}");
        // The gap filled: complete again.
        insert_foreign_record(&a, vault, &records[0]);
        let filled = na.own_vector(vault).unwrap();
        assert_eq!(filled.marks.get(&pb), Some(&2));
        assert!(filled.complete, "{filled:?}");
        // A's last record gets an author value that is not 32 bytes: the marks skip the row.
        let damaged = rusqlite::Connection::open(da.path().join("p2pass.db"))
            .unwrap()
            .execute(
                "UPDATE records SET author = x'0102'
                 WHERE author = ?1
                   AND seq = (SELECT MAX(seq) FROM records WHERE author = ?1)",
                [pa.0.to_vec()],
            )
            .unwrap();
        assert_eq!(damaged, 1);
        let damaged = na.own_vector(vault).unwrap();
        assert_eq!(damaged.marks[&pa], normal.marks[&pa] - 1);
        assert!(!damaged.complete, "{damaged:?}");
        na.shutdown().await;
    }

    #[tokio::test]
    async fn sync_health_and_own_vector_work_while_locked() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let pb = b.peer_id();
        a.entry().save(vault, &login("one")).unwrap();
        let want = a.store().version_vector(vault).unwrap().0;
        a.lock();
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        assert_eq!(a.lock_state(), crate::LockState::Locked);
        let health = na.sync_health().unwrap();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].vault, vault);
        assert_eq!(health[0].status, SyncStatus::InSync);
        assert_eq!(health[0].members.len(), 1);
        assert_eq!(health[0].members[0].peer, pb);
        assert_eq!(health[0].members[0].received_all_at, Some(TEST_NOW_MS));
        assert_eq!(
            na.own_vector(vault).unwrap(),
            OwnVector {
                marks: want,
                complete: true
            }
        );
        assert!(matches!(
            na.own_vector(VaultId([9; 32])),
            Err(Error::NotFound)
        ));
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn both_nodes_receive_vectors_in_an_idle_session() {
        let [da, db] = dirs();
        // `paired_cores`, with the handles of both manual clocks.
        let (a, _, clock_a) = core_in(da.path());
        let (b, _, clock_b) = core_in(db.path());
        for core in [&a, &b] {
            core.setup(PAIRED_PASSWORD).unwrap();
        }
        let vault = a.vault().create("paired vault").unwrap();
        add_peer_member(&a, &b, vault);
        install_from(&a, &b, vault).unwrap();
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let minutes = |m: u64| Duration::from_secs(60 * m);
        let net = MemNetwork::new();
        let opts = |m: u64| NodeOptions {
            recheck_after: minutes(m),
        };
        let na = Node::start_with(a.clone(), net.transport(pa), opts(5));
        let nb = Node::start_with(b.clone(), net.transport(pb), opts(6));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        // `received_all_at` and the time of `last_vector` of `peer` on `node`.
        let times = |node: &Node<MemTransport>, peer: PeerId| {
            let health = node.sync_health().unwrap();
            let m = health[0].members.iter().find(|m| m.peer == peer).unwrap();
            (m.received_all_at, m.last_vector.as_ref().map(|v| v.at))
        };
        let completion = (Some(TEST_NOW_MS), Some(TEST_NOW_MS));
        assert_eq!(times(&nb, pa), completion);
        assert_eq!(times(&na, pb), completion);
        let mut marks = [nb.observation_mark(), na.observation_mark()];
        // Two idle cycles of 6 minutes and 30 s. A's timer (5 min) and B's (6 min) both fire
        // in each cycle (A at 5 and 10 minutes, B at 6 and 12): a `Members` or `VersionVector`
        // frame in does not reset a timer, so each side sends its own re-check vector. The
        // other side lacks nothing and answers nothing, and records the vector.
        let cycle_len = minutes(6) + Duration::from_secs(30);
        for cycle in 1..=2u64 {
            let now = TEST_NOW_MS + cycle * cycle_len.as_millis() as u64;
            for clock in [&clock_a, &clock_b] {
                clock.store(now, std::sync::atomic::Ordering::SeqCst);
            }
            tokio::time::sleep(cycle_len).await;
            // What B recorded of A, then what A recorded of B.
            for (i, (node, other, peer)) in [(&nb, &na, pa), (&na, &nb, pb)].into_iter().enumerate()
            {
                let who = ["B of A", "A of B"][i];
                assert_eq!(
                    times(node, peer),
                    (Some(now), Some(now)),
                    "cycle {cycle}: {who}"
                );
                let health = node.sync_health().unwrap();
                let last = health[0].members[0].last_vector.clone().unwrap();
                assert_eq!(last.marks, other.own_vector(vault).unwrap().marks);
                // A new observation each cycle: above the mark of the last one.
                assert!(last.seq > marks[i], "cycle {cycle}: {who}: {last:?}");
                marks[i] = node.observation_mark();
                assert_eq!(marks[i], last.seq);
            }
        }
        assert_eq!(
            (
                na.manager().sessions_started(),
                nb.manager().sessions_started()
            ),
            (1, 1),
            "one session all along"
        );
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

    // --- leave ---

    /// The ten tables that hold rows of a vault.
    const VAULT_TABLES: [&str; 10] = [
        "client_vaults",
        "dismissed_lost",
        "entry_index",
        "members",
        "peers",
        "quarantine",
        "records",
        "vault_settings",
        "vaults",
        "wrapped_keys",
    ];

    /// Rows of `vault` in every table with a `vault_id` column.
    fn row_counts(core: &Core, vault: VaultId) -> std::collections::BTreeMap<String, i64> {
        core.store().vault_row_counts(vault).unwrap()
    }

    fn topic_key_item(core: &Core, vault: VaultId) -> Option<Vec<u8>> {
        core.keystore()
            .get(&topic_key_account(vault))
            .unwrap()
            .map(|item| item.to_vec())
    }

    /// Whether `events` holds an event that `pred` picks.
    fn seen(
        events: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
        pred: impl Fn(&CoreEvent) -> bool,
    ) -> bool {
        let mut found = false;
        loop {
            match events.try_recv() {
                Ok(e) => found |= pred(&e),
                Err(EventTryRecvError::Empty | EventTryRecvError::Closed) => return found,
                Err(EventTryRecvError::Lagged(_)) => panic!("core events lagged"),
            }
        }
    }

    /// Puts at least one row of `vault` into each of the nine tables of `core`. `other` is a
    /// member of the vault; its identity authors the quarantined record.
    fn fill_every_table(core: &Core, other: &Core, vault: VaultId) {
        let id = core.entry().save(vault, &login("one")).unwrap();
        let author = other.identity();
        let quarantined = foreign_record(
            author,
            vault,
            &login("quarantined"),
            Hlc {
                wall_ms: TEST_NOW_MS,
                counter: 0,
            },
            1,
            None,
            &vault_key(core, vault),
        );
        core.store()
            .tx(|tx| {
                Store::insert_quarantine(tx, &quarantined, "test")?;
                Store::dismiss_lost(tx, vault, id, &[(author.peer_id(), 9)])?;
                Store::upsert_peer_seen(tx, vault, other.peer_id(), Some("other"), None, 1)
            })
            .unwrap();
        core.vault().set_allow_relay(vault, true).unwrap();
        core.clients()
            .create(crate::ClientKind::Browser, "Chrome", &[vault])
            .unwrap();
    }

    #[tokio::test]
    async fn leave_removes_every_row_and_topic_key() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        fill_every_table(&a, &b, vault);
        let before = row_counts(&a, vault);
        assert_eq!(
            before.keys().map(String::as_str).collect::<Vec<_>>(),
            VAULT_TABLES,
            "the schema has no other table with a vault_id"
        );
        assert!(before.values().all(|n| *n > 0), "{before:?}");
        assert!(topic_key_item(&a, vault).is_some());
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let mut events = a.events();

        na.leave(vault).await.unwrap();

        let after = row_counts(&a, vault);
        assert!(after.values().all(|n| *n == 0), "{after:?}");
        assert_eq!(a.store().vault_genesis(vault).unwrap(), None);
        assert_eq!(topic_key_item(&a, vault), None);
        assert!(a.vault_topics().unwrap().is_empty());
        assert!(matches!(a.vault().members(vault), Err(Error::NotFound)));
        assert!(seen(&mut events, |e| matches!(e, CoreEvent::VaultsChanged)));
        // The node keeps no state of the vault.
        assert_eq!(na.sync_status(vault), SyncStatus::NoPeers);
        na.shutdown().await;
    }

    #[tokio::test]
    async fn leave_purges_vault_key_and_index_rows_in_memory() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        let other = a.vault().create("other").unwrap();
        let in_vault = a.entry().save(vault, &login("in the vault")).unwrap();
        let in_other = a.entry().save(other, &login("in the other vault")).unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        assert_eq!(a.vault().list().unwrap().len(), 2);
        assert_eq!(a.search("the vault").unwrap().len(), 1);

        na.leave(vault).await.unwrap();

        let listed: Vec<VaultId> = a.vault().list().unwrap().iter().map(|v| v.id).collect();
        assert_eq!(listed, [other]);
        assert!(a.search("in the vault").unwrap().is_empty());
        assert_eq!(a.search("other vault").unwrap().len(), 1);
        assert!(matches!(
            a.entry().get(vault, in_vault),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            a.entry().list(vault, crate::FolderFilter::All),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            a.entry().save(vault, &login("late")),
            Err(Error::NotFound)
        ));
        // Not only hidden: the key and the index rows are gone from memory.
        a.with_unlocked(|u| {
            assert!(!u.vault_keys().contains_key(&vault));
            assert!(u.vault_keys().contains_key(&other));
            assert!(u.index().rows().iter().all(|r| r.vault != vault));
            assert!(u.index().rows().iter().any(|r| r.vault == other));
            Ok(())
        })
        .unwrap();
        assert!(has(&a, other, in_other));
        // A lock and an unlock read the disk: the vault stays gone.
        a.lock();
        a.unlock(PAIRED_PASSWORD).unwrap();
        assert_eq!(a.vault().list().unwrap().len(), 1);
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn left_device_exchanges_nothing() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        a.entry().save(vault, &login("from a")).unwrap();
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        let topic = topic_of(&b, vault);
        let started = nb.manager().sessions_started();

        nb.leave(vault).await.unwrap();

        // A still lists B, and B holds nothing of the vault.
        assert!(
            a.vault()
                .members(vault)
                .unwrap()
                .iter()
                .any(|m| m.peer == pb)
        );
        assert!(row_counts(&b, vault).values().all(|n| *n == 0));
        // B answers a Hello for the old topic as a device that never held the vault.
        let bytes = answer_to(
            &net,
            pa,
            pb,
            PathPolicy::DirectOnly,
            &hello(topic, "test device"),
        )
        .await;
        assert_eq!(frames(&bytes), [refusal()], "no Members, no Records");
        // The dials of A get the same refusal: A sees no peer, and nothing crosses.
        let dialed = na.manager().dial_log().len();
        dials(&na, dialed + 1).await;
        wait_status(&na, vault, "A sees no peer", |s| *s == SyncStatus::NoPeers).await;
        a.entry().save(vault, &login("after the leave")).unwrap();
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(
            nb.manager().sessions_started(),
            started,
            "B opens no session"
        );
        assert!(nb.manager().open_sessions().is_empty());
        assert!(na.manager().open_sessions().is_empty());
        assert!(row_counts(&b, vault).values().all(|n| *n == 0));
        assert!(b.vault_topics().unwrap().is_empty());
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn other_vaults_untouched_by_leave() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        // A second vault shared by both devices.
        let other = a.vault().create("other").unwrap();
        add_peer_member(&a, &b, other);
        install_from(&a, &b, other).unwrap();
        let from_a = a.entry().save(other, &login("a, other vault")).unwrap();
        let from_b = b.entry().save(other, &login("b, other vault")).unwrap();
        let in_leaving = b.entry().save(vault, &login("b, left vault")).unwrap();
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        for vault in [vault, other] {
            in_sync(&na, vault).await;
            in_sync(&nb, vault).await;
        }
        wait_until("every entry crosses", || {
            has(&a, other, from_b) && has(&b, other, from_a) && has(&a, vault, in_leaving)
        })
        .await;
        let (rows_other, rows_a) = (row_counts(&b, other), row_counts(&a, vault));
        let topic_other = topic_key_item(&b, other);
        assert!(topic_other.is_some());
        let sessions = nb.manager().open_sessions();
        assert_eq!(sessions.len(), 2, "one session per vault");

        nb.leave(vault).await.unwrap();

        assert_eq!(row_counts(&b, other), rows_other);
        assert_eq!(topic_key_item(&b, other), topic_other);
        assert_eq!(b.vault_topics().unwrap().len(), 1);
        assert_eq!(b.vault().list().unwrap()[0].id, other);
        assert!(has(&b, other, from_a) && has(&b, other, from_b));
        assert!(!has(&b, vault, in_leaving));
        // The other device keeps its copy of the left vault.
        assert_eq!(row_counts(&a, vault), rows_a);
        // The session of the other vault lives on, and live pushes still cross.
        assert_eq!(
            nb.manager().open_sessions(),
            sessions
                .into_iter()
                .filter(|(v, _, _)| *v == other)
                .collect::<Vec<_>>()
        );
        assert_eq!(nb.sync_status(other), SyncStatus::InSync);
        let later = a.entry().save(other, &login("after the leave")).unwrap();
        wait_until("the push crosses", || has(&b, other, later)).await;
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn leave_cancels_open_sessions_and_burns_the_pending_invite() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let other = b.vault().create("other").unwrap();
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        // Slots that no task serves, so a cancel shows: one of the vault, one of another vault.
        let ghost = PeerId([0x66; 32]);
        let (_, mut leaving_slot) = nb.manager().insert_open_slot((vault, ghost), true);
        let (_, mut other_slot) = nb.manager().insert_open_slot((other, ghost), true);
        nb.invite().create(vault).unwrap();
        let kept = nb.invite().create(other).unwrap();
        assert!(nb.has_pending_invite(vault) && nb.has_pending_invite(other));
        assert!(
            nb.manager()
                .open_sessions()
                .iter()
                .any(|(v, p, _)| (*v, *p) == (vault, a.peer_id()))
        );

        let mut events = b.events();
        nb.leave(vault).await.unwrap();

        assert!(!nb.has_pending_invite(vault), "the invite is burned");
        assert!(nb.has_pending_invite(other), "another vault's invite stays");
        assert!(matches!(leaving_slot.try_recv(), Err(TryRecvError::Closed)));
        assert!(matches!(other_slot.try_recv(), Err(TryRecvError::Empty)));
        assert!(
            nb.manager()
                .open_sessions()
                .iter()
                .all(|(v, _, _)| *v != vault)
        );
        assert_eq!(nb.sync_status(vault), SyncStatus::NoPeers);
        // A's session ends, because B closed its stream.
        wait_until("A's session ended", || {
            na.manager()
                .open_sessions()
                .iter()
                .all(|(v, _, _)| *v != vault)
        })
        .await;
        // The left vault sends no more sync status.
        nb.sync_now();
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!seen(&mut events, |e| matches!(
            e,
            CoreEvent::SyncStatus { vault: v, .. } if *v == vault
        )));
        nb.invite().cancel(&kept);
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn leave_needs_unlocked_and_a_known_vault() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        let rows = row_counts(&a, vault);
        let sessions = na.manager().open_sessions();
        assert_eq!(sessions.len(), 1);

        // Sessions work while locked; a refused leave leaves them and the data alone.
        a.lock();
        assert!(matches!(na.leave(vault).await, Err(Error::Locked)));
        assert_eq!(row_counts(&a, vault), rows);
        assert_eq!(na.manager().open_sessions(), sessions);
        assert!(topic_key_item(&a, vault).is_some());
        a.unlock(PAIRED_PASSWORD).unwrap();

        // A vault this device does not hold.
        assert!(matches!(
            na.leave(VaultId([9; 32])).await,
            Err(Error::NotFound)
        ));
        assert_eq!(na.manager().open_sessions(), sessions);
        assert_eq!(row_counts(&a, vault), rows);

        na.leave(vault).await.unwrap();
        assert!(row_counts(&a, vault).values().all(|n| *n == 0));
        // Gone is unknown.
        assert!(matches!(na.leave(vault).await, Err(Error::NotFound)));
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn leave_waits_for_the_tasks_of_the_vault_before_it_deletes() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let na = start(&net, &a);
        // A slot task that is still running: it holds a guard.
        let task = na.manager().hold_task(vault);
        let leaving = tokio::spawn(na.leave(vault));
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(!leaving.is_finished(), "leave waits for the task");
        assert!(a.store().vault_genesis(vault).unwrap().is_some());
        assert!(topic_key_item(&a, vault).is_some());
        // While it waits, the vault answers no Hello, though the sender is a member.
        let bytes = answer_to(
            &net,
            b.peer_id(),
            a.peer_id(),
            PathPolicy::DirectOnly,
            &hello(topic_of(&a, vault), "test device"),
        )
        .await;
        assert_eq!(frames(&bytes), [refusal()]);
        assert!(na.manager().open_sessions().is_empty());
        drop(task);
        bounded("the leave ends", leaving).await.unwrap().unwrap();
        assert!(a.store().vault_genesis(vault).unwrap().is_none());
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn leave_that_cannot_stop_the_tasks_changes_nothing_and_sync_resumes() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        let rows = row_counts(&a, vault);
        let task = na.manager().hold_task(vault);
        let started = na.manager().sessions_started();

        let leaving = tokio::spawn(na.leave(vault));
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert!(!leaving.is_finished());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(matches!(
            leaving.await.unwrap(),
            Err(Error::Transport(crate::TransportError::Timeout))
        ));

        assert_eq!(row_counts(&a, vault), rows);
        assert!(topic_key_item(&a, vault).is_some());
        // The mark is gone: the vault gets sessions again.
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        assert!(na.manager().sessions_started() > started);
        drop(task);
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn leave_refused_after_the_wait_changes_nothing_and_sync_resumes() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        let rows = row_counts(&a, vault);
        let task = na.manager().hold_task(vault);
        let leaving = tokio::spawn(na.leave(vault));
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        // The lock comes while the call waits for the tasks of the vault.
        a.lock();
        drop(task);
        assert!(matches!(leaving.await.unwrap(), Err(Error::Locked)));
        assert_eq!(row_counts(&a, vault), rows);
        assert!(topic_key_item(&a, vault).is_some());
        a.unlock(PAIRED_PASSWORD).unwrap();
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        na.leave(vault).await.unwrap();
        assert!(row_counts(&a, vault).values().all(|n| *n == 0));
        na.shutdown().await;
        nb.shutdown().await;
    }

    /// A member's `Hello` has passed its checks and waits before it takes its slot. The vault
    /// is left in that gap: the `Hello` is refused, and the node keeps no state, no slot and
    /// no row of the vault. Then the vault is installed again, and the members sync normally.
    /// `relayed`: the `Hello` comes over a relay, which a direct-only vault answers by marking
    /// the member relay-only.
    async fn hello_in_flight_while_the_vault_is_left(relayed: bool) {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        a.entry().save(vault, &login("from a")).unwrap();
        let net = MemNetwork::new();
        if relayed {
            net.set_path(pa, pb, PathKind::Relayed);
        }
        let na = start(&net, &a);
        let topic = topic_of(&a, vault);
        let (reached, release) = na.manager().pause_next_hello();
        // B is a member and has no node: its Hello is a raw stream.
        let first = hello(topic, "test device");
        let client = answer_to(&net, pb, pa, PathPolicy::AllowRelay, &first);
        tokio::pin!(client);
        tokio::select! {
            _ = &mut client => panic!("the Hello was answered before the gap"),
            reached = reached => reached.unwrap(),
        }

        na.leave(vault).await.unwrap();
        release.send(()).unwrap();

        let bytes = bounded("the refusal", client).await;
        assert_eq!(frames(&bytes), [refusal()], "the normal refusal");
        assert_eq!(na.manager().sessions_started(), 0);
        assert!(na.manager().open_sessions().is_empty());
        assert!(
            !na.manager().tracks(vault),
            "no slot, no retry state, no mark"
        );
        assert!(row_counts(&a, vault).values().all(|n| *n == 0), "no row");
        assert_eq!(na.sync_status(vault), SyncStatus::NoPeers);
        // The vault comes back (B hands it over again), and the members sync as usual.
        net.set_path(pa, pb, PathKind::Direct);
        install_from(&b, &a, vault).unwrap();
        let nb = start(&net, &b);
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        assert!(na.manager().sessions_started() > 0);
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test]
    async fn leave_between_hello_checks_and_slot_refuses_the_hello() {
        hello_in_flight_while_the_vault_is_left(false).await;
    }

    #[tokio::test]
    async fn leave_between_relayed_hello_checks_and_mark_leaves_no_mark() {
        hello_in_flight_while_the_vault_is_left(true).await;
    }

    #[tokio::test]
    async fn leave_leaves_the_topic_and_does_not_join_it_again() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let topic = topic_of(&a, vault);
        let transport = net.transport(a.peer_id());
        let na = start(&net, &a);
        wait_until("the node joins the topic", || transport.has_topic(topic)).await;

        na.leave(vault).await.unwrap();

        assert!(!transport.has_topic(topic));
        na.sync_now();
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!transport.has_topic(topic), "a scan does not join it again");
        na.shutdown().await;
    }

    // --- final review fixes ---

    fn is_member(core: &Core, vault: VaultId, peer: PeerId) -> bool {
        core.vault()
            .members(vault)
            .unwrap()
            .iter()
            .any(|m| m.peer == peer)
    }

    /// The `request` of the next `JoinConfirm` in `events`.
    async fn next_confirm(
        events: &mut tokio::sync::broadcast::Receiver<CoreEvent>,
    ) -> JoinRequestId {
        bounded("JoinConfirm", async {
            loop {
                match events.recv().await {
                    Ok(CoreEvent::JoinConfirm { request, .. }) => return request,
                    Ok(_) => {}
                    Err(e) => panic!("core events: {e}"),
                }
            }
        })
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_member_reaches_open_sessions_and_the_scheduler() {
        let [da, db, dc] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (c, _, _) = core_in(dc.path());
        c.setup(PAIRED_PASSWORD).unwrap();
        let (pa, pb, pc) = (a.peer_id(), b.peer_id(), c.peer_id());
        // Fixed dial directions, so neither a simultaneous dial nor an early dial to a C that
        // holds no vault yet ends in a refusal: A dials B, and C dials A and B once it holds the
        // vault. (B waits 5 minutes before it dials A; A and B wait 5 minutes before they dial
        // C.)
        for (core, peer) in [(&b, pa), (&a, pc), (&b, pc)] {
            core.store()
                .tx(|tx| Store::set_peer_backoff(tx, vault, peer, 0, TEST_NOW_MS + 300_000))
                .unwrap();
        }
        let net = MemNetwork::new();
        let (na, nb, nc) = (start(&net, &a), start(&net, &b), start(&net, &c));
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        // Regular traffic on the A–B session: A writes every 4 minutes, so the session never
        // idles 5 minutes and no re-check runs on it.
        let writer = {
            let a = a.clone();
            tokio::spawn(async move {
                let mut tick = 0u32;
                loop {
                    tokio::time::sleep(Duration::from_secs(240)).await;
                    a.entry()
                        .save(vault, &login(&format!("tick {tick}")))
                        .unwrap();
                    tick += 1;
                }
            })
        };
        tokio::time::sleep(Duration::from_secs(250)).await;
        assert_eq!(
            mark(&b, vault, pa),
            mark(&a, vault, pa),
            "the first tick crossed"
        );

        // A admits C through the join API.
        let t0 = Instant::now();
        let mut a_events = a.events();
        let ticket = na.invite().create(vault).unwrap();
        let join = bounded("accept", nc.invite().accept(&ticket.code))
            .await
            .unwrap();
        let request = next_confirm(&mut a_events).await;
        na.invite().confirm(request, true);
        // The open A–B session tells B at once, before C has even read A's answer.
        settle_until("B lists C", || is_member(&b, vault, pc)).await;
        assert_eq!(bounded("finish", join.finish()).await.unwrap(), vault);
        let from_c = c.entry().save(vault, &login("from c")).unwrap();
        wait_until("C's entry reaches B", || has(&b, vault, from_c)).await;
        assert!(
            Instant::now() - t0 < Duration::from_secs(30),
            "{:?}",
            Instant::now() - t0
        );
        // B took C's dial.
        assert!(
            nb.manager().open_sessions().contains(&(vault, pc, false)),
            "{:?}",
            nb.manager().open_sessions()
        );
        for node in [&na, &nb, &nc] {
            in_sync(node, vault).await;
        }

        // Twenty minutes more of A's ticks: every session stays, and nothing fails.
        let sessions = [&na, &nb, &nc].map(|n| n.manager().open_sessions());
        tokio::time::sleep(Duration::from_secs(1_200)).await;
        writer.abort();
        assert_eq!(
            [&na, &nb, &nc].map(|n| n.manager().open_sessions()),
            sessions
        );
        assert_eq!(sessions.map(|s| s.len()), [2, 2, 2], "one session per pair");
        for node in [&na, &nb, &nc] {
            assert_eq!(
                node.manager().verdicts(),
                [],
                "no session ended and no dial failed"
            );
            assert_eq!(node.manager().sessions_started(), 2);
            assert_eq!(node.sync_status(vault), SyncStatus::InSync);
        }
        for (core, peers) in [(&a, [pb, pc]), (&b, [pa, pc]), (&c, [pa, pb])] {
            for peer in peers {
                assert_eq!(backoff_of(core, vault, peer), 0);
                assert_eq!(mark(core, vault, pa), mark(&a, vault, pa), "every tick");
                assert!(has(core, vault, from_c));
            }
        }
        na.shutdown().await;
        nb.shutdown().await;
        nc.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn sync_now_dials_at_once_and_keeps_the_backoff_base() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        // A's retry state for B: base 64 s, next attempt in 5 minutes.
        a.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, pb, 64_000, TEST_NOW_MS + 300_000))
            .unwrap();
        let net = MemNetwork::new();
        // B's endpoint, driven by hand; the link is down.
        let tb = net.transport(pb);
        net.set_reachable(pa, pb, false);
        let na = start(&net, &a);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(na.manager().dial_log().is_empty(), "not due yet");
        // Unreachable: `sync_now` dials at once, and the failure doubles the kept base.
        let t = Instant::now();
        na.sync_now();
        assert_eq!(dials(&na, 1).await[0].2, t, "dialed at once");
        settle_until("the failure is stored", || {
            backoff_of(&a, vault, pb) != 64_000
        })
        .await;
        assert_eq!(backoff_of(&a, vault, pb), 128_000, "the base was kept");
        // Healed: the next attempt is a minute or more away; `sync_now` dials at once.
        net.set_reachable(pa, pb, true);
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(na.manager().dial_log().len(), 1);
        let t = Instant::now();
        na.sync_now();
        let (from, _stream) = bounded("A dials B", tb.accept()).await.unwrap();
        assert_eq!(from, pa);
        assert_eq!(Instant::now(), t, "dialed at once");
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn oversize_first_frame_is_refused_without_its_body() {
        let [da, db] = dirs();
        let (a, _b, _vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let mut stream = net
            .transport(PeerId([0x77; 32]))
            .connect(a.peer_id(), None, PathPolicy::DirectOnly)
            .await
            .unwrap();
        // A length prefix one byte above 4 KiB, and no body.
        let prefix = (FIRST_FRAME_LIMIT as u32 + 1).to_le_bytes();
        stream.write_all(&prefix).await.unwrap();
        stream.flush().await.unwrap();
        let t0 = Instant::now();
        let mut bytes = Vec::new();
        let _ = bounded("the node closes the stream", stream.read_to_end(&mut bytes)).await;
        assert!(bytes.is_empty(), "no answer");
        assert_eq!(
            Instant::now(),
            t0,
            "closed at once, not after a wait for the body"
        );
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn streams_above_the_handshake_cap_are_dropped() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let topic = topic_of(&a, vault);
        // 64 strangers, one silent stream each (one peer holds at most 4): 64 streams wait for
        // their first frame.
        let strangers: Vec<PeerId> = (0..=HANDSHAKE_LIMIT as u8)
            .map(|n| PeerId([0x80 + n; 32]))
            .collect();
        let mut silent = Vec::new();
        for stranger in &strangers[..HANDSHAKE_LIMIT] {
            silent.push(
                net.transport(*stranger)
                    .connect(a.peer_id(), None, PathPolicy::DirectOnly)
                    .await
                    .unwrap(),
            );
        }
        settle_until("64 streams wait for a first frame", || {
            na.manager().handshakes_in_flight() == HANDSHAKE_LIMIT
        })
        .await;
        // The 65th, from a 65th peer, is dropped at once: its Hello gets nothing, not even the
        // refusal.
        let last = strangers[HANDSHAKE_LIMIT];
        let t0 = Instant::now();
        let mut extra = net
            .transport(last)
            .connect(a.peer_id(), None, PathPolicy::DirectOnly)
            .await
            .unwrap();
        let _ = wire::write_msg(&mut extra, &hello(topic, "stranger")).await;
        let mut bytes = Vec::new();
        let _ = bounded("the node drops the stream", extra.read_to_end(&mut bytes)).await;
        assert!(bytes.is_empty(), "no answer");
        assert_eq!(Instant::now(), t0, "dropped at once");
        assert_eq!(na.manager().handshakes_in_flight(), HANDSHAKE_LIMIT);
        // Once the silent streams end, a Hello gets its answer again.
        drop(silent);
        settle_until("the handshakes end", || {
            na.manager().handshakes_in_flight() == 0
        })
        .await;
        let bytes = answer_to(
            &net,
            last,
            a.peer_id(),
            PathPolicy::DirectOnly,
            &hello(topic, "stranger"),
        )
        .await;
        assert_eq!(frames(&bytes), [refusal()]);
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn one_peer_holds_at_most_four_handshakes_and_a_silent_one_ends_after_10_s() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        // A does not dial B for 5 minutes: the A–B session comes from B's dial.
        a.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, pb, 0, TEST_NOW_MS + 300_000))
            .unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let topic = topic_of(&a, vault);
        let stranger = PeerId([0x77; 32]);
        let dialer = net.transport(stranger);
        let connect = || dialer.connect(pa, None, PathPolicy::DirectOnly);
        // The stranger opens 4 silent streams: all wait for their first frame.
        let t0 = Instant::now();
        let mut silent = Vec::new();
        for _ in 0..PEER_HANDSHAKE_LIMIT {
            silent.push(connect().await.unwrap());
        }
        settle_until("4 streams wait for a first frame", || {
            na.manager().handshakes_in_flight() == PEER_HANDSHAKE_LIMIT
        })
        .await;
        // Its 5th is dropped at once: its Hello gets nothing, not even the refusal.
        let mut fifth = connect().await.unwrap();
        let _ = wire::write_msg(&mut fifth, &hello(topic, "stranger")).await;
        let mut bytes = Vec::new();
        let _ = bounded("the node drops the stream", fifth.read_to_end(&mut bytes)).await;
        assert!(bytes.is_empty(), "no answer");
        assert_eq!(Instant::now(), t0, "dropped at once");
        assert_eq!(na.manager().handshakes_in_flight(), PEER_HANDSHAKE_LIMIT);
        // A member's stream is still taken while the stranger holds its 4, and syncs.
        let nb = start(&net, &b);
        in_sync(&na, vault).await;
        in_sync(&nb, vault).await;
        assert_eq!(na.manager().open_sessions(), [(vault, pb, false)]);
        let x = b.entry().save(vault, &login("from b")).unwrap();
        wait_until("B's entry reaches A", || has(&a, vault, x)).await;
        assert_eq!(na.manager().handshakes_in_flight(), PEER_HANDSHAKE_LIMIT);
        // A silent stream ends 10 s after it was opened, not after 30 s.
        let mut bytes = Vec::new();
        let _ = bounded(
            "the node closes a silent stream",
            silent[0].read_to_end(&mut bytes),
        )
        .await;
        assert!(bytes.is_empty(), "no answer");
        assert_eq!(Instant::now() - t0, Duration::from_secs(10));
        settle_until("the stranger's handshakes end", || {
            na.manager().handshakes_in_flight() == 0
        })
        .await;
        // Its slots are free again: a Hello of the stranger gets its answer.
        let bytes = answer_to(
            &net,
            stranger,
            pa,
            PathPolicy::DirectOnly,
            &hello(topic, "stranger"),
        )
        .await;
        assert_eq!(frames(&bytes), [refusal()]);
        drop(silent);
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_may_dial_more_vaults_at_once_than_the_per_peer_handshake_limit() {
        // More vaults than one stranger may hold handshakes for (N1).
        const SHARED: usize = 6;
        const { assert!(SHARED > PEER_HANDSHAKE_LIMIT) };
        let [da, db] = dirs();
        let (a, b, first) = paired_cores(da.path(), db.path());
        let mut vaults = vec![first];
        for n in 1..SHARED {
            let vault = a.vault().create(&format!("shared {n}")).unwrap();
            add_peer_member(&a, &b, vault);
            install_from(&a, &b, vault).unwrap();
            vaults.push(vault);
        }
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        // The scan of each node dials every shared vault at once, one stream per vault.
        for vault in &vaults {
            in_sync(&na, *vault).await;
            in_sync(&nb, *vault).await;
        }
        // No stream of a member was dropped: no failed dial, no backoff, no second round.
        for (node, core, other) in [(&na, &a, b.peer_id()), (&nb, &b, a.peer_id())] {
            assert_eq!(node.manager().open_sessions().len(), SHARED);
            let dropped = node
                .manager()
                .verdicts()
                .iter()
                .filter(|(_, _, verdict)| *verdict == Verdict::Unreachable)
                .count();
            assert_eq!(
                dropped, 0,
                "Unreachable verdicts: a dial of a member was dropped"
            );
            assert_eq!(
                node.manager().dial_log().len(),
                SHARED,
                "one dial per vault"
            );
            for vault in &vaults {
                assert_eq!(backoff_of(core, *vault, other), 0);
            }
        }
        na.shutdown().await;
        nb.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_member_holds_at_most_its_shared_vaults_plus_two_handshakes() {
        let [da, db, dc] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (c, _, _) = core_in(dc.path());
        c.setup(PAIRED_PASSWORD).unwrap();
        add_peer_member(&a, &c, vault);
        install_from(&a, &c, vault).unwrap();
        let (pa, pb, pc) = (a.peer_id(), b.peer_id(), c.peer_id());
        // A dials neither member for 5 minutes: B only opens silent streams, and C dials A once
        // it starts.
        for peer in [pb, pc] {
            a.store()
                .tx(|tx| Store::set_peer_backoff(tx, vault, peer, 0, TEST_NOW_MS + 300_000))
                .unwrap();
        }
        let from_c = c.entry().save(vault, &login("from c")).unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        let topic = topic_of(&a, vault);
        // A has read that B shares one vault: B may hold max(4, 1 + 2) handshakes.
        settle_until("A reads its views", || na.manager().shared_vaults(pb) == 1).await;
        let limit = peer_handshake_limit(1);
        assert_eq!(limit, PEER_HANDSHAKE_LIMIT);
        let dialer = net.transport(pb);
        let connect = || dialer.connect(pa, None, PathPolicy::DirectOnly);
        let mut silent = Vec::new();
        for _ in 0..limit {
            silent.push(connect().await.unwrap());
        }
        settle_until("the silent streams wait for a first frame", || {
            na.manager().handshakes_in_flight() == limit
        })
        .await;
        // One more is dropped at once: its Hello gets nothing, not even the refusal.
        let t0 = Instant::now();
        let mut extra = connect().await.unwrap();
        let _ = wire::write_msg(&mut extra, &hello(topic, "b")).await;
        let mut bytes = Vec::new();
        let _ = bounded("the node drops the stream", extra.read_to_end(&mut bytes)).await;
        assert!(bytes.is_empty(), "no answer");
        assert_eq!(Instant::now(), t0, "dropped at once");
        assert_eq!(na.manager().handshakes_in_flight(), limit);
        // The other member still syncs while B holds its slots.
        let nc = start(&net, &c);
        wait_until("C's entry reaches A", || has(&a, vault, from_c)).await;
        assert_eq!(na.manager().open_sessions(), [(vault, pc, false)]);
        assert_eq!(na.manager().handshakes_in_flight(), limit);
        // When a silent stream of B ends, its slot is free again.
        drop(silent.remove(0));
        settle_until("one handshake ends", || {
            na.manager().handshakes_in_flight() == limit - 1
        })
        .await;
        silent.push(connect().await.unwrap());
        settle_until("the freed slot is taken again", || {
            na.manager().handshakes_in_flight() == limit
        })
        .await;
        drop(silent);
        na.shutdown().await;
        nc.shutdown().await;
    }

    #[tokio::test]
    async fn leave_does_not_read_the_topic_keys_of_other_vaults() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        let other = a.vault().create("other").unwrap();
        let topic = topic_of(&a, vault);
        let net = MemNetwork::new();
        let transport = net.transport(a.peer_id());
        let na = start(&net, &a);
        wait_until("the node joins the topic", || transport.has_topic(topic)).await;
        // The key store cannot read the topic key of the other vault any more.
        match a.keystore() {
            KeyStore::Memory(ks) => ks.fail_reads_of(&topic_key_account(other)),
            #[allow(unreachable_patterns)]
            _ => panic!("test cores use the memory key store"),
        }

        na.leave(vault).await.unwrap();

        assert_eq!(a.store().vault_genesis(vault).unwrap(), None);
        assert!(!transport.has_topic(topic), "the transport left the topic");
        let listed: Vec<VaultId> = a.vault().list().unwrap().iter().map(|v| v.id).collect();
        assert_eq!(listed, [other]);
        na.shutdown().await;
    }

    #[tokio::test]
    async fn leave_of_a_vault_without_its_key_in_memory_still_leaves_its_topic() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        let topic = topic_of(&a, vault);
        let net = MemNetwork::new();
        let transport = net.transport(a.peer_id());
        let na = start(&net, &a);
        wait_until("the node joins the topic", || transport.has_topic(topic)).await;
        // As for a vault whose wrapped key did not unwrap at unlock.
        a.with_unlocked(|u| {
            u.remove_vault_key(vault);
            Ok(())
        })
        .unwrap();

        na.leave(vault).await.unwrap();

        assert_eq!(a.store().vault_genesis(vault).unwrap(), None);
        assert!(!transport.has_topic(topic), "the transport left the topic");
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn received_device_names_are_sanitized_before_they_are_stored() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let topic = topic_of(&a, vault);
        let name_of = |peer| peer_row(&a, vault, peer).and_then(|r| r.name);
        // A does not dial B for 5 minutes; B's endpoint is driven by hand.
        a.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, pb, 0, TEST_NOW_MS + 300_000))
            .unwrap();
        let net = MemNetwork::new();
        let tb = net.transport(pb);
        let na = start(&net, &a);
        // B dials A: a line break, an override and an isolate in its name.
        let mut stream = tb.connect(pa, None, PathPolicy::DirectOnly).await.unwrap();
        let name = "Phone\n\u{202E}Code: 123 456\u{2066}";
        wire::write_msg(&mut stream, &hello(topic, name))
            .await
            .unwrap();
        let reply = bounded("A answers", wire::read_msg(&mut stream))
            .await
            .unwrap();
        assert!(matches!(reply, Msg::Hello { vaults, .. } if vaults == [topic]));
        assert_eq!(name_of(pb).as_deref(), Some("PhoneCode: 123 456"));
        drop(stream);
        // A dials B (its retry after that session), and B answers with a hostile name.
        let (from, mut dialed) = bounded("A dials B", tb.accept()).await.unwrap();
        assert_eq!(from, pa);
        let first = bounded("A's Hello", wire::read_msg(&mut dialed))
            .await
            .unwrap();
        assert!(matches!(first, Msg::Hello { .. }));
        wire::write_msg(&mut dialed, &hello(topic, "\t\u{200F}Tablet\r\n"))
            .await
            .unwrap();
        wait_until("A stores the new name", || {
            name_of(pb).as_deref() == Some("Tablet")
        })
        .await;
        drop(dialed);
        na.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_member_is_dialed_at_once() {
        use crate::identity::DeviceIdentity;
        use crate::members::{MemberRecord, Role};
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let pa = a.peer_id();
        // A does not dial B for 5 minutes: no retry timer scans in between.
        a.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, b.peer_id(), 0, TEST_NOW_MS + 300_000))
            .unwrap();
        let net = MemNetwork::new();
        let na = start(&net, &a);
        // C's endpoint, driven by hand; it exists before C becomes a member.
        let c = DeviceIdentity::generate();
        let tc = net.transport(c.peer_id());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(na.manager().dial_log().is_empty());
        // C becomes a member through a member record, as from a session.
        let record = MemberRecord::sign(
            vault,
            c.peer_id(),
            c.enc_public(),
            Role::Full,
            a.peek_stamp().unwrap(),
            a.identity(),
        );
        let t = Instant::now();
        assert_eq!(a.ingest_members(vault, vec![record]).unwrap(), 1);
        let (from, mut stream) = bounded("A dials C", tc.accept()).await.unwrap();
        assert_eq!(from, pa);
        assert_eq!(Instant::now(), t, "dialed at once");
        let first = bounded("A's Hello", wire::read_msg(&mut stream))
            .await
            .unwrap();
        assert!(matches!(first, Msg::Hello { vaults, .. } if vaults == [topic_of(&a, vault)]));
        drop(stream);
        na.shutdown().await;
    }

    // --- a real transport (plan 1C Task 1a) ---

    #[tokio::test(start_paused = true)]
    async fn relay_only_mark_expires_after_five_minutes() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let net = MemNetwork::new();
        // Before the start, and never again: its `PathChanged` would lift the gate and hide the
        // expiry.
        net.set_path(pa, pb, PathKind::Relayed);
        let (na, nb) = (start(&net, &a), start(&net, &b));
        paused(&na, vault, &[pb]).await;
        paused(&nb, vault, &[pa]).await;
        // The `PeerSeen` of the second join lifts the gate once: let both settle.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let log = na.manager().dial_log();
        let before = log.len();
        // A's dials end with `RelayOnly` at once (the connect refuses DirectOnly over a relay):
        // the last dial is the time of the mark.
        let t0 = log.last().expect("A dialed B").2;
        let verdicts = na.manager().verdicts();
        assert_eq!(verdicts.len(), before, "every dial ended");
        assert_eq!(verdicts.last(), Some(&(vault, pb, Verdict::RelayOnly)));
        // No dial before the mark is 5 minutes old.
        tokio::time::sleep_until(t0 + RELAY_ONLY_RETRY - Duration::from_secs(1)).await;
        assert_eq!(na.manager().dial_log().len(), before);
        // At 5 minutes: exactly one dial. It ends `RelayOnly` again: still paused.
        let log = dials(&na, before + 1).await;
        assert_eq!(log[before], (vault, pb, t0 + RELAY_ONLY_RETRY));
        settle_until("the dial ends", || {
            na.manager().verdicts().len() == before + 1
        })
        .await;
        assert_eq!(
            na.manager().verdicts()[before],
            (vault, pb, Verdict::RelayOnly)
        );
        assert_eq!(paused_peers(&na.sync_status(vault)), Some(vec![pb]));
        // The next dial comes only 5 minutes after that one.
        tokio::time::sleep_until(t0 + 2 * RELAY_ONLY_RETRY - Duration::from_secs(1)).await;
        assert_eq!(na.manager().dial_log().len(), before + 1);
        let log = dials(&na, before + 2).await;
        assert_eq!(log[before + 1], (vault, pb, t0 + 2 * RELAY_ONLY_RETRY));
        assert_eq!(paused_peers(&na.sync_status(vault)), Some(vec![pb]));
        assert_eq!(paused_peers(&nb.sync_status(vault)), Some(vec![pa]));
        assert!(na.manager().open_sessions().is_empty());
        na.shutdown().await;
        nb.shutdown().await;
    }

    /// Review (Task 5 fix round 1): mDNS is not authenticated, so a LAN host can announce any
    /// number of fresh ids. A `PeerSeen` of a non-member costs no scan (no store read, no
    /// signature check); a member's `PeerSeen` still opens its relay-only gate and dials it.
    #[tokio::test(start_paused = true)]
    async fn peer_seen_scans_only_for_a_member_or_an_opened_gate() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let net = MemNetwork::new();
        net.set_path(pa, pb, PathKind::Relayed);
        let (na, nb) = (start(&net, &a), start(&net, &b));
        paused(&na, vault, &[pb]).await;
        // The `PeerSeen` of the second join lifts the gate once: let both settle.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let m = na.manager();
        let (scans, seen, dials) = (m.scans(), m.peer_seen_handled(), m.dial_log().len());

        // 100 fresh ids, with and without a topic of the vault: no scan, no dial.
        let topic = topic_of(&a, vault);
        for i in 0..100u32 {
            let mut id = [0xee; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let stranger = PeerId(id);
            net.announce(pa, stranger, (i % 2 == 0).then_some(topic));
        }
        settle_until("100 PeerSeen handled", || {
            m.peer_seen_handled() == seen + 100
        })
        .await;
        assert_eq!(m.scans(), scans, "no scan for a stranger");
        assert_eq!(m.dial_log().len(), dials);

        // The member B, marked relay-only: its gate opens and A dials it at once.
        net.announce(pa, pb, Some(topic));
        settle_until("A dials B", || m.dial_log().len() == dials + 1).await;
        assert!(m.scans() > scans);
        assert_eq!(m.dial_log()[dials].1, pb);
        na.shutdown().await;
        nb.shutdown().await;
    }

    /// A `MemTransport` whose `connect` to `stalled` waits until `released` holds `true`: a dial
    /// that stalls in `connect()`, as a QUIC dial to a stale address does.
    struct StallingTransport {
        inner: Arc<MemTransport>,
        stalled: PeerId,
        released: tokio::sync::watch::Receiver<bool>,
    }

    impl Transport for StallingTransport {
        fn local_peer_id(&self) -> PeerId {
            self.inner.local_peer_id()
        }

        fn addr_hints(&self) -> Vec<AddrHint> {
            self.inner.addr_hints()
        }

        async fn join_topic(&self, topic: Topic) -> TResult<()> {
            self.inner.join_topic(topic).await
        }

        async fn leave_topic(&self, topic: Topic) -> TResult<()> {
            self.inner.leave_topic(topic).await
        }

        async fn connect(
            &self,
            peer: PeerId,
            addr_hint: Option<AddrHint>,
            policy: PathPolicy,
        ) -> TResult<Box<dyn Stream>> {
            if peer == self.stalled {
                let mut released = self.released.clone();
                let _ = released.wait_for(|open| *open).await;
            }
            self.inner.connect(peer, addr_hint, policy).await
        }

        async fn accept(&self) -> TResult<(PeerId, Box<dyn Stream>)> {
            self.inner.accept().await
        }

        fn events(&self) -> impl futures::Stream<Item = TransportEvent> + Send + Unpin + 'static {
            self.inner.events()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn incoming_hello_wins_over_a_dial_still_in_connect() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (lo, hi) = if a.peer_id() < b.peer_id() {
            (a, b)
        } else {
            (b, a)
        };
        let (pl, ph) = (lo.peer_id(), hi.peer_id());
        let net = MemNetwork::new();
        // L's dial to H stalls in connect().
        let (release, released) = tokio::sync::watch::channel(false);
        let nl = Node::start(
            lo.clone(),
            Arc::new(StallingTransport {
                inner: net.transport(pl),
                stalled: ph,
                released,
            }),
        );
        settle_until("L dials H", || nl.manager().dial_log().len() == 1).await;
        // H dials L: L's own slot has no stream yet, so H's Hello wins and replaces it.
        let nh = start(&net, &hi);
        settle_until("L opens H's session", || {
            nl.manager().sessions_started() == 1
        })
        .await;
        wait_until("both in sync", || {
            nl.sync_status(vault) == SyncStatus::InSync
                && nh.sync_status(vault) == SyncStatus::InSync
        })
        .await;
        assert_eq!(nl.manager().open_sessions(), [(vault, ph, false)]);
        assert_eq!(nh.manager().open_sessions(), [(vault, pl, true)]);
        assert_eq!(nh.manager().dial_log().len(), 1, "H's first dial got in");
        // L's connect returns now: its dial went with its slot, so nothing changes.
        release.send_replace(true);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            (
                nl.manager().sessions_started(),
                nh.manager().sessions_started()
            ),
            (1, 1),
            "no second session"
        );
        assert_eq!(nl.manager().open_sessions(), [(vault, ph, false)]);
        assert_eq!(nh.manager().open_sessions(), [(vault, pl, true)]);
        assert_eq!(nl.manager().verdicts(), [], "no failure verdict");
        assert_eq!(nh.manager().verdicts(), []);
        assert_eq!(nl.manager().dial_log().len(), 1);
        nl.shutdown().await;
        nh.shutdown().await;

        // Control: a dial whose connect returned (its Hello is on the way) still wins over the
        // Hello of a higher id, which is closed without an answer.
        let [dc, dd] = dirs();
        let (c, d, vault) = paired_cores(dc.path(), dd.path());
        let (lo, hi) = if c.peer_id() < d.peer_id() {
            (c, d)
        } else {
            (d, c)
        };
        let (pl, ph) = (lo.peer_id(), hi.peer_id());
        let topic = topic_of(&hi, vault);
        let net = MemNetwork::new();
        // H's endpoint, driven by hand: it takes L's dial and never answers it.
        let th = net.transport(ph);
        let nl = start(&net, &lo);
        let (from, mut dialed) = bounded("L dials H", th.accept()).await.unwrap();
        assert_eq!(from, pl);
        let first = bounded("L's Hello", wire::read_msg(&mut dialed))
            .await
            .unwrap();
        assert!(matches!(first, Msg::Hello { .. }));
        let bytes = answer_to(
            &net,
            ph,
            pl,
            PathPolicy::DirectOnly,
            &hello(topic, "test device"),
        )
        .await;
        assert!(bytes.is_empty(), "closed without an answer");
        assert_eq!(nl.manager().sessions_started(), 0);
        drop(dialed);
        nl.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_relay_refusal_by_the_responder_arms_the_retry_timer() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let (pa, pb) = (a.peer_id(), b.peer_id());
        let topic = topic_of(&a, vault);
        let net = MemNetwork::new();
        // B's endpoint, driven by hand: no trigger reaches A from it. The path is relayed before
        // A starts, so A hears no `PathChanged`.
        let tb = net.transport(pb);
        net.set_path(pa, pb, PathKind::Relayed);
        // A's dial to B stalls in connect(): while it runs, B has a slot on A and no timer.
        let (release, released) = tokio::sync::watch::channel(false);
        let na = Node::start(
            a.clone(),
            Arc::new(StallingTransport {
                inner: net.transport(pa),
                stalled: pb,
                released,
            }),
        );
        settle_until("A dials B", || na.manager().dial_log().len() == 1).await;
        // B dials A over the relay; A (direct only) refuses it, drops its own dial and marks B.
        let t0 = Instant::now();
        let bytes = answer_to(
            &net,
            pb,
            pa,
            PathPolicy::AllowRelay,
            &hello(topic, "test device"),
        )
        .await;
        assert_eq!(frames(&bytes), [refusal()]);
        assert_eq!(Instant::now(), t0, "the mark is set at t0");
        assert_eq!(paused_peers(&na.sync_status(vault)), Some(vec![pb]));
        assert_eq!(
            na.manager().verdicts(),
            [],
            "the only mark is the refusal's"
        );
        // With no other trigger, A dials B again when the mark is 5 minutes old. That dial
        // stalls in connect() too.
        tokio::time::sleep_until(t0 + RELAY_ONLY_RETRY - Duration::from_secs(1)).await;
        assert_eq!(na.manager().dial_log().len(), 1);
        let log = dials_of(&na, 2).await;
        assert_eq!(log[1], (vault, pb, t0 + RELAY_ONLY_RETRY));
        // B dials over the relay again while that dial runs: the refusal marks B again, and the
        // status (`Paused`) does not change, so no `SyncStatus` event wakes the scheduler.
        let t1 = Instant::now();
        let bytes = answer_to(
            &net,
            pb,
            pa,
            PathPolicy::AllowRelay,
            &hello(topic, "test device"),
        )
        .await;
        assert_eq!(frames(&bytes), [refusal()]);
        assert_eq!(Instant::now(), t1, "the mark is set at t1");
        assert_eq!(paused_peers(&na.sync_status(vault)), Some(vec![pb]));
        assert_eq!(na.manager().verdicts(), [], "the refusal dropped the dial");
        // Later connects return at once (`RelayOnly`, DirectOnly over a relay).
        release.send_replace(true);
        tokio::time::sleep_until(t1 + RELAY_ONLY_RETRY - Duration::from_secs(1)).await;
        assert_eq!(na.manager().dial_log().len(), 2);
        let log = dials_of(&na, 3).await;
        assert_eq!(log[2], (vault, pb, t1 + RELAY_ONLY_RETRY));
        settle_until("the dial ends", || na.manager().verdicts().len() == 1).await;
        assert_eq!(na.manager().verdicts(), [(vault, pb, Verdict::RelayOnly)]);
        assert_eq!(paused_peers(&na.sync_status(vault)), Some(vec![pb]));
        drop(tb);
        na.shutdown().await;
    }

    /// `dials` for a node on any transport.
    async fn dials_of<T: Transport>(node: &Node<T>, n: usize) -> Vec<(VaultId, PeerId, Instant)> {
        tokio::time::timeout(Duration::from_secs(600), node.manager().wait_dials(n))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for dial {n}"))
    }

    /// How many key store reads `core` made so far.
    fn keystore_reads(core: &Core) -> usize {
        match core.keystore() {
            KeyStore::Memory(ks) => ks.reads(),
            #[allow(unreachable_patterns)]
            _ => panic!("test cores use the memory key store"),
        }
    }

    /// Sends `from`'s `Hello` for `topic` to `to` by hand; returns the answer and the stream,
    /// which stays open.
    async fn hello_answer(
        net: &MemNetwork,
        from: PeerId,
        to: PeerId,
        topic: Topic,
    ) -> (Msg, Box<dyn Stream>) {
        let mut stream = net
            .transport(from)
            .connect(to, None, PathPolicy::DirectOnly)
            .await
            .expect("the dial opens a stream");
        wire::write_msg(&mut stream, &hello(topic, "member"))
            .await
            .unwrap();
        let reply = bounded("the answer", wire::read_msg(&mut stream))
            .await
            .unwrap();
        (reply, stream)
    }

    #[tokio::test]
    async fn stranger_hello_with_unknown_topic_does_not_read_the_keystore() {
        let [da, db] = dirs();
        let (a, b, vault) = paired_cores(da.path(), db.path());
        // The node has the higher id: a dial of its own never closes the member's Hello.
        let (node, member) = if a.peer_id() > b.peer_id() {
            (a, b)
        } else {
            (b, a)
        };
        let (pn, pm) = (node.peer_id(), member.peer_id());
        // The node does not dial the member for 5 minutes.
        node.store()
            .tx(|tx| Store::set_peer_backoff(tx, vault, pm, 0, TEST_NOW_MS + 300_000))
            .unwrap();
        let topic = topic_of(&node, vault);
        let net = MemNetwork::new();
        let transport = net.transport(pn);
        let nn = start(&net, &node);
        wait_until("the node has read its topics", || {
            transport.has_topic(topic)
        })
        .await;
        let before = keystore_reads(&node);
        let stranger = PeerId([0x77; 32]);
        for n in 0..10 {
            let mut random = [0u8; 32];
            OsRng.fill_bytes(&mut random);
            let bytes = answer_to(
                &net,
                stranger,
                pn,
                PathPolicy::DirectOnly,
                &hello(Topic(random), "stranger"),
            )
            .await;
            assert_eq!(frames(&bytes), [refusal()], "Hello {n}");
        }
        assert_eq!(
            keystore_reads(&node),
            before,
            "an unknown topic reads no key store item"
        );
        // The member's Hello with the vault's topic opens a session.
        let (reply, first) = hello_answer(&net, pm, pn, topic).await;
        assert!(matches!(reply, Msg::Hello { vaults, .. } if vaults == [topic]));
        assert_eq!(nn.manager().sessions_started(), 1);
        // A vault the node creates after its start: `VaultsChanged` brings its topic.
        let second = node.vault().create("second").unwrap();
        let topic2 = topic_of(&node, second);
        wait_until("the node has read the new topic", || {
            transport.has_topic(topic2)
        })
        .await;
        add_peer_member(&node, &member, second);
        install_from(&node, &member, second).unwrap();
        let (reply, other) = hello_answer(&net, pm, pn, topic2).await;
        assert!(matches!(reply, Msg::Hello { vaults, .. } if vaults == [topic2]));
        assert_eq!(nn.manager().sessions_started(), 2);
        drop((first, other));
        nn.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_topic_read_is_read_again_by_the_next_scan() {
        let [da, db] = dirs();
        let (a, _b, vault) = paired_cores(da.path(), db.path());
        let topic = topic_of(&a, vault);
        let keystore = match a.keystore() {
            KeyStore::Memory(ks) => ks.clone(),
            #[allow(unreachable_patterns)]
            _ => panic!("test cores use the memory key store"),
        };
        keystore.fail_reads_of(&topic_key_account(vault));
        let net = MemNetwork::new();
        let transport = net.transport(a.peer_id());
        let na = start(&net, &a);
        // The read at start fails: no topic, nothing joined.
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!transport.has_topic(topic));
        // The key store reads again. The next scan (here from `sync_now`) reads the topics,
        // with no `VaultsChanged`.
        keystore.heal_reads();
        na.sync_now();
        wait_until("the node joins the topic", || transport.has_topic(topic)).await;
        na.shutdown().await;
    }
}
