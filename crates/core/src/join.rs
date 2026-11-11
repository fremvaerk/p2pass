//! Joining a vault (§6 Join, ADR 0007): the joiner (`accept`, `JoinSession`) and the inviter
//! (`handle_join_request`).
//!
//! A join has its own stream; its first frame is the `JoinRequest` (SQ6). Both sides derive the
//! short authentication string (`sas`) from the invite secret and 32 bytes of the exporter of
//! that stream (`ekm`), so a device that photographed the invite has another code on its
//! screen than the one the inviter shows for it.
//!
//! The inviter, one task per request in the accept loop of the sync manager. The invite moves
//! `Pending → Claimed → Admitted → Completed` (ADR 0007):
//! 1. Claim (`Invites::claim`): the invite of the vault leaves the table, so it is single use;
//!    it is dropped (burned, its secret zeroized) as soon as the code is derived. No invite, a
//!    passed deadline, a locked core (the table alone is not trusted: its lock burn runs in a
//!    task) or a wrong proof (`crypto::verify_hmac256`, constant time) → reject. A relayed
//!    stream is not refused here, whatever the vault's relay toggle says (§4.8 step 3).
//! 2. `CoreEvent::JoinConfirm` with the vault, the joiner's peer id, the code and `relayed`
//!    (the path of the stream now); wait at most 2 minutes for `InviteApi::confirm`, racing the
//!    lock watch and the end of the stream (a lock since the claim wins over an answer that is
//!    ready at the same time). "No", the timeout, a lock or the end → `CoreEvent::JoinConfirmClosed` and reject.
//!    A dialog that opened direct (`relayed == false`) consents to a direct join only: the
//!    handler reads the path every `PATH_POLL` during the dialog, and a relayed path ends the
//!    join as a "no" does. A dialog that opened relayed stays relayed.
//! 3. "Allow" → inside `with_unlocked`: seal `vault_key || topic_key` to the joiner's `enc_key`
//!    first (`crypto::seal_to` refuses a small-order or all-zero key → reject, nothing
//!    stored), then one transaction: the member record of the joiner and its device name
//!    (`peers.name`), and for a relayed dialog "Allow relayed sync" of the vault (the allow is
//!    the relay consent of this side, §4.8 step 4). For a direct dialog the transaction reads
//!    the path once more, right before the member record, and on a relayed path stores
//!    nothing. An "allow" that stores nothing (for any cause) → `CoreEvent::JoinConfirmClosed`
//!    and reject. Admitted: the membership stands from the commit on (§6 step 6), and
//!    `Core::members_changed` announces it: the open sync sessions of the vault send `Members`
//!    to the other members, and the scheduler dials the joiner.
//! 4. `JoinAccepted` (at most 30 s), then at most 30 s for `JoinAck` → completed. Else
//!    `CoreEvent::JoinAdmittedNoAck`. A lock no longer stops the join here: the key is sealed
//!    and the record committed, and sending them is what the membership needs. (Accepted
//!    residual, §4.8 step 3: a direct dialog's path can change to a relay after the commit,
//!    while these are written; the bytes are end-to-end encrypted, and the user allowed the
//!    join.)
//!
//! No oracle: every reject is the same frame (`JoinRejected`) and then the end of the stream,
//! and the joiner reports each one as `Error::JoinRejected`.
//!
//! The joiner: `accept` connects under a path policy, sends the request and derives the code.
//! `InviteApi::accept` connects direct only (a vault that is not on this device yet has the
//! default policy, §3.1); if only a relayed path exists, the connect fails before any request
//! went out, and that one failure is `Error::RelayConsentRequired` (§4.8 step 1). After the
//! user's consent, `InviteApi::accept_relayed` connects with `AllowRelay` (step 2).
//! `JoinSession::finish` waits at most 2 minutes 30 seconds for the answer, checks all of it
//! (`check_offer`; `install_vault` stores member records as given), commits through
//! `Core::install_vault` (with "Allow relayed sync" on after `accept_relayed`), sends
//! `JoinAck`, and sends `VaultsChanged`, on which the scheduler joins the topic and dials the
//! members.
//!
//! No join message is logged or formatted: a `JoinRequest` holds the proof and a key. No error
//! names what a peer sent.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_bytes::{ByteArray, ByteBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::core::{Core, CoreEvent, JoinRequestId, LockState, Sas};
use crate::crypto::{self, TopicKey, VaultKey};
use crate::entry::open_current;
use crate::ingest::usable;
use crate::invite::{Invite, Invites};
use crate::members::{MemberRecord, Role, self_signed_count, valid_members};
use crate::model::Kind;
use crate::record::Record;
use crate::store::Store;
use crate::sync::manager::{NETWORK_WAIT, answer_and_close, hello_name};
use crate::transport::{
    AddrHint, PathKind, PathPolicy, Stream, Transport, TransportError, classify,
};
use crate::wire::{self, Msg};
use crate::{EntryId, Error, PeerId, Result, VaultId};

/// The exporter label of `ekm` and the HKDF info of the code (§6, SQ10).
const SAS_LABEL: &str = "p2pass/sas/v1";
/// How long the confirm dialog of the inviter waits for an answer (§6 step 3).
const CONFIRM_WAIT: Duration = Duration::from_secs(120);
/// How long the joiner waits for the answer: the dialog, then one network wait.
const ANSWER_WAIT: Duration = Duration::from_secs(150);
/// How often the inviter reads the path of the stream while a dialog without the relay line
/// is open (§4.8 step 3).
const PATH_POLL: Duration = Duration::from_millis(250);

/// `inviter_id || joiner_id`: the message of the proof and the salt of the code.
fn ids(inviter: PeerId, joiner: PeerId) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&inviter.0);
    out[32..].copy_from_slice(&joiner.0);
    out
}

/// The proof that the joiner holds the invite (§6 step 2):
/// `HMAC-SHA256(secret, inviter_id || joiner_id)`.
pub fn proof(secret: &[u8; 32], inviter: PeerId, joiner: PeerId) -> [u8; 32] {
    crypto::hmac256(secret, &ids(inviter, joiner))
}

/// The code both screens show (§6 step 3): `HKDF-SHA256(salt = inviter_id || joiner_id,
/// ikm = secret || ekm, info = "p2pass/sas/v1")`, its first 8 bytes big-endian, mod 10^6.
pub fn sas(secret: &[u8; 32], ekm: &[u8; 32], inviter: PeerId, joiner: PeerId) -> Sas {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(secret);
    ikm[32..].copy_from_slice(ekm);
    // HKDF-Expand output is prefix-stable: the first 8 of 32 bytes are the 8-byte output.
    let okm = Zeroizing::new(crypto::hkdf32(
        Some(&ids(inviter, joiner)),
        &*ikm,
        SAS_LABEL.as_bytes(),
    ));
    let mut head = [0u8; 8];
    head.copy_from_slice(&okm[..8]);
    Sas((u64::from_be_bytes(head) % 1_000_000) as u32)
}

/// 32 bytes of the exporter of `stream` for `vault` (§6, SQ10): the two ends of one stream get
/// the same bytes, two streams get different ones.
fn ekm(stream: &dyn Stream, vault: VaultId) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    stream.export_keying_material(SAS_LABEL, &vault.0, &mut *out)?;
    Ok(out)
}

// --- the inviter ---

/// A `JoinRequest` as the accept loop read it. No `Debug`: it holds the proof.
pub(crate) struct Request {
    pub(crate) vault: VaultId,
    pub(crate) proof: [u8; 32],
    pub(crate) enc_key: [u8; 32],
    /// The joiner's name, made safe to show and store (`manager::peer_device_name`).
    pub(crate) device_name: String,
}

/// The open confirm dialogs of a node: the vault and the answer channel of each. The mutex is a
/// leaf.
#[derive(Default)]
pub(crate) struct Confirms {
    last: AtomicU64,
    open: Mutex<HashMap<JoinRequestId, (VaultId, oneshot::Sender<bool>)>>,
}

impl Confirms {
    fn open(&self) -> MutexGuard<'_, HashMap<JoinRequestId, (VaultId, oneshot::Sender<bool>)>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a dialog for a join to `vault`. It closes when the returned `Dialog` drops, also
    /// when the task that holds it is aborted, and when `close_vault` runs for `vault`.
    fn begin(&self, vault: VaultId) -> (Dialog<'_>, oneshot::Receiver<bool>) {
        let request = JoinRequestId(self.last.fetch_add(1, Ordering::Relaxed) + 1);
        let (tx, rx) = oneshot::channel();
        self.open().insert(request, (vault, tx));
        (
            Dialog {
                confirms: self,
                request,
            },
            rx,
        )
    }

    /// The answer to `request` (`InviteApi::confirm`). A closed or unknown dialog takes none.
    pub(crate) fn answer(&self, request: JoinRequestId, allow: bool) {
        let waiting = self.open().remove(&request);
        if let Some((_, tx)) = waiting {
            let _ = tx.send(allow);
        }
    }

    /// Closes every dialog of `vault` (Leave): a waiting handler reads no answer, emits
    /// `JoinConfirmClosed` and rejects the join, and a later answer finds no dialog.
    pub(crate) fn close_vault(&self, vault: VaultId) {
        self.open().retain(|_, (v, _)| *v != vault);
    }
}

/// One open dialog; dropping it closes it.
struct Dialog<'a> {
    confirms: &'a Confirms,
    request: JoinRequestId,
}

impl Drop for Dialog<'_> {
    fn drop(&mut self) {
        self.confirms.open().remove(&self.request);
    }
}

/// What the dialog of a claimed invite shows. The invite itself is gone: `claim` drops (burns)
/// it once the code is derived, so its secret is not in memory during the dialog.
struct Claim {
    sas: Sas,
    vault_name: String,
}

/// What `JoinAccepted` carries.
struct Offer {
    /// The valid member records, the new one of the joiner among them.
    chain: Vec<MemberRecord>,
    /// The current `VaultMeta` record.
    meta: Record,
    /// `vault_key || topic_key` sealed to the joiner's `enc_key`.
    sealed: Vec<u8>,
}

/// Answers one `JoinRequest` from `peer` (the id the transport authenticated) on `stream`
/// (§6 steps 3–6; see the module doc). Every network wait is bounded, and no lock is held
/// across an `.await`.
pub(crate) async fn handle_join_request(
    core: &Core,
    invites: &Invites,
    confirms: &Confirms,
    peer: PeerId,
    mut stream: Box<dyn Stream>,
    req: Request,
) {
    // Subscribed before `claim` reads the lock state: a lock after that read is a change here.
    let mut lock_rx = core.lock_watch();
    let Some(claim) = claim(core, invites, peer, stream.as_ref(), &req) else {
        return reject(&mut stream).await;
    };
    let (dialog, answer) = confirms.begin(req.vault);
    let request = dialog.request;
    // §4.8 step 3: the path when the dialog opens decides what "allow" consents to. A relayed
    // dialog stays relayed (a later direct path changes nothing). iroh reports `Relayed` also
    // while no path is selected and while the peer has a relayed connection, so the snapshot
    // errs to "relayed": it asks for more consent, never less.
    let relayed = stream.path() == PathKind::Relayed;
    core.broadcast(CoreEvent::JoinConfirm {
        request,
        vault: req.vault,
        peer,
        device_name: req.device_name.clone(),
        vault_name: claim.vault_name.clone(),
        sas: claim.sas,
        relayed,
    });
    let answer = tokio::time::timeout(CONFIRM_WAIT, answer);
    tokio::pin!(answer);
    let mut probe = [0u8; 1];
    let allowed = loop {
        tokio::select! {
            // A lock since the claim wins over an answer that is ready at the same time, also
            // after a new unlock: the dialog belongs to the session that the lock ended.
            biased;
            _ = lock_rx.changed() => break false,
            // The joiner sends nothing before the answer: a byte, the end of the stream or an
            // error ends the join. (`read` is cancel safe: no byte is lost when another arm
            // wins.)
            _ = stream.read(&mut probe) => break false,
            answer = &mut answer => break matches!(answer, Ok(Ok(true))),
            // A dialog without the relay line consents to a direct join only: a relayed path
            // ends it like a "no".
            () = tokio::time::sleep(PATH_POLL), if !relayed => {
                if stream.path() == PathKind::Relayed {
                    break false;
                }
            }
        }
    };
    drop(dialog);
    // After "allow", `admit` reads the path once more, inside its commit. An "allow" that
    // commits nothing closes the dialog as a "no" does.
    let offer = if allowed {
        admit(core, peer, &req, stream.as_ref(), relayed)
    } else {
        None
    };
    let Some(offer) = offer else {
        core.broadcast(CoreEvent::JoinConfirmClosed { request });
        return reject(&mut stream).await;
    };
    // Admitted.
    let Claim { vault_name, .. } = claim;
    if !send_offer(&mut stream, &offer).await {
        core.broadcast(CoreEvent::JoinAdmittedNoAck {
            device_name: req.device_name,
            vault_name,
        });
    }
}

/// The one answer to a refused join, whatever the cause (no oracle): `JoinRejected`, then the
/// end of the stream.
async fn reject(stream: &mut Box<dyn Stream>) {
    answer_and_close(stream, &Msg::JoinRejected).await;
}

/// §6 step 3 up to the dialog: claims the invite of the vault, checks the lock state and the
/// proof, derives the code and reads the vault name. The claimed invite is burned here in every
/// case (it left the table, and it drops); `None` → reject. The vault's relay toggle does not
/// gate a join stream: a relayed join needs the dialog with the relay line (§4.8 step 3).
fn claim(
    core: &Core,
    invites: &Invites,
    peer: PeerId,
    stream: &dyn Stream,
    req: &Request,
) -> Option<Claim> {
    let invite = invites.claim(req.vault, Instant::now())?;
    let me = core.peer_id();
    if core.lock_state() != LockState::Unlocked || peer == me {
        return None;
    }
    if !crypto::verify_hmac256(invite.secret(), &ids(me, peer), &req.proof) {
        return None;
    }
    let ekm = ekm(stream, req.vault).ok()?;
    let sas = sas(invite.secret(), &ekm, me, peer);
    let vault_name = core
        .vault()
        .list()
        .ok()?
        .into_iter()
        .find(|v| v.id == req.vault)?
        .name;
    drop(invite);
    Some(Claim { sas, vault_name })
}

/// §6 step 4: seals the keys to the joiner, then commits its member record and device name in
/// one transaction, and announces the commit (`Core::members_changed`). `None` if nothing was
/// committed (locked, a weak `enc_key`, a leave deleted the vault, the path of a direct dialog
/// moved to a relay, a store error).
///
/// `relayed`: the dialog that the user allowed had the relay line (§4.8 steps 3–4). Then the
/// same transaction turns on "Allow relayed sync" for the vault. Else the allow was for a
/// direct join only, and the transaction reads `stream`'s path right before the member record:
/// on a relayed path it stores nothing.
///
/// `with_unlocked` returns `Locked` also for a lock that comes after the commit. The member
/// record is stored then and the membership stands, so the offer that the closure left is
/// sent all the same.
fn admit(
    core: &Core,
    peer: PeerId,
    req: &Request,
    stream: &dyn Stream,
    relayed: bool,
) -> Option<Offer> {
    let vault = req.vault;
    let mut offer = None;
    let _ = core.with_unlocked(|u| {
        let (genesis, mut records, history) = {
            let store = core.store();
            (
                store.vault_genesis(vault)?.ok_or(Error::NotFound)?,
                store.members(vault)?.0,
                store.records_for_entry(vault, EntryId::VAULT_META)?,
            )
        };
        // No store lock while a key lock is held (the lock order of `Unlocked`).
        let (meta, sealed) = {
            let keys = u.vault_keys();
            let vk = keys.get(&vault).ok_or(Error::NotFound)?;
            let meta = open_current(&history, vk)
                .filter(|(_, e)| e.kind() == Kind::VaultMeta)
                .map(|(r, _)| r.clone())
                .ok_or(Error::NotFound)?;
            let tk = crypto::topic_key(vk);
            let mut material = Zeroizing::new([0u8; 64]);
            material[..32].copy_from_slice(vk.as_bytes());
            material[32..].copy_from_slice(tk.as_bytes());
            (meta, crypto::seal_to(&req.enc_key, &*material)?)
        };
        let (record, inserted) = core.commit_writes(u, |tx| {
            // The reads above are over: a leave that deleted the vault since (it holds the same
            // store mutex while it deletes) leaves nothing to join. Nothing is stored then.
            if !Store::has_vault(tx, vault)? {
                return Err(Error::NotFound);
            }
            let hlc = core.stamp(tx)?;
            let record =
                MemberRecord::sign(vault, peer, req.enc_key, Role::Full, hlc, core.identity());
            // The last read of the path of a direct dialog, under the store mutex and before
            // the first write (the transport never takes the store mutex). The residual: a
            // change during the write of `JoinAccepted` after the commit.
            if !relayed && stream.path() == PathKind::Relayed {
                return Err(Error::JoinRejected);
            }
            let inserted = Store::insert_member(tx, &record)?;
            let now = core.now_ms();
            Store::upsert_peer_seen(tx, vault, peer, Some(&req.device_name), None, now)?;
            if relayed {
                Store::set_allow_relay(tx, vault, true)?;
            }
            Ok(((record, inserted), Vec::new()))
        })?;
        // Committed: the open sync sessions of the vault send `Members` (so the other members
        // take the joiner's records and its `Hello`), and the UI and the scheduler get
        // `VaultsChanged`. Also on a re-join: its device name may be new.
        core.members_changed(vault);
        // A re-join: the stored record of (peer, this device) stays, this one was ignored.
        if inserted {
            records.push(record);
        }
        let chain = valid_members(vault, &genesis, &records)
            .into_iter()
            .cloned()
            .collect();
        offer = Some(Offer {
            chain,
            meta,
            sealed,
        });
        Ok(())
    });
    offer
}

/// §6 steps 4–6 on the wire: `JoinAccepted`, then `JoinAck`, each within 30 s. True when the
/// ack came.
async fn send_offer(stream: &mut Box<dyn Stream>, offer: &Offer) -> bool {
    let accepted = Msg::JoinAccepted {
        members: offer
            .chain
            .iter()
            .map(|r| ByteBuf::from(r.to_wire()))
            .collect(),
        vault_meta_record: ByteBuf::from(offer.meta.to_wire()),
        sealed: ByteBuf::from(offer.sealed.clone()),
    };
    let sent = tokio::time::timeout(NETWORK_WAIT, wire::write_msg(stream, &accepted)).await;
    if !matches!(sent, Ok(Ok(()))) {
        return false;
    }
    // Not cancel-safe: after a timeout the stream is dropped, never read again.
    let ack = tokio::time::timeout(NETWORK_WAIT, wire::read_msg(stream)).await;
    matches!(ack, Ok(Ok(Msg::JoinAck)))
}

// --- the joiner ---

/// The joining side of a join, after the request went out (`InviteApi::accept`).
///
/// Show `sas`: the inviter's dialog shows the same code for this session. Then await
/// `finish`. Dropping the session ends the join (the inviter rejects or, after its commit,
/// reports `JoinAdmittedNoAck`). The session does not hold the invite secret.
pub struct JoinSession {
    core: Core,
    stream: Box<dyn Stream>,
    vault: VaultId,
    inviter: PeerId,
    /// The address hint the stream was opened with.
    hint: Option<AddrHint>,
    sas: Sas,
    /// The user consented to a relay (`accept_relayed`): the install turns on "Allow relayed
    /// sync" for the vault (§4.8 step 4).
    relay_consented: bool,
}

impl fmt::Debug for JoinSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinSession")
            .field("vault", &self.vault)
            .field("inviter", &self.inviter)
            .field("sas", &self.sas)
            .finish_non_exhaustive()
    }
}

impl JoinSession {
    /// The code of this session (§6 step 3).
    pub fn sas(&self) -> Sas {
        self.sas
    }

    pub fn vault_id(&self) -> VaultId {
        self.vault
    }

    /// Waits at most 2 minutes 30 seconds for the answer of the inviter, checks it, commits the
    /// vault (`Core::install_vault`; after `accept_relayed` with "Allow relayed sync" on), sends
    /// `JoinAck` and lets the node sync the vault.
    ///
    /// Errors: `JoinRejected` for a refusal, a timeout, an answer that does not check, or a
    /// failed commit (one error for every cause); `Transport(..)` when the stream fails
    /// (`RelayOnly`: the path of a direct-only join changed to a relay; the inviter may have
    /// burned the invite, so a new invite is needed).
    pub fn finish(self) -> impl Future<Output = Result<VaultId>> + Send {
        finish_join(self)
    }
}

/// `InviteApi::accept` (`DirectOnly`) and `InviteApi::accept_relayed` (`AllowRelay`) after the
/// code is decoded (§6 steps 1–2, §4.8 steps 1–2).
pub(crate) async fn accept<T: Transport>(
    core: &Core,
    transport: &T,
    invite: Invite,
    policy: PathPolicy,
) -> Result<JoinSession> {
    core.with_unlocked(|_| Ok(()))?;
    let me = core.peer_id();
    if invite.inviter == me {
        return Err(Error::JoinRejected);
    }
    let hint = invite.addr_hints.first().cloned();
    let connected = tokio::time::timeout(
        NETWORK_WAIT,
        transport.connect(invite.inviter, hint.clone(), policy),
    )
    .await;
    let mut stream = match connected {
        Ok(Ok(stream)) => stream,
        // Only here: no request went out, so the invite is still pending and the same code
        // works through a relay after the user's consent. A `RelayOnly` later is a failure.
        Ok(Err(TransportError::RelayOnly)) if policy == PathPolicy::DirectOnly => {
            return Err(Error::RelayConsentRequired);
        }
        Ok(Err(e)) => return Err(Error::Transport(e)),
        Err(_) => return Err(Error::Transport(TransportError::Timeout)),
    };
    // The exporter first, before the stream is used.
    let ekm = ekm(stream.as_ref(), invite.vault_id)?;
    let sas = sas(&invite.secret, &ekm, invite.inviter, me);
    let request = Msg::JoinRequest {
        vault_id: invite.vault_id,
        proof: ByteArray::new(proof(&invite.secret, invite.inviter, me)),
        enc_key: ByteArray::new(core.identity().enc_public()),
        device_name: hello_name(core.device_name()),
    };
    match tokio::time::timeout(NETWORK_WAIT, wire::write_msg(&mut stream, &request)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(Error::Transport(TransportError::Timeout)),
    }
    Ok(JoinSession {
        core: core.clone(),
        stream,
        vault: invite.vault_id,
        inviter: invite.inviter,
        hint,
        sas,
        relay_consented: policy == PathPolicy::AllowRelay,
    })
}

async fn finish_join(session: JoinSession) -> Result<VaultId> {
    let JoinSession {
        core,
        mut stream,
        vault,
        inviter,
        hint,
        relay_consented,
        ..
    } = session;
    // Not cancel-safe: after a timeout the stream is dropped.
    let answer = match tokio::time::timeout(ANSWER_WAIT, wire::read_msg(&mut stream)).await {
        Ok(Ok(msg)) => msg,
        // The network failed, so the UI can say why (`RelayOnly`).
        Ok(Err(Error::Transport(e))) => return Err(Error::Transport(e)),
        Ok(Err(_)) | Err(_) => return Err(Error::JoinRejected),
    };
    let Msg::JoinAccepted {
        members,
        vault_meta_record,
        sealed,
    } = answer
    else {
        return Err(Error::JoinRejected);
    };
    let checked = check_offer(&core, vault, inviter, &members, &vault_meta_record, &sealed)
        .ok_or(Error::JoinRejected)?;
    core.install_vault(
        vault,
        checked.genesis,
        checked.vault_key,
        &checked.topic_key,
        checked.chain,
        checked.meta,
        relay_consented,
    )
    .map_err(|_| Error::JoinRejected)?;
    // Best effort: where the inviter answered, for the first dial (`peers.addr_hint`).
    if let Some(hint) = &hint {
        let now = core.now_ms();
        let _ = core
            .store()
            .tx(|tx| Store::upsert_peer_seen(tx, vault, inviter, None, Some(&hint.0), now));
    }
    // Best effort: the vault is in. A lost ack leaves the inviter with its "may not have
    // received the key" message (§6 step 6), and the sync shows that it did.
    let _ = tokio::time::timeout(NETWORK_WAIT, async {
        wire::write_msg(&mut stream, &Msg::JoinAck).await?;
        stream
            .shutdown()
            .await
            .map_err(|e| Error::Transport(classify(&e)))
    })
    .await;
    drop(stream);
    // The scheduler reads the topics again: it joins the topic of the vault and dials the
    // members. (`install_vault` sends it too, unless its processing step was deferred.)
    core.broadcast(CoreEvent::VaultsChanged);
    Ok(vault)
}

/// What `check_offer` passed, for `install_vault`.
struct Checked {
    genesis: PeerId,
    chain: Vec<MemberRecord>,
    vault_key: Box<VaultKey>,
    topic_key: TopicKey,
    meta: Record,
}

/// §6 step 5: checks a `JoinAccepted` for `vault` from `inviter`. `None` for any failure.
///
/// - The chain (§4.2): exactly one self-signed record, whose member is the genesis; every
///   record a valid member of `vault`; the inviter a member (the invite pinned it); this device
///   a member with its own `enc_key`; and, for a vault this device holds already, the genesis
///   it pinned then.
/// - The keys: the box opens to 64 bytes, the topic key is the one of the vault key, and for a
///   vault this device holds already, the vault key is the one it holds (constant-time
///   compare).
/// - `VaultMeta`: a record of `vault` and its meta entry, by a member, signed, that opens to a
///   `VaultMeta` entry.
fn check_offer(
    core: &Core,
    vault: VaultId,
    inviter: PeerId,
    members: &[ByteBuf],
    meta: &[u8],
    sealed: &[u8],
) -> Option<Checked> {
    let chain = members
        .iter()
        .map(|m| MemberRecord::from_wire(m))
        .collect::<Result<Vec<_>>>()
        .ok()?;
    if self_signed_count(vault, &chain) != 1 {
        return None;
    }
    let genesis = chain
        .iter()
        .find(|r| r.vault_id == vault && r.member == r.added_by)?
        .member;
    let valid = valid_members(vault, &genesis, &chain);
    if valid.len() != chain.len() {
        return None;
    }
    let peers: BTreeSet<PeerId> = valid.iter().map(|r| r.member).collect();
    let (me, my_key) = (core.peer_id(), core.identity().enc_public());
    if !peers.contains(&inviter) || !valid.iter().any(|r| r.member == me && r.enc_key == my_key) {
        return None;
    }
    if core
        .store()
        .vault_genesis(vault)
        .ok()?
        .is_some_and(|pinned| pinned != genesis)
    {
        return None;
    }

    let opened = core.identity().open_sealed(sealed).ok()?;
    if opened.len() != 64 {
        return None;
    }
    let mut vk = Zeroizing::new([0u8; 32]);
    vk.copy_from_slice(&opened[..32]);
    let vault_key = Box::new(VaultKey::from_bytes(*vk));
    let topic_key = crypto::topic_key(&vault_key);
    if topic_key.as_bytes()[..] != opened[32..] {
        return None;
    }
    // v1 has no key rotation: a vault this device holds keeps its key. Else a member could
    // replace it (and the topic key) with one of its own. Checked before any store write.
    let same_key = core
        .with_unlocked(|u| {
            Ok(u.vault_keys()
                .get(&vault)
                .map(|held| crypto::ct_eq32(held.as_bytes(), vault_key.as_bytes())))
        })
        .ok()?;
    if same_key == Some(false) {
        return None;
    }

    let meta = Record::from_wire(meta).ok()?;
    let h = &meta.header;
    if h.vault_id != vault || h.entry_id != EntryId::VAULT_META || !peers.contains(&h.author) {
        return None;
    }
    meta.verify_sig().ok()?;
    if usable(&meta, &vault_key).ok()?.kind() != Kind::VaultMeta {
        return None;
    }
    Some(Checked {
        genesis,
        chain,
        vault_key,
        topic_key,
        meta,
    })
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::path::Path;
    use std::time::Duration;

    use serde_bytes::{ByteArray, ByteBuf};
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;
    use tokio::sync::broadcast::{self, error::TryRecvError};
    use tokio::time::Instant;

    use super::*;
    use crate::core::{CoreEvent, JoinRequestId, Sas};
    use crate::crypto::{self, VaultKey};
    use crate::identity::DeviceIdentity;
    use crate::invite::Invites;
    use crate::members::{MemberRecord, Role};
    use crate::model::{Entry, EntryBody, Login, VaultMeta};
    use crate::record::Record;
    use crate::test_vectors::{hex_field, vectors};
    use crate::testutil::{PAIRED_PASSWORD, core_in, foreign_record, paired_cores, vault_key};
    use crate::transport::mem::{MemNetwork, MemTransport};
    use crate::transport::{PathKind, PathPolicy, Stream, Transport};
    use crate::wire::{self, Msg};
    use crate::{Core, EntryId, Error, Invite, Node, PeerId, TransportError, VaultId, codec};

    /// Bound on a wait in a test that runs on real time.
    const WAIT: Duration = Duration::from_secs(30);
    /// An order-8 point of libsodium's small-order blocklist.
    const ORDER_8: &str = "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800";

    fn arr32(path: &str) -> [u8; 32] {
        hex_field(path).try_into().expect("32 bytes")
    }

    #[test]
    fn proof_and_sas_match_vectors() {
        let secret = arr32("inputs.invite_secret");
        let ekm = arr32("inputs.ekm");
        let inviter = PeerId(arr32("inputs.inviter_id"));
        let joiner = PeerId(arr32("inputs.joiner_id"));
        assert_eq!(proof(&secret, inviter, joiner).to_vec(), hex_field("proof"));
        assert_eq!(vectors()["sas"].as_u64(), Some(231_254));
        assert_eq!(sas(&secret, &ekm, inviter, joiner), Sas(231_254));
        // The order of the ids matters: each side puts the inviter first.
        assert_ne!(
            proof(&secret, joiner, inviter),
            proof(&secret, inviter, joiner)
        );
        // Six digits in two groups of three.
        assert_eq!(Sas(231_254).to_string(), "231 254");
        assert_eq!(Sas(7).to_string(), "000 007");
        assert_eq!(Sas(999_999).to_string(), "999 999");
    }

    // --- fixtures ---

    async fn within<T>(limit: Duration, what: &str, f: impl Future<Output = T>) -> T {
        tokio::time::timeout(limit, f)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    async fn bounded<T>(what: &str, f: impl Future<Output = T>) -> T {
        within(WAIT, what, f).await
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

    fn set_up(dir: &Path) -> Core {
        let (core, _, _) = core_in(dir);
        core.setup(PAIRED_PASSWORD).unwrap();
        core
    }

    fn start(net: &MemNetwork, core: &Core) -> Node<MemTransport> {
        Node::start(core.clone(), net.transport(core.peer_id()))
    }

    /// A holds the vault "Shared" with one login; B is set up and holds no vault. Both run a
    /// node on `net`.
    struct Pair {
        _dirs: [TempDir; 2],
        net: MemNetwork,
        a: Node<MemTransport>,
        b: Node<MemTransport>,
        vault: VaultId,
        entry: EntryId,
    }

    impl Pair {
        fn new() -> Pair {
            let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
            let (a, b) = (set_up(dirs[0].path()), set_up(dirs[1].path()));
            let vault = a.vault().create("Shared").unwrap();
            let entry = a.entry().save(vault, &login("from a")).unwrap();
            let net = MemNetwork::new();
            Pair {
                a: start(&net, &a),
                b: start(&net, &b),
                _dirs: dirs,
                net,
                vault,
                entry,
            }
        }

        fn a_id(&self) -> PeerId {
            self.a.core().peer_id()
        }

        fn b_id(&self) -> PeerId {
            self.b.core().peer_id()
        }

        fn invite(&self) -> (String, Invite) {
            let code = self.a.invite().create(self.vault).unwrap().code;
            let invite = Invite::decode(&code).unwrap();
            (code, invite)
        }

        async fn shutdown(self) {
            self.a.shutdown().await;
            self.b.shutdown().await;
        }
    }

    fn vault_names(core: &Core) -> Vec<String> {
        core.vault()
            .list()
            .unwrap()
            .into_iter()
            .map(|v| v.name)
            .collect()
    }

    fn members(core: &Core, vault: VaultId) -> Vec<PeerId> {
        core.vault()
            .members(vault)
            .unwrap()
            .into_iter()
            .map(|m| m.peer)
            .collect()
    }

    /// Stored member records of `member` in `vault` (valid or not).
    fn member_rows(core: &Core, vault: VaultId, member: PeerId) -> usize {
        core.store()
            .members(vault)
            .unwrap()
            .0
            .iter()
            .filter(|r| r.member == member)
            .count()
    }

    /// Whether `core` stores anything of `vault`.
    fn knows(core: &Core, vault: VaultId) -> bool {
        core.store().vault_genesis(vault).unwrap().is_some()
    }

    /// The next event that `pred` picks.
    async fn next_event(
        events: &mut broadcast::Receiver<CoreEvent>,
        pred: impl Fn(&CoreEvent) -> bool,
    ) -> CoreEvent {
        loop {
            match events.recv().await {
                Ok(e) if pred(&e) => return e,
                Ok(_) => {}
                Err(e) => panic!("core events: {e}"),
            }
        }
    }

    /// Whether an event that `pred` picks is already in `events`.
    fn seen(
        events: &mut broadcast::Receiver<CoreEvent>,
        pred: impl Fn(&CoreEvent) -> bool,
    ) -> bool {
        loop {
            match events.try_recv() {
                Ok(e) if pred(&e) => return true,
                Ok(_) => {}
                Err(TryRecvError::Empty | TryRecvError::Closed) => return false,
                Err(TryRecvError::Lagged(_)) => panic!("core events lagged"),
            }
        }
    }

    fn is_confirm(e: &CoreEvent) -> bool {
        matches!(e, CoreEvent::JoinConfirm { .. })
    }

    fn is_no_ack(e: &CoreEvent) -> bool {
        matches!(e, CoreEvent::JoinAdmittedNoAck { .. })
    }

    struct Confirm {
        request: JoinRequestId,
        vault: VaultId,
        peer: PeerId,
        device_name: String,
        vault_name: String,
        sas: Sas,
        relayed: bool,
    }

    async fn next_join_confirm(events: &mut broadcast::Receiver<CoreEvent>) -> Confirm {
        match bounded("JoinConfirm", next_event(events, is_confirm)).await {
            CoreEvent::JoinConfirm {
                request,
                vault,
                peer,
                device_name,
                vault_name,
                sas,
                relayed,
            } => Confirm {
                request,
                vault,
                peer,
                device_name,
                vault_name,
                sas,
                relayed,
            },
            _ => unreachable!("picked by is_confirm"),
        }
    }

    /// Waits for `JoinConfirmClosed { request }`.
    async fn confirm_closed(events: &mut broadcast::Receiver<CoreEvent>, request: JoinRequestId) {
        bounded(
            "JoinConfirmClosed",
            next_event(
                events,
                |e| matches!(e, CoreEvent::JoinConfirmClosed { request: r } if *r == request),
            ),
        )
        .await;
    }

    /// The one answer to every refused join: a `JoinRejected` frame, then the end.
    fn rejected_frame() -> Vec<u8> {
        let body = codec::to_canonical(&Msg::JoinRejected).unwrap();
        [&(body.len() as u32).to_le_bytes()[..], &body].concat()
    }

    /// A `JoinRequest` from `joiner` for `invite`, with the proof made from `invite.secret`.
    fn request(invite: &Invite, joiner: PeerId, enc_key: [u8; 32]) -> Msg {
        Msg::JoinRequest {
            vault_id: invite.vault_id,
            proof: ByteArray::new(proof(&invite.secret, invite.inviter, joiner)),
            enc_key: ByteArray::new(enc_key),
            device_name: "raw joiner".into(),
        }
    }

    /// Opens a stream from `from` to `to` and sends `msg` on it.
    async fn send_raw(net: &MemNetwork, from: PeerId, to: PeerId, msg: &Msg) -> Box<dyn Stream> {
        send_raw_via(net, from, to, PathPolicy::DirectOnly, msg).await
    }

    /// `send_raw` with the dial under `policy`.
    async fn send_raw_via(
        net: &MemNetwork,
        from: PeerId,
        to: PeerId,
        policy: PathPolicy,
        msg: &Msg,
    ) -> Box<dyn Stream> {
        let mut stream = net
            .transport(from)
            .connect(to, None, policy)
            .await
            .expect("the dial opens a stream");
        wire::write_msg(&mut stream, msg).await.unwrap();
        stream
    }

    async fn read_to_end(stream: &mut Box<dyn Stream>) -> Vec<u8> {
        let mut bytes = Vec::new();
        bounded(
            "the inviter closes the stream",
            stream.read_to_end(&mut bytes),
        )
        .await
        .expect("the stream ends cleanly");
        bytes
    }

    /// Everything the inviter answers to `msg` from `from`, read to the end.
    async fn answer(net: &MemNetwork, from: PeerId, to: PeerId, msg: &Msg) -> Vec<u8> {
        let mut stream = send_raw(net, from, to, msg).await;
        read_to_end(&mut stream).await
    }

    fn fresh_enc_key() -> [u8; 32] {
        DeviceIdentity::generate().enc_public()
    }

    fn order_8() -> [u8; 32] {
        hex::decode(ORDER_8).unwrap().try_into().unwrap()
    }

    // --- the join through two nodes ---

    #[tokio::test]
    async fn join_happy_path_codes_match() {
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        assert_eq!(js.vault_id(), p.vault);
        let c = next_join_confirm(&mut events).await;
        assert_eq!(c.sas, js.sas(), "both screens show one code");
        assert_eq!(c.device_name, "test device");
        assert_eq!(c.vault_name, "Shared");
        // R15: the vault by id, and the joiner as the transport authenticated it.
        assert_eq!(c.vault, p.vault);
        assert_eq!(c.peer, p.b_id());
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        // B holds the vault, by name, with both members; A lists B under its device name.
        assert_eq!(vault_names(p.b.core()), ["Shared"]);
        let mut both = vec![p.a_id(), p.b_id()];
        both.sort();
        for core in [p.a.core(), p.b.core()] {
            let mut got = members(core, p.vault);
            got.sort();
            assert_eq!(got, both);
        }
        assert_eq!(
            p.a.core()
                .store()
                .peer_names(p.vault)
                .unwrap()
                .get(&p.b_id()),
            Some(&"test device".to_string())
        );
        assert!(!p.a.has_pending_invite(p.vault), "single use");
        // B syncs at once: A's entry arrives.
        bounded("the entry of A reaches B", async {
            while p.b.core().entry().get(p.vault, p.entry).is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        // The inviter saw the JoinAck: no "may not have received the key".
        assert!(!seen(&mut events, is_no_ack));
        assert!(!seen(&mut events, |e| matches!(
            e,
            CoreEvent::JoinConfirmClosed { .. }
        )));
        p.shutdown().await;
    }

    #[tokio::test]
    async fn wrong_proof_rejected_and_burned() {
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, invite) = p.invite();
        let mut forged = invite.clone();
        forged.secret[0] ^= 1;
        let js = p.b.invite().accept(&forged.encode()).await.unwrap();
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        assert!(!p.a.has_pending_invite(p.vault), "burned");
        // The real code does not work any more.
        let js = p.b.invite().accept(&code).await.unwrap();
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        assert!(!seen(&mut events, is_confirm), "no dialog for a bad proof");
        assert!(!knows(p.b.core(), p.vault));
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        p.shutdown().await;
    }

    #[tokio::test]
    async fn second_joiner_rejected_and_codes_differ() {
        let p = Pair::new();
        let dc = tempfile::tempdir().unwrap();
        let c_core = set_up(dc.path());
        let c = start(&p.net, &c_core);
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        // The photographed QR: B and C both use it. B is first and claims the invite.
        let js_b = p.b.invite().accept(&code).await.unwrap();
        let confirm = next_join_confirm(&mut events).await;
        let js_c = c.invite().accept(&code).await.unwrap();
        let sas_c = js_c.sas();
        assert!(matches!(
            bounded("C finish", js_c.finish()).await,
            Err(Error::JoinRejected)
        ));
        // The sessions differ, so the codes differ: the inviter shows B's.
        assert_eq!(confirm.sas, js_b.sas());
        assert_ne!(sas_c, js_b.sas());
        assert!(!seen(&mut events, is_confirm), "one dialog only");
        p.a.invite().confirm(confirm.request, true);
        assert_eq!(bounded("B finish", js_b.finish()).await.unwrap(), p.vault);
        assert!(!knows(&c_core, p.vault));
        assert_eq!(member_rows(p.a.core(), p.vault, c_core.peer_id()), 0);
        c.shutdown().await;
        p.shutdown().await;
    }

    #[tokio::test]
    async fn decline_rejects_and_burns() {
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        // An answer to a request that does not exist changes nothing.
        p.a.invite()
            .confirm(JoinRequestId(c.request.0 + 1000), true);
        p.a.invite().confirm(c.request, false);
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        confirm_closed(&mut events, c.request).await;
        assert!(!p.a.has_pending_invite(p.vault));
        assert!(!knows(p.b.core(), p.vault));
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        p.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn confirm_timeout_and_lock_reject_and_burn() {
        let p = Pair::new();
        // Nobody answers the dialog: 2 minutes.
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        let t0 = Instant::now();
        let mut finish = std::pin::pin!(js.finish());
        assert!(
            tokio::time::timeout(Duration::from_secs(119), &mut finish)
                .await
                .is_err(),
            "nothing before 2 minutes"
        );
        let ended = within(Duration::from_secs(600), "finish", finish).await;
        assert!(matches!(ended, Err(Error::JoinRejected)));
        assert_eq!(Instant::now() - t0, Duration::from_secs(120));
        confirm_closed(&mut events, c.request).await;
        assert!(!p.a.has_pending_invite(p.vault));
        // A late "allow" changes nothing.
        p.a.invite().confirm(c.request, true);
        tokio::task::yield_now().await;
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        assert!(!knows(p.b.core(), p.vault));

        // The inviter locks while the dialog is open.
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        let t0 = Instant::now();
        p.a.core().lock();
        let ended = within(Duration::from_secs(600), "finish", js.finish()).await;
        assert!(matches!(ended, Err(Error::JoinRejected)));
        assert_eq!(Instant::now() - t0, Duration::ZERO, "at once");
        confirm_closed(&mut events, c.request).await;
        assert!(!p.a.has_pending_invite(p.vault));
        p.a.core().unlock(PAIRED_PASSWORD).unwrap();
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        assert!(!knows(p.b.core(), p.vault));

        // The joining device goes away while the dialog is open.
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        let t0 = Instant::now();
        drop(js);
        confirm_closed(&mut events, c.request).await;
        assert_eq!(Instant::now() - t0, Duration::ZERO, "at once");
        assert!(!p.a.has_pending_invite(p.vault));
        p.a.invite().confirm(c.request, true);
        tokio::task::yield_now().await;
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        p.shutdown().await;
    }

    #[tokio::test]
    async fn join_with_deferred_processing_acks_and_heals() {
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        // Thread-local, and every task runs on this thread: the processing step of B's
        // `install_vault` is the first to hit it. Everything is stored, so B acks.
        crate::failpoint::arm("process_entries");
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        // B syncs all the same, and the sync processes the record that waited.
        bounded("B heals", async {
            while vault_names(p.b.core()) != ["Shared"]
                || p.b.core().entry().get(p.vault, p.entry).is_err()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(!seen(&mut events, is_no_ack), "B sent JoinAck");
        p.shutdown().await;
    }

    #[tokio::test]
    async fn locked_inviter_rejects_although_the_table_still_holds_the_invite() {
        // The lock burn of the table runs in a task; the claim checks the lock itself. No
        // node here, so no task burns anything.
        let dir = tempfile::tempdir().unwrap();
        let a = set_up(dir.path());
        let vault = a.vault().create("Shared").unwrap();
        let invites = Invites::default();
        let confirms = Confirms::default();
        let secret = [5u8; 32];
        invites
            .add(vault, &secret, Instant::now() + Duration::from_secs(600))
            .unwrap();
        a.lock();
        let net = MemNetwork::new();
        let joiner = PeerId([0x55; 32]);
        let inviter = net.transport(a.peer_id());
        let mut dial = net
            .transport(joiner)
            .connect(a.peer_id(), None, PathPolicy::DirectOnly)
            .await
            .unwrap();
        let (from, accepted) = inviter.accept().await.unwrap();
        assert_eq!(from, joiner);
        let mut events = a.events();
        let req = Request {
            vault,
            proof: proof(&secret, a.peer_id(), joiner),
            enc_key: fresh_enc_key(),
            device_name: "raw joiner".into(),
        };
        bounded(
            "the handler ends",
            handle_join_request(&a, &invites, &confirms, joiner, accepted, req),
        )
        .await;
        assert_eq!(read_to_end(&mut dial).await, rejected_frame());
        assert_eq!(invites.len(), 0, "burned");
        assert!(!seen(&mut events, is_confirm));
    }

    /// A lock since the claim wins over an "allow" that is ready at the same time, also when
    /// the core is unlocked again before the handler runs (a dialog of an earlier session, a
    /// new session now): the handler rejects. No node here, so no task burns anything.
    #[tokio::test]
    async fn a_lock_since_the_claim_wins_over_a_ready_allow() {
        let dir = tempfile::tempdir().unwrap();
        let a = set_up(dir.path());
        let vault = a.vault().create("Shared").unwrap();
        let invites = std::sync::Arc::new(Invites::default());
        let confirms = std::sync::Arc::new(Confirms::default());
        let net = MemNetwork::new();
        let joiner = PeerId([0x56; 32]);
        let inviter = net.transport(a.peer_id());
        let mut events = a.events();
        // An unbiased `select!` picks a ready arm at random: 12 rounds pass by chance only
        // 1 time in 4096.
        for round in 0..12u8 {
            let secret = [round + 1; 32];
            invites
                .add(vault, &secret, Instant::now() + Duration::from_secs(600))
                .unwrap();
            let mut dial = net
                .transport(joiner)
                .connect(a.peer_id(), None, PathPolicy::DirectOnly)
                .await
                .unwrap();
            let (from, accepted) = inviter.accept().await.unwrap();
            assert_eq!(from, joiner);
            let req = Request {
                vault,
                proof: proof(&secret, a.peer_id(), joiner),
                enc_key: fresh_enc_key(),
                device_name: "raw joiner".into(),
            };
            // A task on this (current-thread) runtime: it runs only while the test awaits.
            let handler = tokio::spawn({
                let (a, invites, confirms) = (a.clone(), invites.clone(), confirms.clone());
                async move {
                    handle_join_request(&a, &invites, &confirms, joiner, accepted, req).await;
                }
            });
            let request = loop {
                if let CoreEvent::JoinConfirm { request, .. } =
                    bounded("the dialog", next_event(&mut events, is_confirm)).await
                {
                    break request;
                }
            };
            // The handler waits in its dialog. A lock, a new unlock and the "allow" are all
            // ready when it runs again.
            a.lock();
            a.unlock(PAIRED_PASSWORD).unwrap();
            confirms.answer(request, true);
            // The first answer frame: `JoinRejected`, not `JoinAccepted`.
            let mut len = [0u8; 4];
            bounded("the answer", dial.read_exact(&mut len))
                .await
                .unwrap();
            let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
            bounded("the answer", dial.read_exact(&mut body))
                .await
                .unwrap();
            let frame = [&len[..], &body].concat();
            assert!(
                frame == rejected_frame(),
                "round {round}: the allow won over the lock (a {}-byte answer, not JoinRejected)",
                frame.len()
            );
            drop(dial);
            bounded("the handler ends", handler).await.unwrap();
            assert_eq!(member_rows(&a, vault, joiner), 0, "round {round}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_invite_rejected() {
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        tokio::time::advance(Duration::from_secs(601)).await;
        let js = p.b.invite().accept(&code).await.unwrap();
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        assert!(!seen(&mut events, is_confirm));
        assert!(!p.a.has_pending_invite(p.vault));
        // The claim refuses a passed deadline itself, whether the watcher ran or not, and it
        // takes the invite out of the table either way.
        let invites = Invites::default();
        let vault = VaultId([3; 32]);
        invites.add(vault, &[1; 32], Instant::now()).unwrap();
        assert!(invites.claim(vault, Instant::now()).is_none());
        assert_eq!(invites.len(), 0);
        invites
            .add(vault, &[1; 32], Instant::now() + Duration::from_secs(1))
            .unwrap();
        assert!(invites.claim(vault, Instant::now()).is_some());
        assert!(invites.claim(vault, Instant::now()).is_none(), "single use");
        assert_eq!(invites.len(), 0);
        // One second before its deadline an invite still works.
        let (code, _) = p.invite();
        tokio::time::advance(Duration::from_secs(599)).await;
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        p.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn rejection_is_identical_for_all_causes() {
        let p = Pair::new();
        let (a_id, net) = (p.a_id(), p.net.clone());
        let stranger = PeerId([0x55; 32]);
        let key = fresh_enc_key();
        let mut events = p.a.core().events();

        // A wrong proof.
        let (_, invite) = p.invite();
        let mut forged = invite.clone();
        forged.secret[0] ^= 1;
        let wrong_proof = answer(&net, stranger, a_id, &request(&forged, stranger, key)).await;
        // The right proof for that invite, now burned.
        let burned = answer(&net, stranger, a_id, &request(&invite, stranger, key)).await;
        // The right proof after 10 minutes.
        let (_, invite) = p.invite();
        tokio::time::advance(Duration::from_secs(601)).await;
        let expired = answer(&net, stranger, a_id, &request(&invite, stranger, key)).await;
        // A vault without an invite.
        let mut elsewhere = invite.clone();
        elsewhere.vault_id = VaultId([9; 32]);
        let no_invite = answer(&net, stranger, a_id, &request(&elsewhere, stranger, key)).await;
        assert!(!seen(&mut events, is_confirm));
        // A declined dialog.
        let (_, invite) = p.invite();
        let mut stream = send_raw(&net, stranger, a_id, &request(&invite, stranger, key)).await;
        let c = next_join_confirm(&mut events).await;
        p.a.invite().confirm(c.request, false);
        let declined = read_to_end(&mut stream).await;
        for (cause, bytes) in [
            ("wrong proof", wrong_proof),
            ("burned", burned),
            ("expired", expired),
            ("no invite", no_invite),
            ("declined", declined),
        ] {
            assert_eq!(bytes, rejected_frame(), "{cause}");
        }

        // Through the joiner's API: one error for every cause.
        let rejected = |code: String| {
            let b = p.b.clone();
            async move {
                let js = b.invite().accept(&code).await.unwrap();
                matches!(
                    bounded("finish", js.finish()).await,
                    Err(Error::JoinRejected)
                )
            }
        };
        let (code, invite) = p.invite();
        let mut forged = invite.clone();
        forged.secret[0] ^= 1;
        assert!(rejected(forged.encode()).await, "wrong proof");
        assert!(rejected(code).await, "burned by the wrong proof");
        let (code, _) = p.invite();
        tokio::time::advance(Duration::from_secs(601)).await;
        assert!(rejected(code).await, "expired");
        assert!(!seen(&mut events, is_confirm));
        assert_eq!(member_rows(p.a.core(), p.vault, stranger), 0);
        p.shutdown().await;
    }

    #[tokio::test]
    async fn inviter_without_relay_toggle_accepts_a_relayed_join_after_allow() {
        // §4.8 step 3: the dialog with the relay line is the inviter's relay consent, whatever
        // the vault's toggle says (the toggle no longer gates a join stream).
        let p = Pair::new();
        let stranger = PeerId([0x55; 32]);
        assert!(!p.a.core().vault().allow_relay(p.vault).unwrap(), "off");
        p.net.set_path(stranger, p.a_id(), PathKind::Relayed);
        let mut events = p.a.core().events();
        let (_, invite) = p.invite();
        let mut stream = send_raw_via(
            &p.net,
            stranger,
            p.a_id(),
            PathPolicy::AllowRelay,
            &request(&invite, stranger, fresh_enc_key()),
        )
        .await;
        let c = next_join_confirm(&mut events).await;
        assert!(c.relayed, "the dialog shows the relay line");
        p.a.invite().confirm(c.request, true);
        let accepted = bounded("JoinAccepted", wire::read_msg(&mut stream))
            .await
            .unwrap();
        assert!(matches!(accepted, Msg::JoinAccepted { .. }));
        assert!(members(p.a.core(), p.vault).contains(&stranger));
        assert!(
            p.a.core().vault().allow_relay(p.vault).unwrap(),
            "the allow turned on relayed sync"
        );
        drop(stream);
        p.shutdown().await;
    }

    #[tokio::test]
    async fn low_order_enc_key_rejected_and_burned() {
        let p = Pair::new();
        let stranger = PeerId([0x55; 32]);
        for enc_key in [[0u8; 32], order_8()] {
            let mut events = p.a.core().events();
            let (_, invite) = p.invite();
            let mut stream = send_raw(
                &p.net,
                stranger,
                p.a_id(),
                &request(&invite, stranger, enc_key),
            )
            .await;
            let c = next_join_confirm(&mut events).await;
            p.a.invite().confirm(c.request, true);
            assert_eq!(read_to_end(&mut stream).await, rejected_frame());
            assert!(!p.a.has_pending_invite(p.vault), "burned");
            assert_eq!(
                member_rows(p.a.core(), p.vault, stranger),
                0,
                "nothing stored"
            );
            assert!(
                !p.a.core()
                    .store()
                    .peer_names(p.vault)
                    .unwrap()
                    .contains_key(&stranger)
            );
            // An "allow" that admits nothing closes the dialog.
            confirm_closed(&mut events, c.request).await;
            assert!(!seen(&mut events, is_no_ack));
        }
        p.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn drop_after_admit_emits_no_ack_event_and_membership_stands() {
        let p = Pair::new();
        for (n, silent) in [(0x61u8, false), (0x62, true)] {
            let joiner = PeerId([n; 32]);
            let mut events = p.a.core().events();
            let (_, invite) = p.invite();
            let mut stream = send_raw(
                &p.net,
                joiner,
                p.a_id(),
                &request(&invite, joiner, fresh_enc_key()),
            )
            .await;
            let c = next_join_confirm(&mut events).await;
            p.a.invite().confirm(c.request, true);
            let accepted = bounded("JoinAccepted", wire::read_msg(&mut stream))
                .await
                .unwrap();
            assert!(matches!(accepted, Msg::JoinAccepted { .. }));
            // The joiner goes away (or stays silent) instead of sending JoinAck.
            let t0 = Instant::now();
            let kept = if silent {
                Some(stream)
            } else {
                drop(stream);
                None
            };
            let event = within(
                Duration::from_secs(600),
                "JoinAdmittedNoAck",
                next_event(&mut events, is_no_ack),
            )
            .await;
            let CoreEvent::JoinAdmittedNoAck {
                device_name,
                vault_name,
            } = event
            else {
                unreachable!("picked by is_no_ack")
            };
            assert_eq!(
                (device_name.as_str(), vault_name.as_str()),
                ("raw joiner", "Shared")
            );
            let waited = if silent {
                Duration::from_secs(30)
            } else {
                Duration::ZERO
            };
            assert_eq!(Instant::now() - t0, waited);
            drop(kept);
            // The membership stands, under the joiner's device name.
            assert!(members(p.a.core(), p.vault).contains(&joiner));
            assert_eq!(
                p.a.core().store().peer_names(p.vault).unwrap().get(&joiner),
                Some(&"raw joiner".to_string())
            );
            assert!(!p.a.has_pending_invite(p.vault));
            assert!(!seen(&mut events, |e| matches!(
                e,
                CoreEvent::JoinConfirmClosed { .. }
            )));
        }
        p.shutdown().await;
    }

    #[tokio::test]
    async fn admit_announces_the_new_member() {
        let p = Pair::new();
        let joiner = PeerId([0x63; 32]);
        let mut changes = p.a.core().member_changes();
        let mut events = p.a.core().events();
        let (_, invite) = p.invite();
        let mut stream = send_raw(
            &p.net,
            joiner,
            p.a_id(),
            &request(&invite, joiner, fresh_enc_key()),
        )
        .await;
        let c = next_join_confirm(&mut events).await;
        assert!(changes.try_recv().is_err(), "nothing before the admit");
        p.a.invite().confirm(c.request, true);
        let accepted = bounded("JoinAccepted", wire::read_msg(&mut stream))
            .await
            .unwrap();
        assert!(matches!(accepted, Msg::JoinAccepted { .. }));
        // The commit is announced to the sync sessions and to the UI.
        assert_eq!(changes.try_recv().unwrap(), p.vault);
        assert!(seen(&mut events, |e| matches!(e, CoreEvent::VaultsChanged)));
        drop(stream);
        p.shutdown().await;
    }

    #[tokio::test]
    async fn joiner_device_name_is_sanitized_for_the_dialog_and_the_store() {
        let p = Pair::new();
        let joiner = PeerId([0x64; 32]);
        let mut events = p.a.core().events();
        let (_, invite) = p.invite();
        let mut req = request(&invite, joiner, fresh_enc_key());
        if let Msg::JoinRequest { device_name, .. } = &mut req {
            *device_name = "Phone\nCode: 123 456\u{202E}\u{2067}".into();
        }
        let clean = "PhoneCode: 123 456";
        let mut stream = send_raw(&p.net, joiner, p.a_id(), &req).await;
        let c = next_join_confirm(&mut events).await;
        assert_eq!(c.device_name, clean);
        p.a.invite().confirm(c.request, true);
        let accepted = bounded("JoinAccepted", wire::read_msg(&mut stream))
            .await
            .unwrap();
        assert!(matches!(accepted, Msg::JoinAccepted { .. }));
        drop(stream);
        let CoreEvent::JoinAdmittedNoAck { device_name, .. } =
            bounded("JoinAdmittedNoAck", next_event(&mut events, is_no_ack)).await
        else {
            unreachable!("picked by is_no_ack")
        };
        assert_eq!(device_name, clean);
        assert_eq!(
            p.a.core().store().peer_names(p.vault).unwrap().get(&joiner),
            Some(&clean.to_string())
        );
        p.shutdown().await;
    }

    #[tokio::test]
    async fn rejoin_of_a_member_is_harmless() {
        let [da, db] = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (a, b, vault) = paired_cores(da.path(), db.path());
        let entry = a.entry().save(vault, &login("before the rejoin")).unwrap();
        let net = MemNetwork::new();
        let (na, nb) = (start(&net, &a), start(&net, &b));
        let mut events = a.events();
        let code = na.invite().create(vault).unwrap().code;
        let js = nb.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        na.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), vault);
        // One row per (member, added_by) on both sides: the new record of B by A was ignored.
        for core in [&a, &b] {
            let (rows, damaged) = core.store().members(vault).unwrap();
            assert_eq!(damaged, 0);
            assert_eq!(rows.len(), 2, "genesis and B");
            assert_eq!(member_rows(core, vault, b.peer_id()), 1);
            assert_eq!(member_rows(core, vault, a.peer_id()), 1);
        }
        assert_eq!(vault_names(&b), ["paired vault"]);
        bounded("the entry reaches B", async {
            while b.entry().get(vault, entry).is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        na.shutdown().await;
        nb.shutdown().await;
    }

    /// A full join of B into the vault of A: invite, accept, confirm, finish.
    async fn join_b(p: &Pair) {
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
    }

    async fn wait_for_entry(core: &Core, vault: VaultId, entry: EntryId) {
        bounded("the entry arrives", async {
            while core.entry().get(vault, entry).is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn rejoin_after_leave_works() {
        let p = Pair::new();
        let b = p.b.core();
        join_b(&p).await;
        wait_for_entry(b, p.vault, p.entry).await;
        // B writes before it leaves, and A holds the record.
        let mine = b.entry().save(p.vault, &login("from b")).unwrap();
        wait_for_entry(p.a.core(), p.vault, mine).await;

        p.b.leave(p.vault).await.unwrap();
        assert!(vault_names(b).is_empty());
        assert!(!knows(b, p.vault));
        assert!(b.entry().get(p.vault, p.entry).is_err());
        // A still lists B, and B takes part in nothing.
        assert!(members(p.a.core(), p.vault).contains(&p.b_id()));

        // A fresh invite, the same steps: the leave deleted the `vaults` row, so the join
        // inserts it again, and the topic is joined again.
        join_b(&p).await;
        assert_eq!(vault_names(b), ["Shared"]);
        let mut both = vec![p.a_id(), p.b_id()];
        both.sort();
        for core in [p.a.core(), b] {
            let mut got = members(core, p.vault);
            got.sort();
            assert_eq!(got, both);
        }
        let transport = p.net.transport(p.b_id());
        let topic = core_topic(b, p.vault);
        bounded("B joins the topic again", async {
            while !transport.has_topic(topic) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        // Everything comes back from A, B's own record too.
        wait_for_entry(b, p.vault, p.entry).await;
        wait_for_entry(b, p.vault, mine).await;
        // B writes again once it has its own history (the own-author rule holds writes until
        // then), and A takes the record: no fork.
        let again = bounded("B can write", async {
            loop {
                match b.entry().save(p.vault, &login("after the rejoin")) {
                    Ok(id) => return id,
                    Err(Error::OwnHistoryBehind) => {
                        tokio::time::sleep(Duration::from_millis(5)).await
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        })
        .await;
        wait_for_entry(p.a.core(), p.vault, again).await;
        assert!(p.a.core().vault().list().unwrap()[0].forked.is_empty());
        assert!(b.vault().list().unwrap()[0].forked.is_empty());
        p.shutdown().await;
    }

    fn core_topic(core: &Core, vault: VaultId) -> crate::Topic {
        core.vault_topics()
            .unwrap()
            .into_iter()
            .find(|(v, _)| *v == vault)
            .expect("the vault has a topic")
            .1
    }

    #[tokio::test]
    async fn leave_closes_an_open_join_confirm() {
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;

        // The dialog is open when A leaves the vault.
        p.a.leave(p.vault).await.unwrap();

        confirm_closed(&mut events, c.request).await;
        // A late answer finds no dialog.
        p.a.invite().confirm(c.request, true);
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        assert!(!knows(p.b.core(), p.vault), "B holds nothing");
        let rows = p.a.core().store().vault_row_counts(p.vault).unwrap();
        assert!(
            rows.values().all(|n| *n == 0),
            "no member row of B: {rows:?}"
        );
        p.shutdown().await;
    }

    #[tokio::test]
    async fn admit_refuses_a_vault_that_a_leave_deleted_since_it_read_it() {
        let dir = tempfile::tempdir().unwrap();
        let a = set_up(dir.path());
        let (vault, control) = (
            a.vault().create("Shared").unwrap(),
            a.vault().create("Control").unwrap(),
        );
        let joiner = PeerId([0x55; 32]);
        let request = |vault| Request {
            vault,
            proof: [0; 32],
            enc_key: fresh_enc_key(),
            device_name: "raw joiner".into(),
        };
        // A direct join stream (`admit` reads its path).
        let net = MemNetwork::new();
        let inviter = net.transport(a.peer_id());
        let _dial = net
            .transport(joiner)
            .connect(a.peer_id(), None, PathPolicy::DirectOnly)
            .await
            .unwrap();
        let (_, stream) = inviter.accept().await.unwrap();
        // Without a leave, `admit` admits.
        assert!(admit(&a, joiner, &request(control), stream.as_ref(), false).is_some());
        // The leave runs after `admit` read the vault and the key, and before its commit.
        a.set_test_hook("write_before_store", move |core| {
            core.leave_vault(vault).unwrap();
        });
        assert!(
            admit(&a, joiner, &request(vault), stream.as_ref(), false).is_none(),
            "no offer"
        );
        assert!(!knows(&a, vault), "the hook ran");
        let rows = a.store().vault_row_counts(vault).unwrap();
        assert!(rows.values().all(|n| *n == 0), "nothing stored: {rows:?}");
    }

    // --- joins over a relay (§4.8) ---

    /// "Allow relayed sync" of the vault on A and on B.
    fn toggles(p: &Pair) -> (bool, bool) {
        let on = |n: &Node<MemTransport>| n.core().vault().allow_relay(p.vault).unwrap();
        (on(&p.a), on(&p.b))
    }

    fn is_closed(e: &CoreEvent) -> bool {
        matches!(e, CoreEvent::JoinConfirmClosed { .. })
    }

    #[tokio::test]
    async fn accept_on_a_relay_only_path_needs_consent_and_keeps_the_invite() {
        let p = Pair::new();
        p.net.set_path(p.a_id(), p.b_id(), PathKind::Relayed);
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let err = p.b.invite().accept(&code).await.unwrap_err();
        assert!(matches!(err, Error::RelayConsentRequired), "{err:?}");
        assert!(p.a.has_pending_invite(p.vault), "the inviter never saw it");
        assert!(!seen(&mut events, is_confirm));
        // The user consents: the same code, through the relay.
        let js = p.b.invite().accept_relayed(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert_eq!(c.sas, js.sas(), "both screens show one code");
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        assert_eq!(vault_names(p.b.core()), ["Shared"]);
        p.shutdown().await;
    }

    #[tokio::test]
    async fn relayed_join_shows_the_relay_flag_and_sets_both_toggles() {
        let p = Pair::new();
        p.net.set_path(p.a_id(), p.b_id(), PathKind::Relayed);
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept_relayed(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert!(c.relayed, "the dialog shows the relay line");
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        assert_eq!(toggles(&p), (true, true));
        // So the first sync runs through the relay: the entry of A reaches B.
        wait_for_entry(p.b.core(), p.vault, p.entry).await;
        p.shutdown().await;
    }

    #[tokio::test]
    async fn accept_relayed_on_a_direct_path_turns_on_only_the_joiner_toggle() {
        // §4.8 step 4: each side follows its own consent. The joiner consented to a relay; the
        // inviter's dialog had no relay line, so its allow was for a direct join.
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept_relayed(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert!(!c.relayed, "the path stays direct");
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        assert_eq!(toggles(&p), (false, true));
        p.shutdown().await;
    }

    #[tokio::test]
    async fn direct_join_leaves_both_toggles_off() {
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert!(!c.relayed, "no relay line");
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        assert_eq!(toggles(&p), (false, false));
        p.shutdown().await;
    }

    #[tokio::test]
    async fn relay_only_after_the_request_is_a_transport_error_not_consent() {
        // A `DirectOnly` joiner whose request went out: the inviter claimed (burned) the
        // invite, so a retry with the same code cannot work. Not the consent outcome.
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        p.net.set_path(p.a_id(), p.b_id(), PathKind::Relayed);
        let err = bounded("finish", js.finish()).await.unwrap_err();
        assert!(
            matches!(err, Error::Transport(TransportError::RelayOnly)),
            "{err:?}"
        );
        confirm_closed(&mut events, c.request).await;
        assert!(!p.a.has_pending_invite(p.vault), "burned");
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        assert!(!knows(p.b.core(), p.vault));
        p.shutdown().await;
    }

    #[tokio::test]
    async fn path_moves_to_relay_during_a_direct_dialog_declines_and_burns() {
        // The joiner consented to a relay, but the inviter's dialog opened on a direct path,
        // without the relay line: its "allow" would be for a direct join only.
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept_relayed(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert!(!c.relayed, "direct when the dialog opens");
        p.net.set_path(p.a_id(), p.b_id(), PathKind::Relayed);
        within(
            Duration::from_secs(1),
            "the dialog closes",
            confirm_closed(&mut events, c.request),
        )
        .await;
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        assert!(!p.a.has_pending_invite(p.vault), "burned");
        // A late "allow" finds no dialog.
        p.a.invite().confirm(c.request, true);
        tokio::task::yield_now().await;
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        assert!(!knows(p.b.core(), p.vault));
        assert!(!p.a.core().vault().allow_relay(p.vault).unwrap());
        p.shutdown().await;
    }

    #[tokio::test]
    async fn path_moves_to_relay_just_before_admit_declines() {
        // As above, but the path changes after the "allow", inside the admit: after its reads
        // and the seal, at the start of its commit (`write_before_store`). The check of the
        // path is in the commit itself.
        let p = Pair::new();
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept_relayed(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert!(!c.relayed, "direct when the dialog opens");
        let (net, a, b) = (p.net.clone(), p.a_id(), p.b_id());
        // Armed right before the answer: the admit is the next write of A.
        p.a.core().set_test_hook("write_before_store", move |_| {
            net.set_path(a, b, PathKind::Relayed);
        });
        p.a.invite().confirm(c.request, true);
        confirm_closed(&mut events, c.request).await;
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        assert!(
            !p.a.core()
                .store()
                .peer_names(p.vault)
                .unwrap()
                .contains_key(&p.b_id())
        );
        assert!(!p.a.has_pending_invite(p.vault), "burned");
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        assert!(!knows(p.b.core(), p.vault));
        assert!(!p.a.core().vault().allow_relay(p.vault).unwrap());
        assert!(!seen(&mut events, is_no_ack), "nothing was admitted");
        p.shutdown().await;
    }

    #[tokio::test]
    async fn relayed_dialog_stays_valid_when_the_path_becomes_direct() {
        let p = Pair::new();
        p.net.set_path(p.a_id(), p.b_id(), PathKind::Relayed);
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept_relayed(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert!(c.relayed, "the dialog shows the relay line");
        p.net.set_path(p.a_id(), p.b_id(), PathKind::Direct);
        // Longer than a poll: a direct path does not close the dialog.
        tokio::time::sleep(PATH_POLL * 3).await;
        assert!(!seen(&mut events, is_closed));
        p.a.invite().confirm(c.request, true);
        assert_eq!(bounded("finish", js.finish()).await.unwrap(), p.vault);
        assert_eq!(toggles(&p), (true, true));
        p.shutdown().await;
    }

    #[tokio::test]
    async fn declined_relayed_request_burns_the_invite() {
        let p = Pair::new();
        p.net.set_path(p.a_id(), p.b_id(), PathKind::Relayed);
        let mut events = p.a.core().events();
        let (code, _) = p.invite();
        let js = p.b.invite().accept_relayed(&code).await.unwrap();
        let c = next_join_confirm(&mut events).await;
        assert!(c.relayed, "the dialog shows the relay line");
        p.a.invite().confirm(c.request, false);
        assert!(matches!(
            bounded("finish", js.finish()).await,
            Err(Error::JoinRejected)
        ));
        confirm_closed(&mut events, c.request).await;
        assert!(!p.a.has_pending_invite(p.vault), "burned");
        assert_eq!(member_rows(p.a.core(), p.vault, p.b_id()), 0);
        assert!(!knows(p.b.core(), p.vault));
        assert!(
            !p.a.core().vault().allow_relay(p.vault).unwrap(),
            "no consent"
        );
        p.shutdown().await;
    }

    #[tokio::test]
    async fn accept_needs_unlocked_and_a_valid_code() {
        let p = Pair::new();
        let (code, _) = p.invite();
        p.b.core().lock();
        assert!(matches!(
            p.b.invite().accept(&code).await,
            Err(Error::Locked)
        ));
        p.b.core().unlock(PAIRED_PASSWORD).unwrap();
        assert!(matches!(
            p.b.invite().accept("P2PASS1:NOPE").await,
            Err(Error::Schema(_))
        ));
        // A device does not join through itself.
        assert!(matches!(
            p.a.invite().accept(&code).await,
            Err(Error::JoinRejected)
        ));
        assert!(
            p.a.has_pending_invite(p.vault),
            "nothing reached the inviter"
        );
        p.shutdown().await;
    }

    // --- a fake inviter: what the joiner accepts ---

    /// What a fake inviter puts in `JoinAccepted`. `honest` builds what a real inviter sends;
    /// a test changes one part.
    struct Offer {
        chain: Vec<MemberRecord>,
        meta: Record,
        /// `vault_key || topic_key`, sealed to `seal_for`.
        key_material: Vec<u8>,
        seal_for: [u8; 32],
    }

    impl Offer {
        fn honest(host: &Core, vault: VaultId, joiner: PeerId, enc_key: [u8; 32]) -> Offer {
            let mut chain = host.store().members(vault).unwrap().0;
            chain.push(MemberRecord::sign(
                vault,
                joiner,
                enc_key,
                Role::Full,
                host.peek_stamp().unwrap(),
                host.identity(),
            ));
            let meta = host
                .store()
                .records_for_entry(vault, EntryId::VAULT_META)
                .unwrap()
                .remove(0);
            let vk = vault_key(host, vault);
            let key_material = [
                vk.as_bytes().as_slice(),
                crypto::topic_key(&vk).as_bytes().as_slice(),
            ]
            .concat();
            Offer {
                chain,
                meta,
                key_material,
                seal_for: enc_key,
            }
        }

        fn msg(&self) -> Msg {
            Msg::JoinAccepted {
                members: self
                    .chain
                    .iter()
                    .map(|r| ByteBuf::from(r.to_wire()))
                    .collect(),
                vault_meta_record: ByteBuf::from(self.meta.to_wire()),
                sealed: ByteBuf::from(crypto::seal_to(&self.seal_for, &self.key_material).unwrap()),
            }
        }
    }

    /// One change to an honest offer.
    type Tweak = Box<dyn FnOnce(&mut Offer)>;

    struct FakeJoin {
        _dir: TempDir,
        joiner: Core,
        result: crate::Result<VaultId>,
        acked: bool,
    }

    /// A new device joins `vault` of `host` through a fake inviter that plays `as_peer` and
    /// answers with the honest offer after `tweak`.
    async fn fake_join(
        host: &Core,
        vault: VaultId,
        as_peer: PeerId,
        tweak: impl FnOnce(&mut Offer),
    ) -> FakeJoin {
        let dir = tempfile::tempdir().unwrap();
        let joiner = set_up(dir.path());
        let (result, acked) = fake_join_on(&joiner, host, vault, as_peer, tweak).await;
        FakeJoin {
            _dir: dir,
            joiner,
            result,
            acked,
        }
    }

    /// `fake_join` with a device that exists. Returns the result of `finish` and whether a
    /// `JoinAck` came.
    async fn fake_join_on(
        joiner: &Core,
        host: &Core,
        vault: VaultId,
        as_peer: PeerId,
        tweak: impl FnOnce(&mut Offer),
    ) -> (crate::Result<VaultId>, bool) {
        let net = MemNetwork::new();
        let node = start(&net, joiner);
        let fake = net.transport(as_peer);
        let code = Invite {
            vault_id: vault,
            inviter: as_peer,
            addr_hints: vec![],
            secret: ByteArray::new([7; 32]),
            expires_at: 0,
        }
        .encode();
        let js = node.invite().accept(&code).await.unwrap();
        let (from, mut stream) = bounded("the joiner dials", fake.accept()).await.unwrap();
        assert_eq!(from, joiner.peer_id());
        let Ok(Msg::JoinRequest { enc_key, .. }) = wire::read_msg(&mut stream).await else {
            panic!("the first frame is a JoinRequest");
        };
        let mut offer = Offer::honest(host, vault, joiner.peer_id(), *enc_key);
        tweak(&mut offer);
        wire::write_msg(&mut stream, &offer.msg()).await.unwrap();
        let result = bounded("finish", js.finish()).await;
        let acked = matches!(
            bounded("the joiner ends", wire::read_msg(&mut stream)).await,
            Ok(Msg::JoinAck)
        );
        node.shutdown().await;
        (result, acked)
    }

    fn host() -> (TempDir, Core, VaultId) {
        let dir = tempfile::tempdir().unwrap();
        let host = set_up(dir.path());
        let vault = host.vault().create("Shared").unwrap();
        (dir, host, vault)
    }

    fn assert_refused(f: &FakeJoin, vault: VaultId, what: &str) {
        assert!(matches!(f.result, Err(Error::JoinRejected)), "{what}");
        assert!(!f.acked, "{what}: no JoinAck");
        assert!(!knows(&f.joiner, vault), "{what}: nothing stored");
        assert!(f.joiner.vault().list().unwrap().is_empty(), "{what}");
    }

    #[tokio::test]
    async fn fake_inviter_with_an_honest_offer_is_accepted() {
        // The harness of the next tests: unchanged, the join works.
        let (_dir, host, vault) = host();
        let f = fake_join(&host, vault, host.peer_id(), |_| {}).await;
        assert_eq!(f.result.unwrap(), vault);
        assert!(f.acked);
        assert_eq!(vault_names(&f.joiner), ["Shared"]);
    }

    #[tokio::test]
    async fn chain_without_inviter_rejected_by_joiner() {
        let (_dir, host, vault) = host();
        // Every record is valid, but the inviter the invite names is not in the chain.
        let f = fake_join(&host, vault, PeerId([0x99; 32]), |_| {}).await;
        assert_refused(&f, vault, "inviter not a member");
    }

    #[tokio::test]
    async fn chain_with_two_self_signed_records_rejected_by_joiner() {
        let (_dir, host, vault) = host();
        // Another device's self-signed record for the vault.
        let f = fake_join(&host, vault, host.peer_id(), |offer| {
            let x = DeviceIdentity::generate();
            let hlc = offer.chain[0].hlc;
            offer.chain.push(MemberRecord::sign(
                vault,
                x.peer_id(),
                x.enc_public(),
                Role::Full,
                hlc,
                &x,
            ));
        })
        .await;
        assert_refused(&f, vault, "a second self-signed record");
        // The genesis device signed itself in twice: both records are valid genesis records,
        // so only the count refuses the chain.
        let again = host.identity();
        let f = fake_join(&host, vault, host.peer_id(), |offer| {
            let mut hlc = offer.chain[0].hlc;
            hlc.counter += 1;
            offer.chain.push(MemberRecord::sign(
                vault,
                again.peer_id(),
                again.enc_public(),
                Role::Full,
                hlc,
                again,
            ));
        })
        .await;
        assert_refused(&f, vault, "the genesis record twice");
    }

    #[tokio::test]
    async fn rejoin_with_a_substituted_vault_key_is_rejected() {
        // The joiner holds the vault. The real genesis, a valid member, offers another vault
        // key with a VaultMeta record under that key: every chain check passes, but v1 has no
        // key rotation, so the key must be the one the joiner holds.
        let (_dir, host, vault) = host();
        let f = fake_join(&host, vault, host.peer_id(), |_| {}).await;
        assert_eq!(f.result.as_ref().unwrap(), &vault);
        let mine = f.joiner.entry().save(vault, &login("mine")).unwrap();
        let wrapped = f.joiner.store().wrapped_keys(0).unwrap();
        let topics = f.joiner.vault_topics().unwrap();
        let (result, acked) = fake_join_on(&f.joiner, &host, vault, host.peer_id(), |o| {
            let other = VaultKey::from_bytes([0x42; 32]);
            let meta = Entry {
                entry_id: EntryId::VAULT_META,
                folder: None,
                created_at: 1,
                updated_at: 1,
                deleted: false,
                body: EntryBody::VaultMeta(VaultMeta {
                    name: "Substituted".into(),
                    created_by: host.peer_id(),
                    created_at: 1,
                }),
            };
            let hlc = o.chain[0].hlc;
            o.meta = foreign_record(host.identity(), vault, &meta, hlc, 1000, None, &other);
            o.key_material = [
                other.as_bytes().as_slice(),
                crypto::topic_key(&other).as_bytes().as_slice(),
            ]
            .concat();
        })
        .await;
        assert!(matches!(result, Err(Error::JoinRejected)));
        assert!(!acked);
        assert!(
            f.joiner.entry().get(vault, mine).is_ok(),
            "the key in memory stays"
        );
        assert_eq!(f.joiner.store().wrapped_keys(0).unwrap(), wrapped);
        assert_eq!(f.joiner.vault_topics().unwrap(), topics);
        assert_eq!(vault_names(&f.joiner), ["Shared"]);
        // The stored state too: after a lock and an unlock the entry still opens.
        f.joiner.lock();
        f.joiner.unlock(PAIRED_PASSWORD).unwrap();
        assert!(f.joiner.entry().get(vault, mine).is_ok());
    }

    #[tokio::test]
    async fn joiner_keeps_the_genesis_it_pinned() {
        // The joiner holds the vault already. An offer for the same vault id from another
        // genesis is refused, and the vault it holds stays as it was (its key too).
        let (_dir, host, vault) = host();
        let f = fake_join(&host, vault, host.peer_id(), |_| {}).await;
        assert_eq!(f.result.as_ref().unwrap(), &vault);
        let mine = f.joiner.entry().save(vault, &login("mine")).unwrap();
        let impostor = DeviceIdentity::generate();
        let (result, acked) = fake_join_on(&f.joiner, &host, vault, impostor.peer_id(), |o| {
            // A complete, valid chain and vault of `impostor`, under the same vault id.
            let joiner = o.chain.last().unwrap().member;
            let hlc = o.chain[0].hlc;
            let vk = VaultKey::from_bytes([0x42; 32]);
            let enc = o.seal_for;
            o.chain = vec![
                MemberRecord::sign(
                    vault,
                    impostor.peer_id(),
                    impostor.enc_public(),
                    Role::Full,
                    hlc,
                    &impostor,
                ),
                MemberRecord::sign(vault, joiner, enc, Role::Full, hlc, &impostor),
            ];
            let meta = Entry {
                entry_id: EntryId::VAULT_META,
                folder: None,
                created_at: 1,
                updated_at: 1,
                deleted: false,
                body: EntryBody::VaultMeta(VaultMeta {
                    name: "Impostor".into(),
                    created_by: impostor.peer_id(),
                    created_at: 1,
                }),
            };
            o.meta = foreign_record(&impostor, vault, &meta, hlc, 1, None, &vk);
            o.key_material = [
                vk.as_bytes().as_slice(),
                crypto::topic_key(&vk).as_bytes().as_slice(),
            ]
            .concat();
        })
        .await;
        assert!(matches!(result, Err(Error::JoinRejected)));
        assert!(!acked);
        assert_eq!(
            f.joiner.store().vault_genesis(vault).unwrap(),
            Some(host.peer_id())
        );
        assert!(
            f.joiner.entry().get(vault, mine).is_ok(),
            "the vault key stays"
        );
        assert_eq!(vault_names(&f.joiner), ["Shared"]);
    }

    #[tokio::test]
    async fn joiner_refuses_a_bad_offer() {
        let (_dir, host, vault) = host();
        let vk = vault_key(&host, vault);
        let stranger = DeviceIdentity::generate();
        let meta_entry = Entry {
            entry_id: EntryId::VAULT_META,
            folder: None,
            created_at: 1,
            updated_at: 1,
            deleted: false,
            body: EntryBody::VaultMeta(VaultMeta {
                name: "Fake".into(),
                created_by: stranger.peer_id(),
                created_at: 1,
            }),
        };
        let hlc = host.peek_stamp().unwrap();
        let by_stranger = foreign_record(&stranger, vault, &meta_entry, hlc, 1, None, &vk);
        let a_login = foreign_record(host.identity(), vault, &login("x"), hlc, 9, None, &vk);
        let tweaks: Vec<(&str, Tweak)> = vec![
            ("wrong topic key", Box::new(|o| o.key_material[63] ^= 1)),
            (
                "short key material",
                Box::new(|o| {
                    o.key_material.pop();
                }),
            ),
            (
                "sealed to another key",
                Box::new(|o| o.seal_for = fresh_enc_key()),
            ),
            (
                "bad signature in the chain",
                Box::new(|o| {
                    let last = o.chain.len() - 1;
                    o.chain[last].sig[0] ^= 1;
                }),
            ),
            (
                "joiner not in the chain",
                Box::new(|o| {
                    o.chain.pop();
                }),
            ),
            (
                "record of another vault",
                Box::new(move |o| {
                    let mut other = o.chain[0].clone();
                    other.vault_id = VaultId([8; 32]);
                    o.chain.push(other);
                }),
            ),
            (
                "meta by a non-member",
                Box::new(move |o| o.meta = by_stranger),
            ),
            (
                "meta that is not VaultMeta",
                Box::new(move |o| o.meta = a_login),
            ),
            (
                "meta with a bad signature",
                Box::new(|o| o.meta.sig[0] ^= 1),
            ),
        ];
        for (what, tweak) in tweaks {
            let f = fake_join(&host, vault, host.peer_id(), tweak).await;
            assert_refused(&f, vault, what);
        }
    }
}
