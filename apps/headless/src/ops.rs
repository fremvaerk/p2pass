//! The operations of an unlocked session (design §4.4, §4.4a, §4.5, §4.8): `invite` (the restore
//! of a new device) and `join` (this node joins a vault of another device). Each runs as the
//! session's worker task and talks to its connection through a [`Link`]: replies go out on
//! `replies`, the client's answers come in on `answers`, and `cancel` ends the operation
//! cooperatively (the session's cleanup, `session.rs`). The return value is the last reply.

use std::time::Duration;

use p2pass_core::{
    CoreEvent, Error, Invite, InviteTicket, JoinRequestId, Node, OwnVector, PeerId, Transport,
    TransportError, VaultId, covers,
};
use tokio::sync::broadcast::{
    self,
    error::{RecvError, TryRecvError},
};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::proto::{ErrorKind, Reply};
use crate::session::CancelReason;
use p2pass_core::ipc::HexSecret;

/// The reasons of `NotSyncedYet` (copy texts of the plan).
pub const NOT_CONFIRMED: &str =
    "the new device has not confirmed all records yet; check it before you trust the restore";
pub const NO_KEY: &str = "the new device may not have received the key; create a new invite";
pub const FORKED: &str = "a forked device in this vault; a full copy is not possible";
/// The node's own copy cannot be named by a version vector: a record past a gap (an
/// interrupted checkpoint) or a damaged row (finding F1, design §4.4).
pub const GAPS: &str = "the node's copy of this vault has gaps; a full copy cannot be proven";
pub const FIRST_SYNC: &str = "the first sync has not completed yet; the service goes on syncing";
/// The session ended after the "allow": the core may have admitted the device (finding K4).
pub const SESSION_ENDED: &str =
    "the session ended before the new device confirmed its records; check the new device";

/// The reason of a cancel without its own reason (a dropped session).
const ENDED: &str = "the session ended";
/// How often the restore proof and the first sync are checked.
const POLL: Duration = Duration::from_secs(1);
/// An invite that nobody uses is over after this (the core's invite timer).
const INVITE_WAIT: Duration = Duration::from_secs(10 * 60);
/// After an "allow", the new member shows within this time, or the join admitted nothing.
const ADMIT_WAIT: Duration = Duration::from_secs(60);
/// The answer to a join dialog: the core's confirm timeout (2 minutes), so a lost
/// `JoinConfirmClosed` cannot keep the operation waiting until the session limit.
const ANSWER_WAIT: Duration = Duration::from_secs(120);
/// The proof reads at most this many queued events before a check (finding P2): a stream of
/// events cannot keep it from its deadline, and a queued close still wins over a proof.
const EVENT_BATCH: usize = 64;
/// The first sync of a joined vault (design §4.4 `join`).
pub const FIRST_SYNC_WAIT: Duration = Duration::from_secs(120);

/// A client's answer that the connection hands to the running operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    Confirm { request: u64, allow: bool },
    RelayConsent { yes: bool },
}

/// The operation's side of its connection.
pub struct Link {
    /// Replies to send now, in order. Unbounded: an operation never waits for its connection,
    /// so a cleanup that waits for the operation cannot wait on a full channel.
    pub replies: mpsc::UnboundedSender<Reply>,
    pub answers: mpsc::Receiver<Answer>,
    /// A reason, or a dropped sender: the session ends; clean up and return.
    pub cancel: watch::Receiver<CancelReason>,
}

/// The connection's side of a [`Link`].
pub struct LinkEnd {
    pub replies: mpsc::UnboundedReceiver<Reply>,
    pub answers: mpsc::Sender<Answer>,
}

/// A new link whose operation stops on `cancel`.
pub fn link(cancel: watch::Receiver<CancelReason>) -> (Link, LinkEnd) {
    let (reply_tx, reply_rx) = mpsc::unbounded_channel();
    let (answer_tx, answer_rx) = mpsc::channel(4);
    (
        Link {
            replies: reply_tx,
            answers: answer_rx,
            cancel,
        },
        LinkEnd {
            replies: reply_rx,
            answers: answer_tx,
        },
    )
}

/// Waits for the cancel and returns its reason.
async fn cancelled(cancel: &mut watch::Receiver<CancelReason>) -> &'static str {
    match cancel.wait_for(Option::is_some).await {
        Ok(reason) => reason.unwrap_or(ENDED),
        Err(_) => ENDED,
    }
}

fn error(kind: ErrorKind, message: impl Into<String>) -> Reply {
    Reply::Error {
        kind,
        message: message.into(),
    }
}

fn failed(message: impl Into<String>) -> Reply {
    error(ErrorKind::Failed, message)
}

fn not_synced(reason: &str) -> Reply {
    Reply::NotSyncedYet {
        reason: reason.into(),
    }
}

fn not_admitted() -> Reply {
    error(ErrorKind::Denied, "the device was not admitted")
}

/// A reply that the connection may no longer take: the session ends then, and the cancel
/// follows.
fn say(replies: &mpsc::UnboundedSender<Reply>, reply: Reply) {
    let _ = replies.send(reply);
}

/// `invite` (design §4.4, §4.5): an invite for `vault`, the confirm of the join that uses it,
/// and the restore proof. The last reply is `Synced`, `NotSyncedYet`, or an error ("not
/// admitted").
///
/// The joiner is the `peer` of the `JoinConfirm` that this session confirmed (ruling R15): the
/// device that the transport authenticated on the join stream. The restore target is the
/// node's version vector at the "allow"; only a `VersionVector` from that joiner that covers it
/// is proof, read from `sync_health()` every second until `sync_wait` after the admit. A member
/// that another device admits, or that arrives through sync, during the invite counts for
/// nothing. Only a vector that the node received after the "allow" counts (finding N1): a
/// device that left and joins again keeps its old vector on the node, from before the leave.
/// "After" is the node's observation number (`Node::observation_mark`, finding F2), not the
/// wall time, so a step back of the clock cannot let the old vector pass. A target that does
/// not name every record of the node (`OwnVector::complete`, finding F1) never gives `Synced`.
pub async fn invite<T: Transport>(
    node: Node<T>,
    vault: VaultId,
    sync_wait: Duration,
    link: Link,
) -> Reply {
    invite_with(node, vault, sync_wait, ANSWER_WAIT, link).await
}

/// [`invite`] with the bound of the answer to the join dialog (a test seam, finding N2).
async fn invite_with<T: Transport>(
    node: Node<T>,
    vault: VaultId,
    sync_wait: Duration,
    answer_wait: Duration,
    link: Link,
) -> Reply {
    let Link {
        replies,
        mut answers,
        mut cancel,
    } = link;
    let core = node.core();
    match core.vault().members(vault) {
        Ok(_) => {}
        Err(Error::NotFound) => return error(ErrorKind::NotFound, "no such vault on this device"),
        Err(e) => return failed(format!("read the members of the vault: {e}")),
    }
    // Subscribed before the invite exists, so no event of its join is missed.
    let mut events = core.events();
    let InviteTicket { code, expires_at } = match node.invite().create(vault) {
        Ok(ticket) => ticket,
        Err(e) => return failed(format!("create the invite: {e}")),
    };
    // Design §4.4: the plain `String` of the code is never kept.
    let code = Zeroizing::new(code);
    say(
        &replies,
        Reply::InviteCode {
            code: HexSecret::encode(&code),
            expires_at,
        },
    );
    info!("vault {}: invite created", vault.to_hex());
    let steps = InviteSteps {
        node: &node,
        vault,
        answer_wait,
        replies: &replies,
        answers: &mut answers,
        cancel: &mut cancel,
        events: &mut events,
    };
    let out = steps.run(sync_wait).await;
    cancel_invite(&node, code, expires_at);
    match &out {
        Reply::Synced => info!("vault {}: restore confirmed", vault.to_hex()),
        Reply::NotSyncedYet { reason } => {
            info!("vault {}: not synced yet: {reason}", vault.to_hex());
        }
        _ => info!("vault {}: nobody was admitted", vault.to_hex()),
    }
    out
}

/// Burns the invite of `code` if nobody claimed it (a claimed invite is gone already), and
/// zeroizes the code.
fn cancel_invite<T: Transport>(node: &Node<T>, mut code: Zeroizing<String>, expires_at: u64) {
    // The buffer moves into the ticket and back out; it is never copied.
    let mut ticket = InviteTicket {
        code: std::mem::take(&mut *code),
        expires_at,
    };
    node.invite().cancel(&ticket);
    ticket.code.zeroize();
}

/// The join dialog that this invite opened: its request and the joiner.
struct Dialog {
    request: JoinRequestId,
    /// The joining device as the transport authenticated it (`JoinConfirm.peer`).
    joiner: PeerId,
    /// For `JoinAdmittedNoAck`, which names the device and the vault only by their names.
    device_name: String,
    vault_name: String,
}

impl Dialog {
    fn no_ack_of(&self, event: &CoreEvent) -> bool {
        matches!(
            event,
            CoreEvent::JoinAdmittedNoAck { device_name, vault_name }
                if *device_name == self.device_name && *vault_name == self.vault_name
        )
    }
}

/// What an event means for the proof of `dialog`: the request's close ends it with "not
/// admitted", the no-ack of its join with "may not have received the key".
fn proof_event(dialog: &Dialog, event: &CoreEvent) -> Option<Reply> {
    match event {
        CoreEvent::JoinConfirmClosed { request } if *request == dialog.request => {
            Some(not_admitted())
        }
        e if dialog.no_ack_of(e) => Some(not_synced(NO_KEY)),
        _ => None,
    }
}

/// The queued events, read by [`InviteSteps::queued`].
enum Queued {
    /// None is left.
    Empty,
    /// `EVENT_BATCH` were read and more wait.
    More,
    /// One of them ends the proof.
    End(Reply),
}

/// The restore target of an invite, taken at the "allow".
struct Target {
    /// The node's own vector: the records that the joiner must cover.
    own: OwnVector,
    /// `Node::observation_mark` at the "allow": only a later vector is proof.
    mark: u64,
}

/// The waits of one invite, after it was created.
struct InviteSteps<'a, T: Transport> {
    node: &'a Node<T>,
    vault: VaultId,
    /// `ANSWER_WAIT`, shorter in a test.
    answer_wait: Duration,
    replies: &'a mpsc::UnboundedSender<Reply>,
    answers: &'a mut mpsc::Receiver<Answer>,
    cancel: &'a mut watch::Receiver<CancelReason>,
    events: &'a mut broadcast::Receiver<CoreEvent>,
}

impl<T: Transport> InviteSteps<'_, T> {
    async fn run(mut self, sync_wait: Duration) -> Reply {
        let dialog = match self.dialog().await {
            Ok(dialog) => dialog,
            Err(reply) => return reply,
        };
        // Before the answer, so the admit cannot have run yet.
        let was_member = self.is_member(dialog.joiner);
        match self.answer(dialog.request).await {
            Ok(true) => {}
            Ok(false) => return not_admitted(),
            Err(reply) => return reply,
        }
        // N1, F2: only a vector recorded after this mark proves the restore. The restore
        // target: the node's records at the "allow".
        let mark = self.node.observation_mark();
        let own = match self.node.own_vector(self.vault) {
            Ok(own) => own,
            Err(e) => return failed(format!("read the version vector: {e}")),
        };
        let target = Target { own, mark };
        // P1: a member already (it left and joins again) shows nothing new in the store, and no
        // event names its admit: no separate `Admitted`. The proof alone decides ("admitted,
        // synced" from a vector after the allow, "not admitted" on the request's close).
        if !was_member {
            if let Err(reply) = self.admitted(&dialog).await {
                return reply;
            }
            say(self.replies, Reply::Admitted);
            info!(
                "vault {}: admitted device {}",
                self.vault.to_hex(),
                dialog.joiner.to_hex()
            );
        }
        self.proof(&dialog, &target, sync_wait).await
    }

    /// Until a device that holds the invite asks to join this vault: `JoinRequested`.
    async fn dialog(&mut self) -> Result<Dialog, Reply> {
        let over = Instant::now() + INVITE_WAIT;
        loop {
            tokio::select! {
                reason = cancelled(self.cancel) => return Err(failed(reason)),
                () = sleep_until(over) => {
                    return Err(failed("nobody used the invite within 10 minutes"));
                }
                event = self.events.recv() => match event {
                    Ok(CoreEvent::JoinConfirm {
                        request,
                        vault,
                        peer,
                        device_name,
                        vault_name,
                        sas,
                        relayed,
                    }) if vault == self.vault => {
                        say(self.replies, Reply::JoinRequested {
                            request: request.0,
                            device_name: device_name.clone(),
                            sas: sas.to_string(),
                            relayed,
                        });
                        return Ok(Dialog {
                            request,
                            joiner: peer,
                            device_name,
                            vault_name,
                        });
                    }
                    Ok(_) => {}
                    Err(RecvError::Lagged(n)) => warn!("{n} core events missed"),
                    Err(RecvError::Closed) => return Err(failed("the core stopped")),
                },
                // Nothing to answer yet.
                Some(_) = self.answers.recv() => {}
            }
        }
    }

    /// The client's answer to `request` (rule 3: an answer to another request is ignored),
    /// within the core's 2 minutes. `Err` ends the invite. An answer that is ready together
    /// with the cancel counts: the client gave it. The events come last, so they cannot keep
    /// the answer, the cancel or the deadline waiting; a close that is still queued after an
    /// "allow" ends the next step.
    async fn answer(&mut self, request: JoinRequestId) -> Result<bool, Reply> {
        let over = Instant::now() + self.answer_wait;
        loop {
            tokio::select! {
                biased;
                Some(answer) = self.answers.recv() => match answer {
                    Answer::Confirm { request: r, allow } if r == request.0 => {
                        self.node.invite().confirm(request, allow);
                        return Ok(allow);
                    }
                    _ => {}
                },
                reason = cancelled(self.cancel) => {
                    // Declines the open dialog (a lock follows and would close it too).
                    self.node.invite().confirm(request, false);
                    return Err(failed(reason));
                }
                () = sleep_until(over) => {
                    self.node.invite().confirm(request, false);
                    return Err(not_admitted());
                }
                event = self.events.recv() => match event {
                    // The joiner went away, or the dialog's 2 minutes passed.
                    Ok(CoreEvent::JoinConfirmClosed { request: r }) if r == request => {
                        return Err(not_admitted());
                    }
                    Ok(_) => {}
                    Err(RecvError::Lagged(n)) => warn!("{n} core events missed"),
                    Err(RecvError::Closed) => return Err(failed("the core stopped")),
                },
            }
        }
    }

    /// After the "allow", for a joiner that was no member: waits until it is a valid member
    /// of the vault (a fact of the store). The request's `JoinConfirmClosed` (an "allow" that
    /// admitted nothing) ends it with "not admitted".
    async fn admitted(&mut self, dialog: &Dialog) -> Result<(), Reply> {
        let by = Instant::now() + ADMIT_WAIT;
        loop {
            if self.is_member(dialog.joiner) {
                return Ok(());
            }
            tokio::select! {
                biased;
                // The core may have admitted the device (K4).
                _ = cancelled(self.cancel) => return Err(not_synced(SESSION_ENDED)),
                () = sleep_until(by) => {
                    return Err(failed("the new device did not appear as a member of the vault"));
                }
                event = self.events.recv() => match event {
                    // An "allow" that admitted nothing (R10).
                    Ok(CoreEvent::JoinConfirmClosed { request: r }) if r == dialog.request => {
                        return Err(not_admitted());
                    }
                    Ok(e) if dialog.no_ack_of(&e) => {
                        say(self.replies, Reply::Admitted);
                        return Err(not_synced(NO_KEY));
                    }
                    // `VaultsChanged`, or anything: the loop reads the members again.
                    Ok(_) => {}
                    Err(RecvError::Lagged(n)) => warn!("{n} core events missed"),
                    Err(RecvError::Closed) => return Err(failed("the core stopped")),
                },
            }
        }
    }

    fn is_member(&self, peer: PeerId) -> bool {
        match self.node.core().vault().members(self.vault) {
            Ok(members) => members.iter().any(|m| m.peer == peer),
            Err(e) => {
                warn!("read the members of the vault: {e}");
                false
            }
        }
    }

    /// The restore proof: a vector of the joiner, recorded after `target.mark`, that covers
    /// `target.own`, within `sync_wait`. The request's `JoinConfirmClosed` ends it with "not
    /// admitted". The cancel and the deadline come before the events (P2); each check of the
    /// proof first reads the queued events (at most `EVENT_BATCH`), so a queued close wins
    /// over a proof.
    async fn proof(&mut self, dialog: &Dialog, target: &Target, sync_wait: Duration) -> Reply {
        let over = Instant::now() + sync_wait;
        let mut poll = interval(POLL);
        poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = cancelled(self.cancel) => return not_synced(SESSION_ENDED),
                () = sleep_until(over) => {
                    return if self.forked() {
                        not_synced(FORKED)
                    } else if !target.own.complete {
                        not_synced(GAPS)
                    } else {
                        not_synced(NOT_CONFIRMED)
                    };
                }
                _ = poll.tick() => match self.queued(dialog) {
                    Queued::End(reply) => return reply,
                    // More events wait: the next pass reads them first.
                    Queued::More => {}
                    Queued::Empty => {
                        if let Some(reply) = self.proven(dialog.joiner, target) {
                            return reply;
                        }
                    }
                },
                event = self.events.recv() => match event {
                    Ok(e) => {
                        if let Some(reply) = proof_event(dialog, &e) {
                            return reply;
                        }
                    }
                    Err(RecvError::Lagged(n)) => warn!("{n} core events missed"),
                    Err(RecvError::Closed) => return not_synced(NOT_CONFIRMED),
                },
            }
        }
    }

    /// Reads the events that are queued now, at most `EVENT_BATCH`.
    fn queued(&mut self, dialog: &Dialog) -> Queued {
        for _ in 0..EVENT_BATCH {
            match self.events.try_recv() {
                Ok(e) => {
                    if let Some(reply) = proof_event(dialog, &e) {
                        return Queued::End(reply);
                    }
                }
                Err(TryRecvError::Lagged(n)) => warn!("{n} core events missed"),
                Err(TryRecvError::Empty) => return Queued::Empty,
                Err(TryRecvError::Closed) => return Queued::End(not_synced(NOT_CONFIRMED)),
            }
        }
        Queued::More
    }

    /// `Synced` (or the fork or gaps reason) once a vector of `joiner` that the node recorded
    /// after `target.mark` covers `target.own`.
    fn proven(&self, joiner: PeerId, target: &Target) -> Option<Reply> {
        let health = match self.node.sync_health() {
            Ok(health) => health,
            Err(e) => {
                warn!("read the sync health: {e}");
                return None;
            }
        };
        let v = health.into_iter().find(|v| v.vault == self.vault)?;
        let covered = v.members.iter().any(|m| {
            m.peer == joiner
                && m.last_vector
                    .as_ref()
                    .is_some_and(|lv| lv.seq > target.mark && covers(&lv.marks, &target.own.marks))
        });
        if !covered {
            return None;
        }
        // A forked author's records stop below its fork: no device can have a full copy. A
        // record past a gap or a damaged row is not in the target: covering it proves nothing
        // of those records.
        Some(if !v.forked.is_empty() {
            not_synced(FORKED)
        } else if !target.own.complete {
            not_synced(GAPS)
        } else {
            Reply::Synced
        })
    }

    fn forked(&self) -> bool {
        self.node.sync_health().is_ok_and(|health| {
            health
                .iter()
                .any(|v| v.vault == self.vault && !v.forked.is_empty())
        })
    }
}

/// `join` (design §4.4, §4.8): this node joins the vault of the invite `code`. Direct first;
/// when only a relayed path exists, `RelayConsentNeeded`, and `accept_relayed` after a yes.
/// `Sas`, then `Joined`; then "Allow relayed sync" goes on for the vault (§4.6), and the last
/// reply says whether the first sync with the inviter completed (bounded).
pub async fn join<T: Transport>(node: Node<T>, mut code: Zeroizing<String>, link: Link) -> Reply {
    let Link {
        replies,
        mut answers,
        mut cancel,
    } = link;
    // The inviter, for the first-sync wait. `Invite` zeroizes its secret when it drops.
    let inviter = match Invite::decode(&code) {
        Ok(invite) => invite.inviter,
        Err(_) => return failed("this is not an invite code"),
    };
    let accepted = tokio::select! {
        reason = cancelled(&mut cancel) => return failed(reason),
        accepted = node.invite().accept(&code) => accepted,
    };
    let session = match accepted {
        Ok(session) => session,
        // No request went out, so the same code is safe to use again (§4.8 step 1).
        Err(Error::RelayConsentRequired) => {
            say(&replies, Reply::RelayConsentNeeded);
            let yes = loop {
                tokio::select! {
                    reason = cancelled(&mut cancel) => return failed(reason),
                    answer = answers.recv() => match answer {
                        Some(Answer::RelayConsent { yes }) => break yes,
                        Some(Answer::Confirm { .. }) => {}
                        None => return failed(ENDED),
                    },
                }
            };
            if !yes {
                return error(
                    ErrorKind::Denied,
                    "no join: only a relayed path is available, and the relay was declined",
                );
            }
            let accepted = tokio::select! {
                reason = cancelled(&mut cancel) => return failed(reason),
                accepted = node.invite().accept_relayed(&code) => accepted,
            };
            match accepted {
                Ok(session) => session,
                Err(e) => return join_error(&e),
            }
        }
        Err(e) => return join_error(&e),
    };
    // The last `accept*` is done.
    code.zeroize();
    drop(code);
    say(
        &replies,
        Reply::Sas {
            sas: session.sas().to_string(),
        },
    );
    // Dropping `finish` on a cancel ends the join stream: the inviter's dialog closes.
    let joined = tokio::select! {
        reason = cancelled(&mut cancel) => return failed(reason),
        joined = session.finish() => joined,
    };
    let vault = match joined {
        Ok(vault) => vault,
        Err(e) => return join_error(&e),
    };
    info!("joined vault {}", vault.to_hex());
    say(
        &replies,
        Reply::Joined {
            vault: vault.to_hex(),
        },
    );
    // §4.6: relayed sync is on for every vault that the node joins.
    if let Err(e) = node.core().vault().set_allow_relay(vault, true) {
        warn!("vault {}: turn on relayed sync: {e}", vault.to_hex());
    }
    let over = Instant::now() + FIRST_SYNC_WAIT;
    let mut poll = interval(POLL);
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = cancelled(&mut cancel) => return not_synced(FIRST_SYNC),
            () = sleep_until(over) => return not_synced(FIRST_SYNC),
            _ = poll.tick() => {
                if received_all(&node, vault, inviter) {
                    return Reply::Synced;
                }
            }
        }
    }
}

/// The node held every record that `peer` offered at least once.
fn received_all<T: Transport>(node: &Node<T>, vault: VaultId, peer: PeerId) -> bool {
    node.sync_health().is_ok_and(|health| {
        health.iter().any(|v| {
            v.vault == vault
                && v.members
                    .iter()
                    .any(|m| m.peer == peer && m.received_all_at.is_some())
        })
    })
}

fn join_error(e: &Error) -> Reply {
    match e {
        // One error for every refusal (no oracle, §6).
        Error::JoinRejected => error(
            ErrorKind::Denied,
            "the other device did not admit this device; create a new invite",
        ),
        Error::Schema(_) => failed("this is not an invite code"),
        // The request went out on a direct path that then moved to a relay, or a direct-only
        // join's path moved while it waited (design §4.8 step 1): the inviter may have burned
        // the invite, and a new one may go through the relay with consent.
        Error::Transport(TransportError::RelayOnly) => {
            failed("the connection moved to a relay; create a new invite and try again")
        }
        e => failed(format!("the join failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use p2pass_core::model::{Entry, EntryBody, Login};
    use p2pass_core::testutil::{
        PAIRED_PASSWORD, TEST_NOW_MS, core_in, foreign_record, insert_foreign_record,
        second_member, try_insert_foreign_record, vault_key,
    };
    use p2pass_core::transport::mem::{MemNetwork, MemTransport};
    use p2pass_core::{
        Core, CoreEvent, FolderFilter, Hlc, JoinRequestId, NodeOptions, PathKind, PeerId, Sas,
        covers,
    };
    use tokio::sync::broadcast::{self, error::RecvError};
    use tokio::time::{Instant, timeout};

    use super::*;

    /// The bound of every wait on the network.
    const WAIT: Duration = Duration::from_secs(60);
    /// The node's re-check interval (`service::NODE_RECHECK`).
    const SLOW: Duration = Duration::from_secs(6 * 60);
    /// The new device's re-check interval: its vector reaches the node soon after a transfer.
    const FAST: Duration = Duration::from_secs(1);

    struct Dev {
        _dir: tempfile::TempDir,
        node: Node<MemTransport>,
        /// The manual clock of the core (wall ms).
        clock: Arc<AtomicU64>,
    }

    impl Dev {
        fn core(&self) -> &Core {
            self.node.core()
        }

        fn id(&self) -> PeerId {
            self.core().peer_id()
        }

        fn titles(&self, vault: VaultId) -> Vec<(String, Option<String>)> {
            let mut list: Vec<_> = self
                .core()
                .entry()
                .list(vault, FolderFilter::All)
                .unwrap()
                .into_iter()
                .map(|e| (e.title, e.username))
                .collect();
            list.sort();
            list
        }

        async fn stop(self) {
            timeout(WAIT, self.node.shutdown())
                .await
                .expect("the node stops");
        }
    }

    /// A set-up, unlocked device on `net` (`KdfParams::TEST`, a manual clock).
    fn dev(net: &MemNetwork, recheck_after: Duration) -> Dev {
        let dir = tempfile::tempdir().unwrap();
        let (core, _, clock) = core_in(dir.path());
        core.setup(PAIRED_PASSWORD).unwrap();
        let transport = net.transport(core.peer_id());
        let node = Node::start_with(core, transport, NodeOptions { recheck_after });
        Dev {
            _dir: dir,
            node,
            clock,
        }
    }

    fn login(title: &str) -> Entry {
        Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: format!("{title}-user"),
            password: "pw".into(),
            urls: vec![],
            totp_secret: None,
            notes: String::new(),
        }))
    }

    /// A vault "Shared" on `d` with one login per title.
    fn shared_vault(d: &Dev, titles: &[&str]) -> VaultId {
        let vault = d.core().vault().create("Shared").unwrap();
        for t in titles {
            d.core().entry().save(vault, &login(t)).unwrap();
        }
        vault
    }

    /// A link with the test as the connection; the third value cancels.
    fn test_link() -> (Link, LinkEnd, watch::Sender<CancelReason>) {
        let (cancel, cancelled) = watch::channel(None);
        let (link, end) = link(cancelled);
        (link, end, cancel)
    }

    async fn next(end: &mut LinkEnd) -> Reply {
        timeout(WAIT, end.replies.recv())
            .await
            .expect("no reply in time")
            .expect("the operation ended")
    }

    async fn outcome(op: tokio::task::JoinHandle<Reply>) -> Reply {
        timeout(WAIT, op)
            .await
            .expect("the operation did not end")
            .unwrap()
    }

    /// The next `JoinConfirm` on an inviter's events: request, code, relayed.
    async fn join_confirm(
        events: &mut broadcast::Receiver<CoreEvent>,
    ) -> (JoinRequestId, Sas, bool) {
        timeout(WAIT, async {
            loop {
                match events.recv().await {
                    Ok(CoreEvent::JoinConfirm {
                        request,
                        sas,
                        relayed,
                        ..
                    }) => return (request, sas, relayed),
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => panic!("events closed"),
                }
            }
        })
        .await
        .expect("no JoinConfirm")
    }

    /// The invite op on `n` up to `Admitted`, with `c` joining: returns the op. When
    /// `cut_after_join`, the path turns relayed as soon as the join is done, so no session of
    /// the vault can run (neither side allows relayed sync).
    async fn admit(
        net: &MemNetwork,
        n: &Dev,
        c: &Dev,
        vault: VaultId,
        sync_wait: Duration,
        cut_after_join: bool,
    ) -> (
        tokio::task::JoinHandle<Reply>,
        LinkEnd,
        watch::Sender<CancelReason>,
    ) {
        let (op, mut end, cancel) = allow_join(net, n, c, vault, sync_wait, cut_after_join).await;
        assert_eq!(next(&mut end).await, Reply::Admitted);
        (op, end, cancel)
    }

    /// [`admit`] up to the "allow" and the cut, without the `Admitted` reply.
    async fn allow_join(
        net: &MemNetwork,
        n: &Dev,
        c: &Dev,
        vault: VaultId,
        sync_wait: Duration,
        cut_after_join: bool,
    ) -> (
        tokio::task::JoinHandle<Reply>,
        LinkEnd,
        watch::Sender<CancelReason>,
    ) {
        let (link, mut end, cancel) = test_link();
        let op = tokio::spawn(invite(n.node.clone(), vault, sync_wait, link));
        let Reply::InviteCode { code, .. } = next(&mut end).await else {
            panic!("no invite code");
        };
        let code = code.decode().unwrap();
        let session = timeout(WAIT, c.node.invite().accept(&code))
            .await
            .unwrap()
            .unwrap();
        let Reply::JoinRequested {
            request,
            sas,
            relayed,
            device_name,
        } = next(&mut end).await
        else {
            panic!("no JoinRequested");
        };
        assert_eq!(sas, session.sas().to_string());
        assert_eq!(device_name, "test device");
        assert!(!relayed);
        end.answers
            .send(Answer::Confirm {
                request,
                allow: true,
            })
            .await
            .unwrap();
        let joined = timeout(WAIT, session.finish()).await.unwrap().unwrap();
        if cut_after_join {
            net.set_path(n.id(), c.id(), PathKind::Relayed);
        }
        assert_eq!(joined, vault);
        (op, end, cancel)
    }

    /// `InviteSteps::run` on `n` that reads the events of `events` instead of the core's, so a
    /// test decides their order.
    fn steps_on(
        n: &Dev,
        vault: VaultId,
        sync_wait: Duration,
        mut events: broadcast::Receiver<CoreEvent>,
    ) -> (
        tokio::task::JoinHandle<Reply>,
        LinkEnd,
        watch::Sender<CancelReason>,
    ) {
        let (link, end, cancel) = test_link();
        let node = n.node.clone();
        let op = tokio::spawn(async move {
            let Link {
                replies,
                mut answers,
                mut cancel,
            } = link;
            let steps = InviteSteps {
                node: &node,
                vault,
                answer_wait: WAIT,
                replies: &replies,
                answers: &mut answers,
                cancel: &mut cancel,
                events: &mut events,
            };
            steps.run(sync_wait).await
        });
        (op, end, cancel)
    }

    /// A `JoinConfirm` of request 1 from `peer` (for [`steps_on`]; the core has no such dialog,
    /// so the "allow" changes nothing there).
    fn confirm_of(vault: VaultId, peer: PeerId) -> CoreEvent {
        CoreEvent::JoinConfirm {
            request: JoinRequestId(1),
            vault,
            peer,
            device_name: "member".into(),
            vault_name: "Shared".into(),
            sas: Sas(123_456),
            relayed: false,
        }
    }

    /// Up to the "allow" of request 1 through [`steps_on`]; then lets the operation run on.
    async fn allowed(
        end: &mut LinkEnd,
        tx: &broadcast::Sender<CoreEvent>,
        vault: VaultId,
        peer: PeerId,
    ) {
        tx.send(confirm_of(vault, peer)).unwrap();
        assert!(matches!(
            next(end).await,
            Reply::JoinRequested { request: 1, .. }
        ));
        end.answers
            .send(Answer::Confirm {
                request: 1,
                allow: true,
            })
            .await
            .unwrap();
        // This current-thread runtime runs the operation here: it takes the answer.
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
    }

    /// Every reply that `end` holds now.
    fn said(end: &mut LinkEnd) -> Vec<Reply> {
        let mut said = Vec::new();
        while let Ok(reply) = end.replies.try_recv() {
            said.push(reply);
        }
        said
    }

    // P1: for a joiner that is a member already, an unrelated `VaultsChanged` after the
    // "allow" is no admit: no `Admitted`, and the request's close ends it in `proof()` (P3).
    #[tokio::test]
    async fn an_unrelated_vaults_changed_does_not_admit_an_existing_member() {
        let net = MemNetwork::new();
        let n = dev(&net, SLOW);
        let vault = shared_vault(&n, &["one"]);
        let m = second_member(n.core(), vault);
        let (tx, events) = broadcast::channel(16);
        let (op, mut end, _cancel) = steps_on(&n, vault, WAIT, events);
        allowed(&mut end, &tx, vault, m.peer_id()).await;
        tx.send(CoreEvent::VaultsChanged).unwrap();
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        tx.send(CoreEvent::JoinConfirmClosed {
            request: JoinRequestId(1),
        })
        .unwrap();
        let out = outcome(op).await;
        assert!(
            matches!(
                out,
                Reply::Error {
                    kind: ErrorKind::Denied,
                    ..
                }
            ),
            "{out:?}"
        );
        let said = said(&mut end);
        assert!(!said.contains(&Reply::Admitted), "{said:?}");
        n.stop().await;
    }

    // P1: a lost event (a lagged receiver) does not make the invite of a joiner that is a
    // member already fail with "did not appear as a member": the deadline of the proof ends it.
    #[tokio::test]
    async fn a_lagged_receiver_does_not_fail_an_existing_member() {
        let net = MemNetwork::new();
        let n = dev(&net, SLOW);
        let vault = shared_vault(&n, &["one"]);
        let m = second_member(n.core(), vault);
        let (tx, events) = broadcast::channel(4);
        let wait = Duration::from_secs(2);
        let (op, mut end, _cancel) = steps_on(&n, vault, wait, events);
        allowed(&mut end, &tx, vault, m.peer_id()).await;
        // The admit's `VaultsChanged`, then more events than the receiver holds: it is lost.
        tx.send(CoreEvent::VaultsChanged).unwrap();
        for _ in 0..10 {
            tx.send(CoreEvent::EntriesChanged { vault }).unwrap();
        }
        let out = timeout(Duration::from_secs(90), op)
            .await
            .expect("no outcome")
            .unwrap();
        assert_eq!(out, not_synced(NOT_CONFIRMED));
        n.stop().await;
    }

    // P2: a stream of unrelated events that never pauses does not keep `proof()` past its
    // deadline.
    #[tokio::test]
    async fn sustained_events_do_not_hold_the_proof_past_its_deadline() {
        let net = MemNetwork::new();
        let n = dev(&net, SLOW);
        let vault = shared_vault(&n, &["one"]);
        let m = second_member(n.core(), vault);
        // A large channel and a flood of more events per round than tokio's budget lets one
        // poll take: the receiver is never empty when the operation polls it.
        let (tx, events) = broadcast::channel(1 << 16);
        let wait = Duration::from_secs(2);
        let (op, mut end, _cancel) = steps_on(&n, vault, wait, events);
        allowed(&mut end, &tx, vault, m.peer_id()).await;
        // Takes the round-2 code from `admitted()` into `proof()`.
        tx.send(CoreEvent::VaultsChanged).unwrap();
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        let started = Instant::now();
        let flood = tokio::spawn(async move {
            while tx.receiver_count() > 0 {
                for _ in 0..2000 {
                    let _ = tx.send(CoreEvent::EntriesChanged { vault });
                }
                tokio::task::yield_now().await;
            }
        });
        let out = timeout(wait + Duration::from_secs(5), op).await;
        flood.abort();
        let out = out
            .expect("the events kept the proof past its deadline")
            .unwrap();
        assert_eq!(out, not_synced(NOT_CONFIRMED));
        assert!(started.elapsed() < wait + Duration::from_secs(5));
        n.stop().await;
    }

    /// `joiner` joins `vault` through an invite of `inviter`, directly, with an "allow".
    async fn join_direct(inviter: &Dev, joiner: &Dev, vault: VaultId) {
        let mut events = inviter.core().events();
        let code = inviter.node.invite().create(vault).unwrap().code;
        let session = timeout(WAIT, joiner.node.invite().accept(&code))
            .await
            .unwrap()
            .unwrap();
        let (request, _, _) = join_confirm(&mut events).await;
        inviter.node.invite().confirm(request, true);
        let joined = timeout(WAIT, session.finish()).await.unwrap().unwrap();
        assert_eq!(joined, vault);
    }

    /// Waits (bounded) until `cond`.
    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let met = timeout(WAIT, async {
            while !cond() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(met.is_ok(), "{what}");
    }

    fn is_member(d: &Dev, vault: VaultId, peer: PeerId) -> bool {
        d.core()
            .vault()
            .members(vault)
            .unwrap()
            .iter()
            .any(|m| m.peer == peer)
    }

    /// The last vector of `peer` that `d` received covers `d`'s own vector of `vault`.
    fn holds_all_of(d: &Dev, vault: VaultId, peer: PeerId) -> bool {
        let own = d.node.own_vector(vault).unwrap().marks;
        d.node.sync_health().unwrap().iter().any(|v| {
            v.vault == vault
                && v.members.iter().any(|m| {
                    m.peer == peer
                        && m.last_vector
                            .as_ref()
                            .is_some_and(|lv| covers(&lv.marks, &own))
                })
        })
    }

    // K1 (R15): a member that another device admits while the invite runs, and that holds
    // every record of the node, does not make the invite report synced.
    #[tokio::test]
    async fn a_member_that_another_device_admits_does_not_prove_the_restore() {
        let net = MemNetwork::new();
        let (n, a) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one", "two"]);
        join_direct(&n, &a, vault).await;
        let (m, c) = (dev(&net, FAST), dev(&net, FAST));
        let (link, mut end, _cancel) = test_link();
        let wait = Duration::from_secs(8);
        let op = tokio::spawn(invite(n.node.clone(), vault, wait, link));
        let Reply::InviteCode { code, .. } = next(&mut end).await else {
            panic!("no invite code");
        };
        let code = code.decode().unwrap();
        // A admits M; M's member record reaches the node through sync, and M sends the node
        // a vector that covers all of it.
        join_direct(&a, &m, vault).await;
        until("the node knows M", || is_member(&n, vault, m.id())).await;
        until("M holds every record of the node", || {
            holds_all_of(&n, vault, m.id())
        })
        .await;
        // C joins through the node's invite, then its path to the node turns relayed: the
        // node never receives a vector of C.
        let session = timeout(WAIT, c.node.invite().accept(&code))
            .await
            .unwrap()
            .unwrap();
        let Reply::JoinRequested { request, .. } = next(&mut end).await else {
            panic!("no JoinRequested");
        };
        end.answers
            .send(Answer::Confirm {
                request,
                allow: true,
            })
            .await
            .unwrap();
        let joined = timeout(WAIT, session.finish()).await.unwrap().unwrap();
        net.set_path(n.id(), c.id(), PathKind::Relayed);
        assert_eq!(joined, vault);
        assert_eq!(
            outcome(op).await,
            Reply::NotSyncedYet {
                reason: "the new device has not confirmed all records yet; check it before you trust the restore".into()
            },
            "M's vector proved the restore of C"
        );
        for d in [c, m, a, n] {
            d.stop().await;
        }
    }

    // K1 (R15): a member that arrives through sync while the invite runs (without a vector)
    // does not hold up the proof of the device this session confirmed.
    #[tokio::test]
    async fn a_member_from_sync_does_not_hold_up_the_proof_of_the_joiner() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one"]);
        let (link, mut end, _cancel) = test_link();
        let op = tokio::spawn(invite(n.node.clone(), vault, Duration::from_secs(8), link));
        let Reply::InviteCode { code, .. } = next(&mut end).await else {
            panic!("no invite code");
        };
        let code = code.decode().unwrap();
        // A member record of a device M, as another member's session would bring it.
        let m = second_member(n.core(), vault);
        assert!(is_member(&n, vault, m.peer_id()));
        let session = timeout(WAIT, c.node.invite().accept(&code))
            .await
            .unwrap()
            .unwrap();
        let Reply::JoinRequested { request, .. } = next(&mut end).await else {
            panic!("no JoinRequested");
        };
        end.answers
            .send(Answer::Confirm {
                request,
                allow: true,
            })
            .await
            .unwrap();
        timeout(WAIT, session.finish()).await.unwrap().unwrap();
        assert_eq!(outcome(op).await, Reply::Synced, "the proof waited for M");
        c.stop().await;
        n.stop().await;
    }

    /// C joins the node's vault, the node holds a vector of C that covers all of it, then C
    /// leaves: C deletes the vault, but the node still lists C and keeps that vector.
    async fn joined_then_left(n: &Dev, c: &Dev, vault: VaultId) {
        join_direct(n, c, vault).await;
        until("the node holds a covering vector of C", || {
            holds_all_of(n, vault, c.id())
        })
        .await;
        timeout(WAIT, c.node.leave(vault)).await.unwrap().unwrap();
        assert!(is_member(n, vault, c.id()));
        assert!(holds_all_of(n, vault, c.id()), "the old vector stays");
    }

    // N1: a device that left and joins again is proven only by a vector that the node
    // received after the "allow", not by its vector from before the leave.
    #[tokio::test]
    async fn a_rejoin_is_proven_only_by_a_vector_after_the_allow() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one", "two"]);
        joined_then_left(&n, &c, vault).await;
        n.clock.fetch_add(60_000, Ordering::SeqCst);
        // C is a member already: no `Admitted` reply (P1), only the outcome.
        let (op, mut end, _cancel) = allow_join(&net, &n, &c, vault, WAIT, true).await;
        // No session can run: only the vector from before the leave exists. No reply (no
        // `Admitted` for a member, P1) and no outcome.
        let early = timeout(Duration::from_secs(3), end.replies.recv()).await;
        assert!(early.is_err(), "a reply without a new vector: {early:?}");
        assert!(
            !op.is_finished(),
            "the vector from before the leave proved the restore"
        );
        net.set_path(n.id(), c.id(), PathKind::Direct);
        assert_eq!(outcome(op).await, Reply::Synced);
        assert_eq!(c.titles(vault), n.titles(vault));
        c.stop().await;
        n.stop().await;
    }

    // F2: the node's clock steps back after the leave. The vector from before the leave is
    // still no proof: the proof compares observation numbers, not wall times.
    #[tokio::test]
    async fn a_clock_step_back_does_not_let_an_old_vector_prove_a_rejoin() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one", "two"]);
        joined_then_left(&n, &c, vault).await;
        n.clock.fetch_sub(60_000, Ordering::SeqCst);
        let (op, mut end, _cancel) = allow_join(&net, &n, &c, vault, WAIT, true).await;
        // No session can run: only the vector from before the leave exists.
        let early = timeout(Duration::from_secs(3), end.replies.recv()).await;
        assert!(early.is_err(), "a reply without a new vector: {early:?}");
        assert!(
            !op.is_finished(),
            "the vector from before the leave proved the restore"
        );
        net.set_path(n.id(), c.id(), PathKind::Direct);
        assert_eq!(outcome(op).await, Reply::Synced);
        assert_eq!(c.titles(vault), n.titles(vault));
        c.stop().await;
        n.stop().await;
    }

    /// The reason of an invite whose target cannot name every record of the node (F1).
    const GAPS_TEXT: &str = "the node's copy of this vault has gaps; a full copy cannot be proven";

    // F1: the node holds a record past a gap (an interrupted checkpoint: M's seq 2 without its
    // seq 1). The target names M with mark 0, so a vector that covers it proves nothing of M.
    #[tokio::test]
    async fn a_gap_in_the_nodes_copy_is_never_synced() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one"]);
        let m = second_member(n.core(), vault);
        let vk = vault_key(n.core(), vault);
        let hlc = Hlc {
            wall_ms: TEST_NOW_MS - 1000,
            counter: 0,
        };
        let second = foreign_record(&m, vault, &login("m2"), hlc, 2, None, &vk);
        insert_foreign_record(n.core(), vault, &second);
        let started = Instant::now();
        let (op, _end, _cancel) = admit(&net, &n, &c, vault, WAIT, false).await;
        assert_eq!(outcome(op).await, not_synced(GAPS_TEXT));
        // The new device covered the target: the outcome came before the wait ended.
        assert!(started.elapsed() < WAIT - Duration::from_secs(10));
        c.stop().await;
        n.stop().await;
    }

    // F1: a row of the node whose author value is damaged (not 32 bytes): `version_vector`
    // skips it, so the target does not name that record.
    #[tokio::test]
    async fn a_damaged_row_in_the_nodes_copy_is_never_synced() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one", "two"]);
        let damaged = rusqlite::Connection::open(n._dir.path().join("p2pass.db"))
            .unwrap()
            .execute(
                "UPDATE records SET author = x'0102'
                 WHERE author = ?1
                   AND seq = (SELECT MAX(seq) FROM records WHERE author = ?1)",
                [n.id().0.to_vec()],
            )
            .unwrap();
        assert_eq!(damaged, 1);
        let (op, _end, _cancel) = admit(&net, &n, &c, vault, WAIT, false).await;
        assert_eq!(outcome(op).await, not_synced(GAPS_TEXT));
        c.stop().await;
        n.stop().await;
    }

    // N1: the core sends `JoinConfirmClosed` after the "allow" (its admit stored nothing): the
    // invite ends with "not admitted", also for a device that is still a member from before,
    // and says no `Admitted`. The clock stays, so the old vector would pass the time check.
    #[tokio::test]
    async fn a_join_confirm_closed_after_the_allow_is_not_admitted() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one"]);
        joined_then_left(&n, &c, vault).await;
        let (link, mut end, _cancel) = test_link();
        let op = tokio::spawn(invite(n.node.clone(), vault, WAIT, link));
        let Reply::InviteCode { code, .. } = next(&mut end).await else {
            panic!("no invite code");
        };
        let code = code.decode().unwrap();
        // `accept_relayed`: the joiner's stream survives a relayed path, so the admit sees it.
        let session = timeout(WAIT, c.node.invite().accept_relayed(&code))
            .await
            .unwrap()
            .unwrap();
        let Reply::JoinRequested {
            request, relayed, ..
        } = next(&mut end).await
        else {
            panic!("no JoinRequested");
        };
        assert!(!relayed, "the dialog opens direct");
        // The allow, and the path turns relayed before the core admits: the commit of a direct
        // dialog stores nothing on a relayed path.
        end.answers
            .try_send(Answer::Confirm {
                request,
                allow: true,
            })
            .unwrap();
        net.set_path(n.id(), c.id(), PathKind::Relayed);
        let out = outcome(op).await;
        assert!(
            matches!(
                out,
                Reply::Error {
                    kind: ErrorKind::Denied,
                    ..
                }
            ),
            "{out:?}"
        );
        let mut said = Vec::new();
        while let Ok(reply) = end.replies.try_recv() {
            said.push(reply);
        }
        assert!(!said.contains(&Reply::Admitted), "{said:?}");
        let joined = timeout(WAIT, session.finish()).await.unwrap();
        assert!(matches!(joined, Err(Error::JoinRejected)), "{joined:?}");
        c.stop().await;
        n.stop().await;
    }

    // N2: the operation's own bound of the answer, shorter than the core's 2 minutes: the
    // operation declines the open dialog and reports "not admitted".
    #[tokio::test]
    async fn the_answer_has_its_own_bound() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one"]);
        let mut events = n.core().events();
        let (link, mut end, _cancel) = test_link();
        let bound = Duration::from_secs(2);
        let op = tokio::spawn(invite_with(n.node.clone(), vault, WAIT, bound, link));
        let Reply::InviteCode { code, .. } = next(&mut end).await else {
            panic!("no invite code");
        };
        let code = code.decode().unwrap();
        let session = timeout(WAIT, c.node.invite().accept(&code))
            .await
            .unwrap()
            .unwrap();
        let Reply::JoinRequested { request, .. } = next(&mut end).await else {
            panic!("no JoinRequested");
        };
        let asked = Instant::now();
        // Nobody answers.
        let out = outcome(op).await;
        let waited = asked.elapsed();
        assert!(
            matches!(
                out,
                Reply::Error {
                    kind: ErrorKind::Denied,
                    ..
                }
            ),
            "{out:?}"
        );
        assert!(
            waited >= bound - Duration::from_millis(100) && waited < Duration::from_secs(30),
            "{waited:?}"
        );
        // The core's dialog closed on the decline, and the joiner was refused.
        timeout(WAIT, async {
            loop {
                match events.recv().await {
                    Ok(CoreEvent::JoinConfirmClosed { request: r }) if r.0 == request => break,
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => panic!("events closed"),
                }
            }
        })
        .await
        .expect("no JoinConfirmClosed");
        let joined = timeout(WAIT, session.finish()).await.unwrap();
        assert!(matches!(joined, Err(Error::JoinRejected)), "{joined:?}");
        assert!(!is_member(&n, vault, c.id()));
        c.stop().await;
        n.stop().await;
    }

    // K4: the session ends just after the "allow": the device may be admitted, so the outcome
    // is not "not admitted".
    #[tokio::test]
    async fn a_cancel_after_the_allow_is_not_reported_as_not_admitted() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one"]);
        let (link, mut end, cancel) = test_link();
        let op = tokio::spawn(invite(n.node.clone(), vault, WAIT, link));
        let Reply::InviteCode { code, .. } = next(&mut end).await else {
            panic!("no invite code");
        };
        let code = code.decode().unwrap();
        let session = timeout(WAIT, c.node.invite().accept(&code))
            .await
            .unwrap()
            .unwrap();
        let Reply::JoinRequested { request, .. } = next(&mut end).await else {
            panic!("no JoinRequested");
        };
        // The allow and the end of the session reach the operation together (this
        // current-thread runtime runs it only at the next await).
        end.answers
            .try_send(Answer::Confirm {
                request,
                allow: true,
            })
            .unwrap();
        cancel.send_replace(Some("the client went away"));
        assert_eq!(
            outcome(op).await,
            Reply::NotSyncedYet {
                reason: "the session ended before the new device confirmed its records; check the new device".into()
            }
        );
        // The core admitted the device.
        let joined = timeout(WAIT, session.finish()).await.unwrap().unwrap();
        assert_eq!(joined, vault);
        assert!(is_member(&n, vault, c.id()));
        c.stop().await;
        n.stop().await;
    }

    #[tokio::test]
    async fn invite_reports_synced_only_after_the_new_device_covers_the_target() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one", "two", "three"]);
        let (op, mut end, _cancel) = admit(&net, &n, &c, vault, WAIT, true).await;
        // No session can run: no vector of the new device, so no outcome.
        assert!(
            timeout(Duration::from_secs(3), end.replies.recv())
                .await
                .is_err(),
            "an outcome without a vector of the new device"
        );
        assert!(!op.is_finished());
        net.set_path(n.id(), c.id(), PathKind::Direct);
        assert_eq!(outcome(op).await, Reply::Synced);
        // The new device holds every record of the target.
        let target = n.node.own_vector(vault).unwrap().marks;
        assert!(covers(&c.node.own_vector(vault).unwrap().marks, &target));
        assert_eq!(c.titles(vault), n.titles(vault));
        assert_eq!(n.titles(vault).len(), 3);
        c.stop().await;
        n.stop().await;
    }

    #[tokio::test]
    async fn invite_reports_not_synced_after_sync_wait() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one"]);
        let wait = Duration::from_secs(2);
        let (op, _end, _cancel) = admit(&net, &n, &c, vault, wait, true).await;
        let admitted = Instant::now();
        assert_eq!(
            outcome(op).await,
            Reply::NotSyncedYet {
                reason: "the new device has not confirmed all records yet; check it before you trust the restore".into()
            }
        );
        assert!(admitted.elapsed() >= wait - Duration::from_millis(100));
        c.stop().await;
        n.stop().await;
    }

    #[tokio::test]
    async fn invite_reports_not_synced_with_a_forked_member() {
        let net = MemNetwork::new();
        let (n, c) = (dev(&net, SLOW), dev(&net, FAST));
        let vault = shared_vault(&n, &["one"]);
        // A member M with two different records under seq 1: the node marks M forked.
        let m = second_member(n.core(), vault);
        let vk = vault_key(n.core(), vault);
        let hlc = |ms| Hlc {
            wall_ms: TEST_NOW_MS - ms,
            counter: 0,
        };
        let first = foreign_record(&m, vault, &login("m1"), hlc(2000), 1, None, &vk);
        insert_foreign_record(n.core(), vault, &first);
        let second = foreign_record(&m, vault, &login("m2"), hlc(1000), 1, None, &vk);
        let forked = try_insert_foreign_record(n.core(), vault, &second);
        assert!(matches!(forked, Err(Error::Forked { .. })), "{forked:?}");
        assert_eq!(n.node.sync_health().unwrap()[0].forked, [m.peer_id()]);
        let started = Instant::now();
        let (op, _end, _cancel) = admit(&net, &n, &c, vault, WAIT, false).await;
        assert_eq!(
            outcome(op).await,
            Reply::NotSyncedYet {
                reason: "a forked device in this vault; a full copy is not possible".into()
            }
        );
        // The proof came (the new device covers the capped target); the fork is the reason.
        assert!(started.elapsed() < WAIT - Duration::from_secs(10));
        let target = n.node.own_vector(vault).unwrap().marks;
        assert!(covers(&c.node.own_vector(vault).unwrap().marks, &target));
        c.stop().await;
        n.stop().await;
    }

    // F5: a direct join whose path moved to a relay (or whose request write failed after a
    // direct connect) is a normal join failure since design §4.8: a new invite may work.
    #[test]
    fn a_relay_only_join_failure_asks_for_a_new_invite() {
        assert_eq!(
            join_error(&Error::Transport(TransportError::RelayOnly)),
            failed("the connection moved to a relay; create a new invite and try again")
        );
    }

    #[tokio::test]
    async fn join_turns_on_relayed_sync_for_the_vault() {
        let net = MemNetwork::new();
        let (a, j) = (
            dev(&net, NodeOptions::default().recheck_after),
            dev(&net, SLOW),
        );
        let vault = shared_vault(&a, &["one", "two"]);
        let mut events = a.core().events();
        let ticket = a.node.invite().create(vault).unwrap();
        let (link, mut end, _cancel) = test_link();
        let op = tokio::spawn(join(
            j.node.clone(),
            Zeroizing::new(ticket.code.clone()),
            link,
        ));
        let (request, sas, relayed) = join_confirm(&mut events).await;
        assert!(!relayed);
        assert_eq!(
            next(&mut end).await,
            Reply::Sas {
                sas: sas.to_string()
            }
        );
        a.node.invite().confirm(request, true);
        assert_eq!(
            next(&mut end).await,
            Reply::Joined {
                vault: vault.to_hex()
            }
        );
        assert_eq!(outcome(op).await, Reply::Synced);
        assert!(j.core().vault().allow_relay(vault).unwrap());
        // The inviter follows its own consent: a direct join leaves its toggle off (§4.8).
        assert!(!a.core().vault().allow_relay(vault).unwrap());
        assert_eq!(j.titles(vault), a.titles(vault));
        j.stop().await;
        a.stop().await;
    }

    #[tokio::test]
    async fn join_on_relay_only_path_asks_consent_then_joins() {
        let net = MemNetwork::new();
        let (a, j) = (
            dev(&net, NodeOptions::default().recheck_after),
            dev(&net, SLOW),
        );
        let vault = shared_vault(&a, &["one"]);
        net.set_path(a.id(), j.id(), PathKind::Relayed);
        let mut events = a.core().events();
        let ticket = a.node.invite().create(vault).unwrap();
        // "No": no join, and no request went out.
        let (link, mut end, _cancel) = test_link();
        let op = tokio::spawn(join(
            j.node.clone(),
            Zeroizing::new(ticket.code.clone()),
            link,
        ));
        assert_eq!(next(&mut end).await, Reply::RelayConsentNeeded);
        end.answers
            .send(Answer::RelayConsent { yes: false })
            .await
            .unwrap();
        assert!(
            matches!(
                outcome(op).await,
                Reply::Error {
                    kind: ErrorKind::Denied,
                    ..
                }
            ),
            "a declined consent is no join"
        );
        assert!(j.core().vault().ids().unwrap().is_empty());
        // "Yes" with the same code: the invite is still pending.
        let (link, mut end, _cancel) = test_link();
        let op = tokio::spawn(join(
            j.node.clone(),
            Zeroizing::new(ticket.code.clone()),
            link,
        ));
        assert_eq!(next(&mut end).await, Reply::RelayConsentNeeded);
        // A confirm is no answer to the consent question.
        end.answers
            .send(Answer::Confirm {
                request: 1,
                allow: true,
            })
            .await
            .unwrap();
        end.answers
            .send(Answer::RelayConsent { yes: true })
            .await
            .unwrap();
        let (request, sas, relayed) = join_confirm(&mut events).await;
        assert!(relayed, "the inviter's dialog shows the relay line");
        assert_eq!(
            next(&mut end).await,
            Reply::Sas {
                sas: sas.to_string()
            }
        );
        a.node.invite().confirm(request, true);
        assert_eq!(
            next(&mut end).await,
            Reply::Joined {
                vault: vault.to_hex()
            }
        );
        // Both sides consented, so the first sync runs through the relay.
        assert_eq!(outcome(op).await, Reply::Synced);
        assert!(j.core().vault().allow_relay(vault).unwrap());
        assert!(a.core().vault().allow_relay(vault).unwrap());
        assert_eq!(j.titles(vault), a.titles(vault));
        j.stop().await;
        a.stop().await;
    }
}
