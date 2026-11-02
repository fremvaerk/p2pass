//! The invite (§6, SQ18) and the inviter's table of pending invites.
//!
//! The payload is canonical CBOR in the text form `P2PASS1:` + RFC 4648 base32 without padding.
//! Upper case only, so the QR code can use alphanumeric mode; `decode` accepts any case.
//!
//! The table lives in the sync manager (`Manager::invites`): the join handler (`join`) runs in
//! its accept loop and claims an invite with `Invites::claim`, which takes it out of the table
//! (single use). One task of the manager (`Invites::watch`) burns invites:
//! all of them on every change of the lock watch (`Core::lock_watch`), and each one when its
//! local deadline comes, whatever its payload says. A burned invite is removed from the table
//! at once and its secret is zeroized on drop. The table holds boxes, so growing or shrinking
//! it moves pointers only and leaves no copy of a secret in freed memory. `Manager::stop`
//! burns all and closes the table: a stopped node takes no new invite.
//!
//! Lock model: the table mutex is a leaf. Nothing else is taken while it is held, and it is
//! never held across an `.await`.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{from_canonical, to_canonical_zeroizing};
use crate::core::{Core, LockState};
use crate::sync::manager::sleep_until;
use crate::transport::{AddrHint, TransportError};
use crate::{Error, PeerId, Result, VaultId};

/// The text form of an invite starts with this (§6, SQ18).
const PREFIX: &str = "P2PASS1:";
/// How long an invite lives (§6): in ms for the advisory `expires_at` of the payload, which is
/// that far after the wall clock of the inviter, and as `INVITE_TTL` for the local timer, which
/// decides.
pub(crate) const INVITE_TTL_MS: u64 = 600_000;
pub(crate) const INVITE_TTL: Duration = Duration::from_millis(INVITE_TTL_MS);
/// `decode` refuses longer text before it allocates: a QR code holds at most 4,296
/// alphanumeric characters, so a longer string is no invite.
const MAX_CODE_LEN: usize = 8192;

/// What a joiner needs to reach the inviter and to prove that it holds the invite (§6).
///
/// The `secret` is a CBOR byte string, as are the ids and every `AddrHint`. `Debug` hides the
/// secret and `Drop` zeroizes it. `ByteArray` is `Copy`, so a copy of the field that a caller
/// makes is the caller's to zeroize.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub vault_id: VaultId,
    pub inviter: PeerId,
    pub addr_hints: Vec<AddrHint>,
    pub secret: ByteArray<32>,
    /// Wall time of the inviter in ms. Advisory, for the joiner's UI: the inviter's local timer
    /// decides.
    pub expires_at: u64,
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("vault_id", &self.vault_id)
            .field("inviter", &self.inviter)
            .field("addr_hints", &self.addr_hints)
            .field("secret", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for Invite {
    fn drop(&mut self) {
        let secret: &mut [u8; 32] = &mut self.secret;
        secret.zeroize();
    }
}

impl Invite {
    /// `P2PASS1:` and the base32 of the canonical CBOR of the invite. Upper case.
    pub fn encode(&self) -> String {
        let cbor = to_canonical_zeroizing(self).expect("an invite always encodes");
        // Sized first, so the string never reallocates and leaves no copy of the secret.
        let mut out = String::with_capacity(PREFIX.len() + BASE32_NOPAD.encode_len(cbor.len()));
        out.push_str(PREFIX);
        BASE32_NOPAD.encode_append(&cbor, &mut out);
        out
    }

    /// Reads the text form. Leading and trailing white space is dropped and case is ignored.
    ///
    /// Every failure is `Error::Schema`, as in the codec: too long, wrong prefix, bad base32,
    /// CBOR that is not canonical or not an invite. The text names nothing of the input,
    /// because the input holds a secret.
    pub fn decode(s: &str) -> Result<Invite> {
        let refused = || Error::Schema("not a p2pass invite".into());
        let s = s.trim();
        if s.len() > MAX_CODE_LEN {
            return Err(refused());
        }
        // `BASE32_NOPAD` reads upper case only. The copies zeroize: they hold the secret.
        let upper = Zeroizing::new(s.to_ascii_uppercase());
        let body = upper.strip_prefix(PREFIX).ok_or_else(refused)?;
        let cbor = Zeroizing::new(
            BASE32_NOPAD
                .decode(body.as_bytes())
                .map_err(|_| refused())?,
        );
        from_canonical(&cbor)
    }
}

/// An invite this device issued. Not `Clone`: its secret has one owner, and dropping it burns it.
///
/// In the table it is `Pending` (§6, ADR 0007). `Invites::claim` takes it out (`Claimed`): the
/// join handler checks the proof, derives the code and drops it, so a claimed invite never
/// comes back; the join then moves on without it (`Admitted`, `Completed`, see `join`).
pub(crate) struct PendingInvite {
    secret: Zeroizing<[u8; 32]>,
    vault: VaultId,
    /// The local deadline (§6): `INVITE_TTL` after the invite was made.
    deadline: Instant,
}

impl PendingInvite {
    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

#[derive(Default)]
struct Table {
    /// At most one per vault. Boxed on purpose (see the module doc): a `Vec` moves its items
    /// when it grows or when `retain` shifts them, and a move copies the secret.
    #[allow(clippy::vec_box)]
    pending: Vec<Box<PendingInvite>>,
    closed: bool,
}

/// The pending invites of a node. A leaf lock inside.
#[derive(Default)]
pub(crate) struct Invites {
    table: Mutex<Table>,
    /// Wakes `watch` when the earliest deadline may have changed.
    changed: Notify,
}

impl Invites {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores a pending invite for `vault` that expires at `deadline`, and burns the one the
    /// vault had. `Closed` after `close`.
    pub(crate) fn add(&self, vault: VaultId, secret: &[u8; 32], deadline: Instant) -> Result<()> {
        {
            let mut table = self.table();
            if table.closed {
                return Err(Error::Transport(TransportError::Closed));
            }
            table.pending.retain(|p| p.vault != vault);
            table.pending.push(Box::new(PendingInvite {
                secret: Zeroizing::new(*secret),
                vault,
                deadline,
            }));
        }
        self.changed.notify_one();
        Ok(())
    }

    /// Burns the invite of `vault` if its secret is `secret`. A newer invite of the vault, with
    /// another secret, stays. (A plain compare: the caller is local.)
    pub(crate) fn cancel(&self, vault: VaultId, secret: &[u8; 32]) {
        self.table()
            .pending
            .retain(|p| p.vault != vault || p.secret.as_slice() != secret.as_slice());
        self.changed.notify_one();
    }

    /// Claims the invite of `vault` for one join request (§6 step 3): takes it out of the
    /// table, under the table mutex, so a second request for it finds nothing. `None` if the
    /// vault has no invite, or if its deadline is `now` or past (that one is burned here, also
    /// before the watcher came to it). Dropping the returned invite burns it.
    pub(crate) fn claim(&self, vault: VaultId, now: Instant) -> Option<Box<PendingInvite>> {
        let claimed = {
            let mut table = self.table();
            let at = table.pending.iter().position(|p| p.vault == vault)?;
            table.pending.swap_remove(at)
        };
        // The earliest deadline may have changed.
        self.changed.notify_one();
        (claimed.deadline > now).then_some(claimed)
    }

    /// Burns the invite of `vault`, if it has one (Leave).
    pub(crate) fn burn_vault(&self, vault: VaultId) {
        self.table().pending.retain(|p| p.vault != vault);
        self.changed.notify_one();
    }

    /// Burns every invite.
    pub(crate) fn burn_all(&self) {
        self.table().pending.clear();
    }

    /// Burns every invite and takes no new one.
    pub(crate) fn close(&self) {
        let mut table = self.table();
        table.closed = true;
        table.pending.clear();
    }

    /// Burns the invites whose deadline is `now` or past. Returns the earliest deadline left.
    fn burn_expired(&self, now: Instant) -> Option<Instant> {
        let mut table = self.table();
        table.pending.retain(|p| p.deadline > now);
        table.pending.iter().map(|p| p.deadline).min()
    }

    /// The task that burns invites; the manager runs it in its task set. `lock_rx` comes from
    /// `Core::lock_watch`, taken before the task was spawned, so a lock after that shows as a
    /// change. Returns only if the lock watch closes, which it does not while `core` lives.
    pub(crate) async fn watch(&self, core: &Core, mut lock_rx: watch::Receiver<u64>) {
        // Subscribed first, then the state: a lock between the two is burned by the loop.
        if core.lock_state() != LockState::Unlocked {
            self.burn_all();
        }
        loop {
            let next = self.burn_expired(Instant::now());
            tokio::select! {
                changed = lock_rx.changed() => {
                    // The epoch moves on lock only; burn on every change, and on a closed watch.
                    self.burn_all();
                    if changed.is_err() {
                        return;
                    }
                }
                () = self.changed.notified() => {}
                () = sleep_until(next) => {}
            }
        }
    }

    /// Whether `vault` has a pending invite.
    #[cfg(test)]
    pub(crate) fn has(&self, vault: VaultId) -> bool {
        self.table().pending.iter().any(|p| p.vault == vault)
    }

    /// Whether the pending invite of `vault` has `secret`.
    #[cfg(test)]
    pub(crate) fn holds(&self, vault: VaultId, secret: &[u8; 32]) -> bool {
        self.table()
            .pending
            .iter()
            .any(|p| p.vault == vault && p.secret.as_slice() == secret.as_slice())
    }

    /// How many invites are pending.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.table().pending.len()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use ciborium::value::Value;
    use data_encoding::BASE32_NOPAD;
    use serde_bytes::ByteArray;
    use tempfile::TempDir;

    use super::*;
    use crate::testutil::{PAIRED_PASSWORD, TEST_NOW_MS, core_in};
    use crate::transport::mem::{MemNetwork, MemTransport};
    use crate::{Core, Error, InviteTicket, Node, PeerId, TransportError, codec};

    fn hint(n: u8, len: usize) -> AddrHint {
        AddrHint(vec![n; len])
    }

    fn sample(hints: Vec<AddrHint>) -> Invite {
        Invite {
            vault_id: VaultId([1; 32]),
            inviter: PeerId([2; 32]),
            addr_hints: hints,
            secret: ByteArray::new([3; 32]),
            expires_at: 1_700_000_600_000,
        }
    }

    /// The canonical CBOR inside `code`.
    fn cbor_of(code: &str) -> Vec<u8> {
        BASE32_NOPAD
            .decode(code.strip_prefix("P2PASS1:").unwrap().as_bytes())
            .unwrap()
    }

    #[test]
    fn encode_decode_roundtrip_and_prefix() {
        let invite = sample(vec![hint(4, 40), hint(5, 17)]);
        let code = invite.encode();
        assert!(code.starts_with("P2PASS1:"));
        assert!(!code.contains('='), "no padding");
        assert_eq!(Invite::decode(&code).unwrap(), invite);
        // An invite without hints is valid too.
        let bare = sample(vec![]);
        assert_eq!(Invite::decode(&bare.encode()).unwrap(), bare);
    }

    #[test]
    fn decode_accepts_lower_case_and_surrounding_whitespace() {
        let invite = sample(vec![hint(4, 40)]);
        let code = invite.encode();
        assert_eq!(
            Invite::decode(&code.to_ascii_lowercase()).unwrap(),
            invite,
            "the prefix and the body are case-insensitive"
        );
        assert_eq!(
            Invite::decode(&format!(" \n\t{code}\r\n ")).unwrap(),
            invite
        );
        let mixed: String = code
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        assert_eq!(Invite::decode(&mixed).unwrap(), invite);
    }

    #[test]
    fn decode_rejects_garbage_and_wrong_prefix() {
        let code = sample(vec![hint(4, 40)]).encode();
        let body = code.strip_prefix("P2PASS1:").unwrap();
        let not_an_invite = BASE32_NOPAD.encode(&codec::to_canonical(&1u8).unwrap());
        let wrong_shape = BASE32_NOPAD.encode(&codec::to_canonical(&vec![1u8, 2, 3]).unwrap());
        let mut trailing = cbor_of(&code);
        trailing.push(0);
        let bad = [
            String::new(),
            "garbage".into(),
            "P2PASS1:".into(),
            "P2PASS1".into(),
            format!("P2PASS2:{body}"),
            format!("P2PASS:{body}"),
            format!("XP2PASS1:{body}"),
            body.into(),
            "P2PASS1:!!!!".into(),
            format!("P2PASS1:{body}="),
            format!("P2PASS1:{}", &body[..body.len() - 5]),
            format!("P2PASS1:{not_an_invite}"),
            format!("P2PASS1:{wrong_shape}"),
            format!("P2PASS1:{}", BASE32_NOPAD.encode(&trailing)),
            format!("P2PASS1:{}", "A".repeat(10_000)),
            "P2PASS1:\u{e9}\u{e9}".into(),
        ];
        for s in &bad {
            assert!(
                matches!(Invite::decode(s), Err(Error::Schema(_))),
                "must be refused: {s:.40}"
            );
        }
    }

    #[test]
    fn decode_refuses_a_secret_of_the_wrong_length() {
        // A 31-byte secret, a text string and an array are refused: only a 32-byte bstr passes.
        let code = sample(vec![]).encode();
        let value: Value = ciborium::from_reader(cbor_of(&code).as_slice()).unwrap();
        let Value::Map(entries) = value else {
            panic!("an invite is a map")
        };
        let with_secret = |secret: Value| {
            let mut entries = entries.clone();
            let slot = entries
                .iter_mut()
                .find(|(k, _)| *k == Value::Text("secret".into()))
                .unwrap();
            slot.1 = secret;
            let cbor = codec::encode_value(&Value::Map(entries));
            format!("P2PASS1:{}", BASE32_NOPAD.encode(&cbor))
        };
        // The right shape decodes: the helper builds a valid code.
        assert!(Invite::decode(&with_secret(Value::Bytes(vec![3; 32]))).is_ok());
        for wrong in [
            Value::Bytes(vec![3; 31]),
            Value::Bytes(vec![3; 33]),
            Value::Text("x".repeat(32)),
            Value::Array(vec![Value::Integer(3.into()); 32]),
        ] {
            assert!(matches!(
                Invite::decode(&with_secret(wrong)),
                Err(Error::Schema(_))
            ));
        }
    }

    #[test]
    fn encoded_invite_fits_qr_alphanumeric() {
        let invite = sample(vec![hint(4, 64), hint(5, 64), hint(6, 64)]);
        let code = invite.encode();
        assert!(
            code.chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase() || c == ':'),
            "{code}"
        );
        assert!(code.len() < 1000, "{} characters", code.len());
    }

    #[test]
    fn secret_and_addr_hints_encode_as_cbor_byte_strings() {
        let invite = sample(vec![hint(4, 40), hint(5, 17)]);
        let value: Value = ciborium::from_reader(cbor_of(&invite.encode()).as_slice()).unwrap();
        let Value::Map(entries) = value else {
            panic!("an invite is a map")
        };
        let field = |name: &str| {
            entries
                .iter()
                .find(|(k, _)| *k == Value::Text(name.into()))
                .unwrap_or_else(|| panic!("field {name}"))
                .1
                .clone()
        };
        assert_eq!(field("secret"), Value::Bytes(vec![3; 32]));
        assert_eq!(field("vault_id"), Value::Bytes(vec![1; 32]));
        assert_eq!(field("inviter"), Value::Bytes(vec![2; 32]));
        assert_eq!(
            field("addr_hints"),
            Value::Array(vec![Value::Bytes(vec![4; 40]), Value::Bytes(vec![5; 17])])
        );
        assert_eq!(
            field("expires_at"),
            Value::Integer(1_700_000_600_000u64.into())
        );
    }

    #[test]
    fn debug_output_never_shows_the_secret() {
        let invite = sample(vec![hint(4, 3)]);
        let shown = format!("{invite:?}");
        assert!(shown.contains("redacted"), "{shown}");
        assert!(!shown.contains("03, 03"), "{shown}");
        assert!(!shown.contains("3, 3, 3"), "{shown}");
        let ticket = InviteTicket {
            code: invite.encode(),
            expires_at: 1,
        };
        assert!(!format!("{ticket:?}").contains(&ticket.code));
    }

    // --- the inviter's table, through a Node ---

    /// How long a node test waits for a background task.
    const SETTLE_TRIES: usize = 100_000;

    /// Yields until `cond` holds. Paused time does not move meanwhile.
    async fn settle_until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..SETTLE_TRIES {
            if cond() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("never happened: {what}");
    }

    /// Lets every ready task run, so the watcher is asleep on its timer.
    async fn let_tasks_run() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    struct Fixture {
        _dir: TempDir,
        core: Core,
        node: Node<MemTransport>,
        vault: VaultId,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (core, vault) = unlocked_core(dir.path());
        let net = MemNetwork::new();
        let node = Node::start(core.clone(), net.transport(core.peer_id()));
        Fixture {
            _dir: dir,
            core,
            node,
            vault,
        }
    }

    fn unlocked_core(dir: &Path) -> (Core, VaultId) {
        let (core, _, _) = core_in(dir);
        core.setup(PAIRED_PASSWORD).unwrap();
        let vault = core.vault().create("invited vault").unwrap();
        (core, vault)
    }

    fn decoded(ticket: &InviteTicket) -> Invite {
        Invite::decode(&ticket.code).unwrap()
    }

    #[tokio::test]
    async fn create_makes_a_payload_for_this_device_and_vault() {
        let f = fixture();
        let ticket = f.node.invite().create(f.vault).unwrap();
        let invite = decoded(&ticket);
        assert_eq!(invite.vault_id, f.vault);
        assert_eq!(invite.inviter, f.core.peer_id());
        assert_eq!(
            invite.addr_hints,
            vec![AddrHint(f.core.peer_id().0.to_vec())],
            "the hints of the transport"
        );
        assert_eq!(invite.expires_at, TEST_NOW_MS + 600_000);
        assert_eq!(ticket.expires_at, invite.expires_at);
        assert_ne!(*invite.secret, [0u8; 32]);
        assert!(f.node.manager().invites().holds(f.vault, &invite.secret));
        // Every invite has its own secret.
        let again = decoded(&f.node.invite().create(f.vault).unwrap());
        assert_ne!(again.secret, invite.secret);
        f.node.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_by_local_timer_ignores_payload_time() {
        let f = fixture();
        let ticket = f.node.invite().create(f.vault).unwrap();
        let_tasks_run().await;
        assert!(f.node.has_pending_invite(f.vault));
        tokio::time::advance(Duration::from_secs(599)).await;
        let_tasks_run().await;
        assert!(f.node.has_pending_invite(f.vault), "10 minutes not over");
        tokio::time::advance(Duration::from_secs(2)).await;
        settle_until("the invite expires", || !f.node.has_pending_invite(f.vault)).await;
        // The wall clock of the core did not move: the payload still names a future time.
        assert!(decoded(&ticket).expires_at > f.core.now_ms());
        f.node.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_burns_an_invite_that_nobody_touched() {
        // The timer alone burns it: no create, cancel or lock comes after the first create.
        let f = fixture();
        f.node.invite().create(f.vault).unwrap();
        // The watcher has not run yet when time jumps: it must still find the invite expired.
        tokio::time::advance(Duration::from_secs(601)).await;
        settle_until("the invite expires", || !f.node.has_pending_invite(f.vault)).await;
        f.node.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_of_a_replaced_invite_does_not_burn_its_successor() {
        let f = fixture();
        let first = f.node.invite().create(f.vault).unwrap();
        let_tasks_run().await;
        tokio::time::advance(Duration::from_secs(300)).await;
        let second = decoded(&f.node.invite().create(f.vault).unwrap());
        let_tasks_run().await;
        // Past the deadline of the first invite, before the deadline of the second.
        tokio::time::advance(Duration::from_secs(301)).await;
        let_tasks_run().await;
        assert!(f.node.manager().invites().holds(f.vault, &second.secret));
        assert_ne!(decoded(&first).secret, second.secret);
        tokio::time::advance(Duration::from_secs(300)).await;
        settle_until("the second invite expires", || {
            !f.node.has_pending_invite(f.vault)
        })
        .await;
        f.node.shutdown().await;
    }

    #[tokio::test]
    async fn new_invite_burns_previous_for_same_vault() {
        let f = fixture();
        let other = f.core.vault().create("other vault").unwrap();
        let t1 = f.node.invite().create(f.vault).unwrap();
        let t_other = f.node.invite().create(other).unwrap();
        let t2 = f.node.invite().create(f.vault).unwrap();
        let (i1, i2) = (decoded(&t1), decoded(&t2));
        let invites = f.node.manager().invites();
        assert!(!invites.holds(f.vault, &i1.secret), "the first is burned");
        assert!(invites.holds(f.vault, &i2.secret));
        assert_eq!(invites.len(), 2, "one per vault");
        // The old ticket cannot burn the new invite.
        f.node.invite().cancel(&t1);
        assert!(invites.holds(f.vault, &i2.secret));
        // Another vault is not touched by either.
        assert!(invites.holds(other, &decoded(&t_other).secret));
        f.node.shutdown().await;
    }

    #[tokio::test]
    async fn cancel_burns_the_pending_invite() {
        let f = fixture();
        let ticket = f.node.invite().create(f.vault).unwrap();
        assert!(f.node.has_pending_invite(f.vault));
        f.node.invite().cancel(&ticket);
        assert!(!f.node.has_pending_invite(f.vault));
        // A second cancel, and a ticket that is no invite, do nothing.
        f.node.invite().cancel(&ticket);
        f.node.invite().cancel(&InviteTicket {
            code: "garbage".into(),
            expires_at: 0,
        });
        // The vault takes a new invite.
        f.node.invite().create(f.vault).unwrap();
        assert!(f.node.has_pending_invite(f.vault));
        f.node.invite().cancel(&InviteTicket {
            code: "garbage".into(),
            expires_at: 0,
        });
        assert!(f.node.has_pending_invite(f.vault));
        f.node.shutdown().await;
    }

    #[tokio::test]
    async fn create_needs_unlocked() {
        let f = fixture();
        f.core.lock();
        assert!(matches!(
            f.node.invite().create(f.vault),
            Err(Error::Locked)
        ));
        assert!(!f.node.has_pending_invite(f.vault));
        // Unlocked again, the same call works.
        f.core.unlock(PAIRED_PASSWORD).unwrap();
        f.node.invite().create(f.vault).unwrap();
        // A vault this device does not hold has no invite.
        assert!(matches!(
            f.node.invite().create(VaultId([9; 32])),
            Err(Error::NotFound)
        ));
        assert!(!f.node.has_pending_invite(VaultId([9; 32])));
        f.node.shutdown().await;
    }

    #[tokio::test]
    async fn lock_burns_pending_invites() {
        let f = fixture();
        let other = f.core.vault().create("other vault").unwrap();
        // The watcher waits on the lock watch.
        let_tasks_run().await;
        f.node.invite().create(f.vault).unwrap();
        f.node.invite().create(other).unwrap();
        f.core.lock();
        settle_until("every invite is burned", || {
            !f.node.has_pending_invite(f.vault) && !f.node.has_pending_invite(other)
        })
        .await;
        // After the next unlock a new invite lives: the lock burned the old ones only.
        f.core.unlock(PAIRED_PASSWORD).unwrap();
        let_tasks_run().await;
        f.node.invite().create(f.vault).unwrap();
        let_tasks_run().await;
        assert!(f.node.has_pending_invite(f.vault));
        f.node.shutdown().await;
    }

    #[tokio::test]
    async fn lock_before_the_watcher_first_runs_burns_pending_invites() {
        // No yield since `Node::start`: the watcher has not run. It subscribed to the lock
        // watch first, so it finds the core locked when it starts.
        let f = fixture();
        f.node.invite().create(f.vault).unwrap();
        f.core.lock();
        settle_until("the invite is burned", || {
            !f.node.has_pending_invite(f.vault)
        })
        .await;
        f.node.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_burns_pending_invites_and_refuses_new_ones() {
        let f = fixture();
        f.node.invite().create(f.vault).unwrap();
        f.node.shutdown().await;
        assert!(!f.node.has_pending_invite(f.vault));
        assert!(matches!(
            f.node.invite().create(f.vault),
            Err(Error::Transport(TransportError::Closed))
        ));
        assert!(!f.node.has_pending_invite(f.vault));
    }

    #[tokio::test]
    async fn dropping_the_last_node_burns_pending_invites() {
        let f = fixture();
        f.node.invite().create(f.vault).unwrap();
        let manager = std::sync::Arc::clone(f.node.manager());
        drop(f.node);
        assert!(!manager.invites().has(f.vault));
    }
}
