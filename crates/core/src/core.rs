//! `Core`: the one handle every UI uses (§3). This module holds its lifecycle (§7): open,
//! first-run setup, password unlock and lock.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::from_canonical;
use crate::crypto::{
    self, KdfParams, LocalKey, TopicKey, VaultKey, derive_local_key, password_check,
    unwrap_vault_key, verify_password_check,
};
use crate::hlc::{Clock, Hlc, HlcState};
use crate::identity::DeviceIdentity;
use crate::index::{Index, open_row};
use crate::keystore::KeyStore;
use crate::record::Record;
use crate::store::{DeviceSetup, Store};
use crate::vault::{MemberInfo, topic_key_account};
use crate::{EntryId, Error, PeerId, Result, Topic, VaultId};

/// Key store account of the device identity (§4.1).
pub(crate) const DEVICE_IDENTITY: &str = "device-identity";
/// Key store account of the biometric cache of the local key (§4.1).
pub(crate) const BIOMETRIC_LOCAL_KEY: &str = "biometric-local-key";
/// Events a slow receiver may fall behind before it sees `Lagged`.
const EVENT_CAPACITY: usize = 64;

/// What `Core::open` needs.
pub struct CoreConfig {
    pub db_path: PathBuf,
    pub keystore: KeyStore,
    /// Argon2id cost for a new setup. Unlock uses the parameters stored next to the salt.
    pub kdf: KdfParams,
    pub clock: Clock,
    pub device_name: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockState {
    /// No master password yet (§7 first run).
    NeedsSetup,
    Locked,
    Unlocked,
}

/// Broadcast to every UI (§7 (c)). Later tasks add variants.
///
/// The order a UI can rely on (plan 1D "Core and net-iroh API as built"):
///
/// - The `QuarantineChanged` and `VaultsChanged` events of unlock processing come before
///   `Unlocked`. On `Unlocked`, reload everything; do not rely on them.
/// - `EntriesChanged` can come after `Locked`.
/// - `ForkDetected` comes without a `VaultsChanged` (`ingest.rs`, `sync/session.rs`): reload
///   the summary of its vault.
/// - `VaultsChanged` also comes on a member change and on `set_allow_relay`. A vault that was
///   left gets no final `SyncStatus`.
/// - `events()` holds 64 events per receiver. A receiver that falls further behind gets
///   `RecvError::Lagged` and may have lost a `Locked`: it reads `lock_state()` again.
#[derive(Clone, Debug)]
pub enum CoreEvent {
    Locked,
    Unlocked,
    /// The vault list changed: a vault was created, joined, renamed or left, its relay
    /// setting changed, or a device became a member of it (a join admitted here, or a member
    /// record from another device).
    VaultsChanged,
    /// A connected app was created or removed, or its vault set changed, also by a vault
    /// leave. Read `ClientApi::list` again.
    ClientsChanged,
    /// Entries of this vault changed: saved or deleted on this device, or arrived from another
    /// device while unlocked.
    EntriesChanged {
        vault: VaultId,
    },
    /// Records of this vault moved to quarantine; `count` is the vault's quarantine count now.
    QuarantineChanged {
        vault: VaultId,
        count: usize,
    },
    /// A device identity is in use on two computers (§5): two different records of `author`
    /// share one `seq` in this vault. Every later record from `author` is refused.
    ForkDetected {
        vault: VaultId,
        author: PeerId,
    },
    /// The sync status of `vault` changed (`Node::sync_status`).
    SyncStatus {
        vault: VaultId,
        status: SyncStatus,
    },
    /// The macOS Local Network permission was denied (`true`) or restored (`false`), as the
    /// transport reports it (1C, SQ32). `Node::lan_blocked` keeps the last value.
    LanBlocked {
        blocked: bool,
    },
    /// A device asks to join a vault through an invite of this device and proved the invite
    /// secret (§6 step 3). Show the confirm dialog: "*device_name* wants to join *vault_name*.
    /// Code: *sas* — does the joining device show the same code?" and answer with
    /// `InviteApi::confirm(request, allow)` within 2 minutes. `device_name` comes from the
    /// joining device, without control or bidi formatting characters and never empty (core
    /// cleans it on arrival), but its text is still the joiner's choice.
    ///
    /// `relayed`: the join stream runs through a relay as the dialog opens (§4.8 step 3). Show
    /// the relay line then: "This join goes through a relay (end-to-end encrypted). Allow also
    /// turns on relayed sync for this vault on this device." Allow turns the toggle on. A
    /// dialog with `relayed == false` allows a direct join only: if the path moves to a relay,
    /// core declines the join and sends `JoinConfirmClosed`.
    ///
    /// `vault` is the vault of the invite, and `peer` the joining device as the transport
    /// authenticated it: after an "allow" that admits it, `peer` is the new member.
    JoinConfirm {
        request: JoinRequestId,
        vault: VaultId,
        peer: PeerId,
        device_name: String,
        vault_name: String,
        sas: Sas,
        relayed: bool,
    },
    /// The dialog of `request` is over without an answer that counts: the joining device went
    /// away, the 2 minutes passed, the core locked, the answer was "no", the path of a dialog
    /// without the relay line moved to a relay, or an "allow" admitted nothing (that path change
    /// at the admit commit, a lock, a refused key, a leave of the vault, a store error). Close
    /// it if it still shows. No device was added.
    JoinConfirmClosed {
        request: JoinRequestId,
    },
    /// `device_name` was added to `vault_name` but did not confirm that it got the key (§6
    /// step 6): "*device_name* was added to *vault_name* but may not have received the key. If
    /// it doesn't appear in sync, create a new invite."
    JoinAdmittedNoAck {
        device_name: String,
        vault_name: String,
    },
}

/// The short authentication string of a join (§6): six decimal digits, shown as `"123 456"`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sas(pub u32);

impl std::fmt::Display for Sas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:03} {:03}", self.0 / 1000 % 1000, self.0 % 1000)
    }
}

/// One confirm dialog of the inviter (`CoreEvent::JoinConfirm`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct JoinRequestId(pub u64);

/// The sync state of one vault, as the vault list shows it (§5, ADR 0002).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SyncStatus {
    /// No member device is reachable now.
    NoPeers,
    /// A session with a reachable member has not completed yet (or failed and waits for its
    /// retry).
    Syncing,
    /// Every member that is reachable now has completed a session.
    InSync,
    /// These members are reachable only through a relay, and a side does not allow relays
    /// for this vault (SQ5): turn on "Allow relayed sync" on both devices.
    Paused { relay_only: Vec<MemberInfo> },
}

/// The payload of the `biometric-local-key` item: canonical CBOR
/// `{ "generation": u64, "boot_session": u64, "local_key": bstr }`. `generation` is the
/// `devices.key_generation` the local key belongs to; plan 1D adds the boot-session check.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct BiometricCachePayload {
    pub(crate) generation: u64,
    pub(crate) boot_session: u64,
    #[serde(with = "crate::model::bstr")]
    pub(crate) local_key: Vec<u8>,
}

/// The secrets of an unlocked core: the local key, the vault keys of the current key
/// generation and the decrypted index (§7 (a)). Every part zeroizes on its own drop
/// (`LocalKey`, `VaultKey` and the `Zeroizing` strings of `IndexRow`; the locks drop their
/// contents), so dropping an `Unlocked` zeroizes it all.
///
/// `vault_keys`, `index` and `local_key` change while unlocked (a new vault, every write, a
/// master-password change), so they sit behind their own locks. Lock order: the store
/// mutex, then a short read of the core state (`Core::is_live`), then these locks, then the
/// leaves: the hlc mutex, the `diagnostics` mutex, the local-write buffer and the write-block
/// counters (`Inner::local_buffer`, `Inner::write_blocks`). A leaf is taken last and nothing
/// is taken while one is held. A write takes the buffer and the counters under the store
/// mutex; a `WriteBlock` takes the counters alone. `lock()` and `install` never take the
/// store while they hold the state lock, so a state read under the store mutex cannot
/// deadlock. Never take the store mutex while holding one of these locks,
/// and never take one of them twice on one thread (a waiting writer makes a second `read`
/// block).
///
/// A writer checks `Core::is_live` after it takes the store mutex: a session that a lock and
/// a new unlock replaced must not write, because the new session read the disk before the
/// write and would not see it.
pub(crate) struct Unlocked {
    /// The local key of `key_generation`. `change_password` replaces it under the store mutex,
    /// with `key_generation`, so read it with the store mutex held.
    local_key: RwLock<LocalKey>,
    vault_keys: RwLock<VaultKeys>,
    index: RwLock<Index>,
    /// `key_generation` of the stored setup: the generation of the wrapped keys and index
    /// rows this session reads and writes. `change_password` advances it while unlocked.
    key_generation: AtomicU64,
    /// `index_generation` of the stored setup. `rebuild_index` advances it while unlocked, so
    /// it is read through `generations()` under the store mutex, where the rebuild changes it.
    index_generation: AtomicU64,
    /// Index rows that did not decrypt at unlock, or that the store skipped for a malformed id,
    /// and are not in `index`. Their entries have no in-memory row, so `process_on_unlock`
    /// writes them again.
    // Diagnostics; read by tests only.
    #[allow(dead_code)]
    pub(crate) index_skipped: usize,
    /// Vaults whose wrapped key did not unwrap with the right password (damage). They have
    /// no entry in `vault_keys`.
    unreadable_vaults: Vec<VaultId>,
    /// What processing found after unlock. A leaf lock (see above).
    diagnostics: Mutex<ProcessingDiagnostics>,
}

/// Damage and errors that processing (§7, `ingest`) went on after, so one damaged row does
/// not end the session or block the other entries. `Core::diagnostics` turns them into the
/// public `Diagnostics`.
#[derive(Default, Debug)]
pub(crate) struct ProcessingDiagnostics {
    /// Entries whose processing failed (a record that does not decode, for example). Each
    /// keeps its unprocessed flags and its index row; every later processing step tries it
    /// again and removes it from here when it succeeds.
    #[allow(dead_code)]
    pub(crate) damaged_entries: BTreeSet<(VaultId, EntryId)>,
    /// Vaults whose record headers did not load (`Store::entry_heads`,
    /// `Store::unprocessed_entries`). Unlock processing skipped them; their index rows stay.
    #[allow(dead_code)]
    pub(crate) damaged_vaults: BTreeSet<VaultId>,
    /// Errors of unlock processing other than `Locked`. The unlock went on; records still
    /// flagged unprocessed wait for the next processing step.
    #[allow(dead_code)]
    pub(crate) unlock_errors: Vec<Error>,
}

/// What this device could not read or cannot sync. Ids and counts only (§3): no key, no
/// ciphertext. `Core::diagnostics` returns it; it is `Err(Locked)` while locked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics {
    /// Wrapped key did not unwrap at unlock, only vaults still in the store.
    pub unreadable_vaults: Vec<VaultId>,
    /// Record headers did not load in unlock processing.
    pub damaged_vaults: Vec<VaultId>,
    /// Entries whose processing failed.
    pub damaged_entries: usize,
    /// Index rows skipped at unlock, plus member rows the store skipped, all vaults. The index
    /// part is a snapshot of the unlock: it is stale after `leave_vault` or `rebuild_index`
    /// until the next unlock.
    pub skipped_rows: usize,
    /// Vaults whose topic-key item is missing or not 32 bytes: such a vault never syncs. A
    /// key store read error is also listed here, per vault. Note that in `vault_topics` one
    /// error aborts the whole list, so the scheduler then gets no topics until a read works.
    pub missing_topic_keys: Vec<VaultId>,
}

/// Vault keys by vault. Boxed, so a table resize moves pointers only and leaves no key bytes
/// in freed memory; each box zeroizes its key on drop.
pub(crate) type VaultKeys = HashMap<VaultId, Box<VaultKey>>;

impl Unlocked {
    fn new(
        local_key: LocalKey,
        vault_keys: VaultKeys,
        index: Index,
        generations: (u64, u64),
        index_skipped: usize,
        unreadable_vaults: Vec<VaultId>,
    ) -> Unlocked {
        Unlocked {
            local_key: RwLock::new(local_key),
            vault_keys: RwLock::new(vault_keys),
            index: RwLock::new(index),
            key_generation: AtomicU64::new(generations.0),
            index_generation: AtomicU64::new(generations.1),
            index_skipped,
            unreadable_vaults,
            diagnostics: Mutex::default(),
        }
    }

    /// The processing diagnostics. A leaf lock: take nothing while the guard lives.
    pub(crate) fn diagnostics(&self) -> MutexGuard<'_, ProcessingDiagnostics> {
        self.diagnostics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn vault_keys(&self) -> RwLockReadGuard<'_, VaultKeys> {
        self.vault_keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add_vault_key(&self, vault: VaultId, key: Box<VaultKey>) {
        self.vault_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vault, key);
    }

    /// Forgets the key of `vault` and what processing found about it (Leave). The key zeroizes
    /// as it drops. `unreadable_vaults` is a snapshot of the unlock and does not change.
    pub(crate) fn remove_vault_key(&self, vault: VaultId) {
        self.vault_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&vault);
        let mut diagnostics = self.diagnostics();
        diagnostics.damaged_vaults.remove(&vault);
        diagnostics.damaged_entries.retain(|(v, _)| *v != vault);
    }

    pub(crate) fn index(&self) -> RwLockReadGuard<'_, Index> {
        self.index.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn index_mut(&self) -> RwLockWriteGuard<'_, Index> {
        self.index.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The local key of the current key generation. Read it with the store mutex held:
    /// `change_password` replaces it under that mutex.
    pub(crate) fn local_key(&self) -> RwLockReadGuard<'_, LocalKey> {
        self.local_key
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `(key_generation, index_generation)` the next wrapped key or index row is written
    /// with. Read it with the store mutex held: `rebuild_index` and `change_password` change
    /// it under that mutex.
    pub(crate) fn generations(&self) -> (u64, u64) {
        (
            self.key_generation.load(Ordering::SeqCst),
            self.index_generation.load(Ordering::SeqCst),
        )
    }

    /// Called by `change_password` with the store mutex held, after its switch commits. The
    /// old local key zeroizes when it drops here.
    pub(crate) fn set_local_key(&self, local_key: LocalKey, key_generation: u64) {
        *self
            .local_key
            .write()
            .unwrap_or_else(PoisonError::into_inner) = local_key;
        self.key_generation.store(key_generation, Ordering::SeqCst);
    }

    /// Called by `rebuild_index` with the store mutex held, after its flip commits.
    pub(crate) fn set_index_generation(&self, index_generation: u64) {
        self.index_generation
            .store(index_generation, Ordering::SeqCst);
    }

    // The vault damage warning reads it (plan 1D, desktop UI); tests read it now.
    #[allow(dead_code)]
    pub(crate) fn unreadable_vaults(&self) -> &[VaultId] {
        &self.unreadable_vaults
    }
}

/// The handle every UI uses. Clones share one core.
///
/// Lock model (§7): the state holds `Option<Arc<Unlocked>>`. A secret call (`with_unlocked`)
/// clones the `Arc` under a short read lock and runs without the lock. `lock()` swaps in
/// `None`, bumps `epoch`, signals the lock watch and broadcasts `CoreEvent::Locked`, all in
/// one write section. The keys and the index zeroize when the last `Arc` drops: at once if
/// no call is in flight, else when the in-flight call returns. That call sees `epoch`
/// changed, drops its result and returns `Error::Locked`, so no secret read during a lock
/// reaches a caller.
///
/// Events are sent inside the state write section, so the last event a subscriber sees
/// matches `lock_state()`. A `lock()` that comes while `unlock` or `setup` derives the key
/// is not lost: those calls then return `Error::Locked` and leave the core locked.
#[derive(Clone)]
pub struct Core {
    inner: Arc<Inner>,
}

/// A counted guard from `Core::block_writes`: writes to its vault return
/// `Error::OwnHistoryBehind` while any guard of the vault lives. Dropping it releases one.
/// Not `Clone`: take another guard from the core instead, so the count stays right.
#[must_use = "the vault is writable again as soon as the guard drops"]
pub(crate) struct WriteBlock {
    core: Core,
    vault: VaultId,
}

impl Drop for WriteBlock {
    fn drop(&mut self) {
        let mut blocks = self.core.write_blocks();
        if let Some(count) = blocks.get_mut(&self.vault) {
            *count -= 1;
            if *count == 0 {
                blocks.remove(&self.vault);
            }
        }
    }
}

/// A test-only action at a named point in the lifecycle code.
#[cfg(test)]
type TestHook = Arc<dyn Fn(&Core) + Send + Sync>;

struct Inner {
    cfg: CoreConfig,
    store: Mutex<Store>,
    /// The device clock (§4.4). A leaf lock: taken last, nothing taken while it is held. A write
    /// takes it inside its store transaction (`stamp`); `peek_stamp` takes it with no store held.
    hlc: Mutex<HlcState>,
    identity: DeviceIdentity,
    /// True once the devices row has a salt. Cached so `lock_state` never reads SQLite.
    set_up: AtomicBool,
    /// The "Touch ID lockout pending" marker of the `settings` table (R179, `biometric.rs`),
    /// cached so a Touch ID attempt checks it without a store read. Set and cleared only with
    /// the stored marker.
    lockout_pending: AtomicBool,
    state: RwLock<Option<Arc<Unlocked>>>,
    /// Bumped by every `lock()` that ends an unlocked session.
    epoch: AtomicU64,
    /// Bumped by every `lock()` call, also when already locked. `unlock` and `setup` refuse
    /// to install keys if it changed while they derived them.
    lock_requests: AtomicU64,
    /// Carries `lock_requests`: every `lock()` call changes it, also while locked, so a Touch ID
    /// unlock that waits on its prompt wakes and cancels the prompt (plan 1D R15,
    /// `lock_request_watch`).
    lock_request_tx: watch::Sender<u64>,
    /// Carries `epoch`; async secret calls wait on it (§7 (b)).
    lock_tx: watch::Sender<u64>,
    events: broadcast::Sender<CoreEvent>,
    /// Every record a local write creates, sent after the commit (`Core::local_writes`).
    local_writes: broadcast::Sender<LocalWrite>,
    /// The vault of each commit that changed its set of valid members (`Core::member_changes`).
    member_changes: broadcast::Sender<VaultId>,
    /// The records of the commit that runs now, in write order (`write_entry_record_with`
    /// fills it, `commit_writes` empties it). Used only with the store mutex held, so one commit
    /// at a time. A leaf lock (see `Unlocked`).
    local_buffer: Mutex<Vec<LocalWrite>>,
    /// How many `WriteBlock` guards live per vault (`Core::block_writes`). A vault with no
    /// guard has no entry. A leaf lock (see `Unlocked`).
    write_blocks: Mutex<HashMap<VaultId, usize>>,
    #[cfg(test)]
    hooks: Mutex<HashMap<&'static str, TestHook>>,
}

/// A record created by a local write, with the vault it belongs to.
pub(crate) type LocalWrite = (VaultId, Record);

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Core>();
    // A sync session holds a guard across `.await`.
    assert_send_sync::<WriteBlock>();
};

type StateGuard<'a> = RwLockWriteGuard<'a, Option<Arc<Unlocked>>>;

impl Core {
    /// Opens the database, loads the device identity from the key store, and deletes a
    /// biometric cache item of another key generation (§7; best effort, a key store error on
    /// that optional item does not fail the open).
    ///
    /// The identity is created only when neither the key store nor the `devices` row has
    /// one. The identity is created here, before setup, so a transport can bind while the
    /// core needs setup. §7 lists key creation after the password; the order has no
    /// security effect. A `devices` row whose peer id has no matching key store item is
    /// `Error::KeyStore`: a new identity would not be a member of this device's vaults.
    pub fn open(cfg: CoreConfig) -> Result<Core> {
        let mut store = Store::open(&cfg.db_path)?;
        let stored_peer = store.device_peer_id()?;
        let identity = load_identity(&cfg.keystore, stored_peer)?;
        if stored_peer.is_none() {
            store.tx(|tx| Store::set_peer_id(tx, identity.peer_id()))?;
        }
        let setup = store.device_setup()?;
        let lockout_pending = crate::biometric::lockout_marker_set(&store);
        let hlc = HlcState::new(store.load_clock()?);
        drop_stale_biometric_cache(&cfg.keystore, setup.as_ref().map(|s| s.key_generation));
        let (lock_tx, _) = watch::channel(0);
        let (lock_request_tx, _) = watch::channel(0);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let (local_writes, _) = broadcast::channel(EVENT_CAPACITY);
        let (member_changes, _) = broadcast::channel(EVENT_CAPACITY);
        Ok(Core {
            inner: Arc::new(Inner {
                cfg,
                store: Mutex::new(store),
                hlc: Mutex::new(hlc),
                identity,
                set_up: AtomicBool::new(setup.is_some()),
                lockout_pending: AtomicBool::new(lockout_pending),
                state: RwLock::new(None),
                epoch: AtomicU64::new(0),
                lock_requests: AtomicU64::new(0),
                lock_request_tx,
                lock_tx,
                events,
                local_writes,
                member_changes,
                local_buffer: Mutex::default(),
                write_blocks: Mutex::default(),
                #[cfg(test)]
                hooks: Mutex::default(),
            }),
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.inner.identity.peer_id()
    }

    /// The Ed25519 seed, for a `Transport` implementation only (§3.1: one key for transport
    /// and records). UI code never calls this.
    pub fn transport_secret_key(&self) -> Zeroizing<[u8; 32]> {
        let bytes = self.inner.identity.to_bytes();
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes[..32]);
        seed
    }

    pub fn lock_state(&self) -> LockState {
        if self.current().is_some() {
            LockState::Unlocked
        } else if self.inner.set_up.load(Ordering::SeqCst) {
            LockState::Locked
        } else {
            LockState::NeedsSetup
        }
    }

    /// First run (§7): derives the local key from `password` with a fresh 16-byte salt and
    /// `cfg.kdf`, stores the salt, the parameters and a password check, and unlocks.
    ///
    /// An empty password is `Error::Schema("empty password")`. A `lock()` during the key
    /// derivation keeps the stored setup but returns `Error::Locked` and stays locked.
    pub fn setup(&self, password: &str) -> Result<()> {
        if password.is_empty() {
            return Err(Error::Schema("empty password".into()));
        }
        if self.inner.set_up.load(Ordering::SeqCst) {
            return Err(Error::AlreadySetUp);
        }
        let requests = self.inner.lock_requests.load(Ordering::SeqCst);
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let kdf = self.inner.cfg.kdf;
        // Argon2id runs outside the store lock; the insert re-checks that no salt exists.
        let local_key = derive_local_key(password, &salt, &kdf)?;
        self.test_hook("after_derive");
        let setup = DeviceSetup {
            salt,
            kdf,
            password_check: password_check(&local_key),
            key_generation: 0,
            index_generation: 0,
        };
        if !self
            .store()
            .tx(|tx| Store::insert_device_setup(tx, &setup))?
        {
            return Err(Error::AlreadySetUp);
        }
        self.inner.set_up.store(true, Ordering::SeqCst);
        let unlocked = Unlocked::new(
            local_key,
            HashMap::new(),
            Index::default(),
            (setup.key_generation, setup.index_generation),
            0,
            Vec::new(),
        );
        self.install(unlocked, requests, true).map(drop)
    }

    /// Unlock with the master password (§7). On an unlocked core this only checks the
    /// password. A `lock()` before the keys are in place makes this return `Error::Locked`.
    pub fn unlock(&self, password: &str) -> Result<()> {
        let requests = self.inner.lock_requests.load(Ordering::SeqCst);
        let setup = self.store().device_setup()?.ok_or(Error::NeedsSetup)?;
        // The stored parameters, not `cfg.kdf`: they made the stored check.
        let local_key = derive_local_key(password, &setup.salt, &setup.kdf)?;
        self.test_hook("after_derive");
        if !verify_password_check(&local_key, &setup.password_check) {
            return Err(Error::WrongPassword);
        }
        self.unlock_with_key(local_key, &setup, requests)
    }

    /// The rest of an unlock (§7), once `local_key` passed the password check of `setup`: the
    /// password unlock and the Touch ID unlock (`biometric.rs`) share it. `requests` is the lock
    /// count the caller read before it began: a `lock()` since then makes this return
    /// `Error::Locked` and installs nothing. On an unlocked core it does nothing.
    pub(crate) fn unlock_with_key(
        &self,
        local_key: LocalKey,
        setup: &DeviceSetup,
        requests: u64,
    ) -> Result<()> {
        if self.current().is_some() {
            return Ok(());
        }
        let (wrapped, (rows, damaged)) = {
            let store = self.store();
            (
                store.wrapped_keys(setup.key_generation)?,
                store.index_rows(setup.key_generation, setup.index_generation)?,
            )
        };
        let mut vault_keys = HashMap::with_capacity(wrapped.len());
        let mut unreadable_vaults = Vec::new();
        for (vault, w) in wrapped {
            // The password check passed, so a key that does not unwrap is damage. Only that
            // vault is unreadable; the others still open.
            match unwrap_vault_key(&local_key, vault, &w) {
                Ok(key) => {
                    vault_keys.insert(vault, Box::new(key));
                }
                Err(_) => unreadable_vaults.push(vault),
            }
        }
        let mut index = Index::default();
        // A row with a malformed id was skipped by the store; the entry gets a new row below.
        let mut index_skipped = damaged;
        for (vault, entry, blob) in rows {
            match open_row(&local_key, vault, entry, &blob) {
                Ok(row) => index.push(row),
                // The entry has no in-memory row now, so process_on_unlock writes it again.
                Err(_) => index_skipped += 1,
            }
        }
        let unlocked = Unlocked::new(
            local_key,
            vault_keys,
            index,
            (setup.key_generation, setup.index_generation),
            index_skipped,
            unreadable_vaults,
        );
        let Some(ours) = self.install(unlocked, requests, false)? else {
            return Ok(());
        };
        self.test_hook("unlock_after_install");
        // Only a lock ends the session here. Any other processing error is a diagnostic: the
        // records it left flagged wait for the next processing step, and the index rows read
        // above still show the vaults.
        let processed = match self.process_on_unlock() {
            Err(e) if !matches!(e, Error::Locked) => {
                ours.diagnostics().unlock_errors.push(e);
                Ok(())
            }
            other => other,
        };
        let mut state = self.state_write();
        let still_ours = state.as_ref().is_some_and(|s| Arc::ptr_eq(s, &ours));
        drop(ours);
        match processed {
            Err(e) => {
                // `Unlocked` was never broadcast, so no `Locked` either.
                let old = if still_ours {
                    self.end_session(&mut state)
                } else {
                    None
                };
                drop(state);
                drop(old);
                Err(e)
            }
            Ok(()) if still_ours => {
                self.broadcast(CoreEvent::Unlocked);
                Ok(())
            }
            // A concurrent unlock replaced our state after a lock; it broadcasts.
            Ok(()) if state.is_some() => Ok(()),
            Ok(()) => Err(Error::Locked),
        }
    }

    /// Lock (§7). Without unlocked state there is nothing to zeroize and no event. Every call,
    /// also while locked, cancels a password or Touch ID unlock in progress (the lock count and
    /// `lock_request_watch`).
    pub fn lock(&self) {
        let requests = self.inner.lock_requests.fetch_add(1, Ordering::SeqCst) + 1;
        // R15: wakes a Touch ID unlock that waits on its prompt; no receiver is not an error.
        self.inner.lock_request_tx.send_replace(requests);
        let mut state = self.state_write();
        let Some(old) = self.end_session(&mut state) else {
            return;
        };
        self.test_hook("lock_before_broadcast");
        self.broadcast(CoreEvent::Locked);
        drop(state);
        // Zeroizes now, or when the last in-flight call drops its clone.
        drop(old);
    }

    /// A new subscription to core events. Events sent before this call are not seen.
    pub fn events(&self) -> broadcast::Receiver<CoreEvent> {
        self.inner.events.subscribe()
    }

    /// A new subscription to the records that local writes create: every record `save`,
    /// `delete`, `move_to_vault`, `rename` and `create` store, with its vault, sent after the
    /// commit and in commit order (a move sends its two records in write order). A write that
    /// fails or rolls back sends nothing. Capacity `EVENT_CAPACITY`: a receiver that falls
    /// further behind gets `RecvError::Lagged`, and the sync session then re-sends its version
    /// vector. Records sent before this call are not seen.
    pub(crate) fn local_writes(&self) -> broadcast::Receiver<LocalWrite> {
        self.inner.local_writes.subscribe()
    }

    /// A new subscription to member-set changes: the vault of each commit that made a peer a
    /// valid member (`ingest_members` with new valid peers, the admit of a join). An open sync
    /// session of the vault sends `Members` again on it, so its peer can verify the new
    /// member's records and accept its `Hello`. Capacity `EVENT_CAPACITY`: a receiver that
    /// falls further behind gets `RecvError::Lagged` and must treat every vault as changed.
    /// Changes sent before this call are not seen.
    pub(crate) fn member_changes(&self) -> broadcast::Receiver<VaultId> {
        self.inner.member_changes.subscribe()
    }

    /// The set of valid members of `vault` changed and is committed: tells the sync sessions
    /// (`member_changes`) and the UI (`CoreEvent::VaultsChanged`; the scheduler rescans on
    /// it and dials the new member). Synchronous; no receiver is not an error.
    pub(crate) fn members_changed(&self, vault: VaultId) {
        let _ = self.inner.member_changes.send(vault);
        self.broadcast(CoreEvent::VaultsChanged);
    }

    /// Makes writes to `vault` return `Error::OwnHistoryBehind` until the returned guard (and
    /// every other guard of this vault) drops. Guards are counted, so two sessions can hold
    /// one vault. A write that a guard refuses writes nothing and does not stamp the clock. A
    /// write that passed its check before the guard existed still commits: the guard stops
    /// later writes only, so take it, then read the state it protects.
    pub(crate) fn block_writes(&self, vault: VaultId) -> WriteBlock {
        *self.write_blocks().entry(vault).or_default() += 1;
        WriteBlock {
            core: self.clone(),
            vault,
        }
    }

    /// Whether a `WriteBlock` of `vault` lives. Takes a leaf lock for one lookup.
    pub(crate) fn is_write_blocked(&self, vault: VaultId) -> bool {
        self.write_blocks().contains_key(&vault)
    }

    fn write_blocks(&self) -> MutexGuard<'_, HashMap<VaultId, usize>> {
        self.inner
            .write_blocks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The local-write buffer. A leaf lock. Callers hold the store mutex.
    pub(crate) fn local_buffer(&self) -> MutexGuard<'_, Vec<LocalWrite>> {
        self.inner
            .local_buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The checkpoint of `vault` for a peer with no records (§5 step 3): per entry the record of
    /// the highest version over the log and quarantine, among the records a receiver accepts
    /// (below a forked author's fork `seq`, SQ40), in wire form. The second value counts
    /// records that did not decode (`Store::checkpoint_records`). Works while locked: it reads
    /// ciphertext only. An unknown vault gives an empty checkpoint.
    pub(crate) fn checkpoint_records(&self, vault: VaultId) -> Result<(Vec<Record>, usize)> {
        self.store().checkpoint_records(vault)
    }

    /// Sends committed local writes to every `local_writes` receiver. No receiver is not an
    /// error. Synchronous, so a caller may hold the store mutex and keep commit order.
    pub(crate) fn publish_local_writes(&self, writes: Vec<LocalWrite>) {
        for write in writes {
            let _ = self.inner.local_writes.send(write);
        }
    }

    /// Runs `f` on the unlocked secrets. Returns `Error::Locked` if the core is locked, or
    /// if a lock happened while `f` ran (the result of `f` is dropped). A store write `f`
    /// committed stays committed.
    pub(crate) fn with_unlocked<R>(&self, f: impl FnOnce(&Unlocked) -> Result<R>) -> Result<R> {
        // Read the epoch before the state: a lock in between then shows as a changed epoch.
        let epoch = self.inner.epoch.load(Ordering::SeqCst);
        let unlocked = self.current().ok_or(Error::Locked)?;
        let out = f(&unlocked);
        drop(unlocked);
        if self.inner.epoch.load(Ordering::SeqCst) != epoch {
            return Err(Error::Locked);
        }
        out
    }

    /// A receiver that changes on every lock, for async secret calls (§7 (b)) and the burn of
    /// pending invites (`Invites::watch`). Subscribe first, then check the state: a lock
    /// before the subscription is not signalled.
    pub(crate) fn lock_watch(&self) -> watch::Receiver<u64> {
        self.inner.lock_tx.subscribe()
    }

    /// Waits until the core locks, then returns `Error::Locked`: the shape of an async
    /// secret call that waits on the user.
    #[cfg(test)]
    pub(crate) async fn wait_for_test(&self) -> Result<()> {
        let mut lock_rx = self.lock_watch();
        if self.current().is_none() {
            return Err(Error::Locked);
        }
        tokio::select! {
            _ = lock_rx.changed() => Err(Error::Locked),
            () = std::future::pending::<()>() => Ok(()),
        }
    }

    /// The number of `lock()` calls so far. A call that derives a key outside the store
    /// mutex reads it first and refuses to write (`Error::Locked`) if it changed.
    pub(crate) fn lock_requests(&self) -> u64 {
        self.inner.lock_requests.load(Ordering::SeqCst)
    }

    /// A receiver that changes on every `lock()` call, also while locked (plan 1D R15): the Touch
    /// ID unlock waits on it next to its prompt. `lock_watch` changes only when an unlocked
    /// session ends. Subscribe first, then read `lock_requests`: a lock in between then shows as
    /// a change.
    pub(crate) fn lock_request_watch(&self) -> watch::Receiver<u64> {
        self.inner.lock_request_tx.subscribe()
    }

    /// True if `u` is the unlocked state now, not a session a `lock()` ended. Writers call
    /// it with the store mutex held (see `Unlocked`).
    pub(crate) fn is_live(&self, u: &Unlocked) -> bool {
        self.current().is_some_and(|s| std::ptr::eq(&*s, u))
    }

    /// The unlocked state, if any. The read lock is held only for the clone.
    pub(crate) fn current(&self) -> Option<Arc<Unlocked>> {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn state_write(&self) -> StateGuard<'_> {
        self.inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the unlocked state, bumps `epoch` and signals the lock watch. The caller holds
    /// the write lock, so a `with_unlocked` that saw the old state sees the new epoch.
    fn end_session(&self, state: &mut StateGuard<'_>) -> Option<Arc<Unlocked>> {
        let old = state.take()?;
        let epoch = self.inner.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        self.inner.lock_tx.send_replace(epoch);
        Some(old)
    }

    /// Makes `unlocked` the state, and with `announce` broadcasts `Unlocked` in the same
    /// write section. `Error::Locked` (nothing installed) if `lock()` was called since
    /// `requests` was read. `Ok(None)` if the core is already unlocked (a concurrent unlock
    /// won); `unlocked` is dropped then.
    fn install(
        &self,
        unlocked: Unlocked,
        requests: u64,
        announce: bool,
    ) -> Result<Option<Arc<Unlocked>>> {
        let mut state = self.state_write();
        if self.inner.lock_requests.load(Ordering::SeqCst) != requests {
            return Err(Error::Locked);
        }
        if state.is_some() {
            return Ok(None);
        }
        let unlocked = Arc::new(unlocked);
        *state = Some(Arc::clone(&unlocked));
        if announce {
            self.broadcast(CoreEvent::Unlocked);
        }
        Ok(Some(unlocked))
    }

    pub(crate) fn store(&self) -> MutexGuard<'_, Store> {
        self.inner
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The Argon2id cost for a new local key (`CoreConfig::kdf`).
    pub(crate) fn kdf(&self) -> KdfParams {
        self.inner.cfg.kdf
    }

    pub(crate) fn keystore(&self) -> &KeyStore {
        &self.inner.cfg.keystore
    }

    /// The cached "Touch ID lockout pending" marker (R179, `biometric.rs`).
    pub(crate) fn lockout_pending_flag(&self) -> &AtomicBool {
        &self.inner.lockout_pending
    }

    pub(crate) fn identity(&self) -> &DeviceIdentity {
        &self.inner.identity
    }

    /// The name this device gives itself (`CoreConfig::device_name`).
    pub(crate) fn device_name(&self) -> &str {
        &self.inner.cfg.device_name
    }

    /// What this device could not read or cannot sync (see `Diagnostics`). `Err(Locked)` while
    /// locked. Read-only: one key store read per vault, never a write (R7). Call it off the UI
    /// thread, on `Unlocked` and on `VaultsChanged`.
    pub fn diagnostics(&self) -> Result<Diagnostics> {
        // The epoch of the session this call starts in. No unlocked-state guard is held across
        // the store and key store reads (a key store prompt must not block `lock()`); the
        // epoch is checked again at the end instead.
        let epoch = self.inner.epoch.load(Ordering::SeqCst);
        let (processing, unreadable, index_skipped) = self.with_unlocked(|u| {
            let processing = {
                let d = u.diagnostics();
                (d.damaged_vaults.clone(), d.damaged_entries.clone())
            };
            Ok((processing, u.unreadable_vaults().to_vec(), u.index_skipped))
        })?;
        let (damaged_vaults, damaged_entries) = processing;
        let mut member_skipped = BTreeMap::new();
        let vaults = {
            let store = self.store();
            let vaults = store.vault_ids()?;
            for vault in &vaults {
                member_skipped.insert(*vault, store.members(*vault)?.1);
            }
            vaults
        };
        #[cfg(test)]
        self.test_hook("diagnostics_after_ids");
        let mut missing_topic_keys = Vec::new();
        for vault in vaults {
            if !matches!(self.vault_topic(vault), Ok(Some(_))) {
                missing_topic_keys.push(vault);
            }
        }
        // A `leave_vault` since the first read deleted the vault and its topic key item: the
        // live ids decide which vaults every list may name.
        let live: BTreeSet<VaultId> = self.store().vault_ids()?.into_iter().collect();
        if self.inner.epoch.load(Ordering::SeqCst) != epoch {
            return Err(Error::Locked);
        }
        Ok(Diagnostics {
            unreadable_vaults: unreadable
                .into_iter()
                .filter(|v| live.contains(v))
                .collect(),
            damaged_vaults: damaged_vaults
                .into_iter()
                .filter(|v| live.contains(v))
                .collect(),
            damaged_entries: damaged_entries
                .iter()
                .filter(|(v, _)| live.contains(v))
                .count(),
            skipped_rows: index_skipped
                + member_skipped
                    .iter()
                    .filter(|(v, _)| live.contains(v))
                    .map(|(_, n)| n)
                    .sum::<usize>(),
            missing_topic_keys: missing_topic_keys
                .into_iter()
                .filter(|v| live.contains(v))
                .collect(),
        })
    }

    /// The rendezvous topic of every vault on this device (§4.5), in vault id order:
    /// `Store::vault_ids`, the topic key from the key store, `crypto::topic`. Works while
    /// locked: the topic keys are not wrapped. A vault whose topic key item is missing or not
    /// 32 bytes is left out (it cannot sync); a key store failure is an error.
    pub(crate) fn vault_topics(&self) -> Result<Vec<(VaultId, Topic)>> {
        let vaults = self.store().vault_ids()?;
        let mut out = Vec::with_capacity(vaults.len());
        for vault in vaults {
            if let Some(topic) = self.vault_topic(vault)? {
                out.push((vault, topic));
            }
        }
        Ok(out)
    }

    /// The topic of `vault` from its topic key item alone (`None` for a missing item or one
    /// that is not 32 bytes); a key store failure is an error.
    pub(crate) fn vault_topic(&self, vault: VaultId) -> Result<Option<Topic>> {
        let Some(item) = self.keystore().get(&topic_key_account(vault))? else {
            return Ok(None);
        };
        let mut bytes = Zeroizing::new([0u8; 32]);
        if item.len() != bytes.len() {
            return Ok(None);
        }
        bytes.copy_from_slice(&item);
        Ok(Some(crypto::topic(&TopicKey::from_bytes(*bytes))))
    }

    /// Wall ms of the core clock: the time base of `PeerVector::at`,
    /// `MemberHealth::received_all_at`, `MemberHealth::peer_had_all_at` and
    /// `InviteTicket::expires_at`.
    pub fn now_ms(&self) -> u64 {
        self.inner.cfg.clock.now_ms()
    }

    /// Stamps a local write (§4.4) and stores the clock in `tx`, so the stored clock is
    /// never behind a committed stamp. If `tx` rolls back, the clock in memory stays ahead
    /// of the stored one; later stamps are still greater than every committed stamp.
    pub(crate) fn stamp(&self, tx: &Transaction) -> Result<Hlc> {
        let mut hlc = self
            .inner
            .hlc
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let stamp = hlc.stamp(self.now_ms())?;
        Store::save_clock(tx, stamp)?;
        Ok(stamp)
    }

    /// Merges the stamp of a received record into the clock (§4.4) and stores the clock in
    /// `tx`. `Error::ClockTooFarAhead` (clock unchanged) for a stamp more than one hour ahead of
    /// now. The clock is the one `stamp` uses, so a later local stamp is above every ingested
    /// record. If `tx` rolls back, the clock in memory stays ahead, as for `stamp`.
    pub(crate) fn observe(&self, tx: &Transaction, h: Hlc) -> Result<()> {
        let mut hlc = self
            .inner
            .hlc
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        hlc.observe(h, self.now_ms())?;
        Store::save_clock(tx, hlc.last())
    }

    /// The stamp the next local write would get. Changes and stores nothing (`entry.measure`).
    pub(crate) fn peek_stamp(&self) -> Result<Hlc> {
        self.inner
            .hlc
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peek(self.now_ms())
    }

    /// Sends to every subscriber. No subscriber is not an error. Synchronous, so it is safe
    /// inside the state write section.
    pub(crate) fn broadcast(&self, event: CoreEvent) {
        let _ = self.inner.events.send(event);
    }

    /// Runs and removes the test hook `name`, if one is set. No-op outside tests.
    #[cfg(test)]
    pub(crate) fn test_hook(&self, name: &str) {
        let hook = self
            .inner
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name);
        if let Some(hook) = hook {
            hook(self);
        }
    }

    #[cfg(not(test))]
    pub(crate) fn test_hook(&self, _: &str) {}

    /// Sets a one-shot action at the point `name` (`after_derive`, `unlock_after_install`,
    /// `lock_before_broadcast`, `write_before_store`, `password_after_derive`,
    /// `search_before_mark_lost`, `session_settled`, `session_ingested`, `own_snapshot`,
    /// `diagnostics_after_ids`, `biometric_after_match`, `clients_after_commit`,
    /// `connected_after_commit`, `check_login_after_select`).
    #[cfg(test)]
    pub(crate) fn set_test_hook(
        &self,
        name: &'static str,
        hook: impl Fn(&Core) + Send + Sync + 'static,
    ) {
        self.inner
            .hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name, Arc::new(hook));
    }
}

/// The device identity from the key store. `stored` is the peer id in the `devices` row.
/// - no item, no row peer id: a new identity, stored in the key store;
/// - an item, no row peer id: the item is adopted;
/// - a row peer id with no item or another item: `Error::KeyStore`, nothing is written.
///
/// An item that does not parse is `Error::Crypto`, never replaced.
fn load_identity(keys: &KeyStore, stored: Option<PeerId>) -> Result<DeviceIdentity> {
    let changed = || Error::KeyStore("device identity missing or changed in the keychain".into());
    match keys.get(DEVICE_IDENTITY)? {
        Some(bytes) => {
            let identity = DeviceIdentity::from_bytes(&bytes)?;
            match stored {
                Some(peer) if peer != identity.peer_id() => Err(changed()),
                _ => Ok(identity),
            }
        }
        None if stored.is_some() => Err(changed()),
        None => {
            let identity = DeviceIdentity::generate();
            keys.put(DEVICE_IDENTITY, &identity.to_bytes())?;
            Ok(identity)
        }
    }
}

/// Deletes the biometric cache item unless it holds the local key of `key_generation`
/// (§7 master-password change). A payload that does not parse is deleted too; before setup
/// (`None`) every item is stale, so it is deleted without a read.
///
/// Best effort: the item is optional, so a key store error never fails `Core::open`. An item
/// that cannot be read is left as it is; the next open checks it again, and the Touch ID unlock
/// (`biometric.rs`) checks the generation before it uses the key. On macOS the item reads only
/// through the Touch ID prompt (`KeyStore::Keychain`), so a set-up core leaves it to that check.
/// A failed delete is left for the next open too.
fn drop_stale_biometric_cache(keys: &KeyStore, key_generation: Option<u64>) {
    let Some(key_generation) = key_generation else {
        let _ = keys.delete(BIOMETRIC_LOCAL_KEY);
        return;
    };
    let Ok(Some(item)) = keys.get(BIOMETRIC_LOCAL_KEY) else {
        return;
    };
    let current = from_canonical::<BiometricCachePayload>(&item)
        .is_ok_and(|p| p.generation == key_generation);
    if !current {
        let _ = keys.delete(BIOMETRIC_LOCAL_KEY);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, Weak};
    use std::time::Duration;

    use super::*;
    use crate::index::{IndexRow, seal_row};
    use crate::keystore::MemoryKeyStore;
    use crate::model::Kind;
    use crate::testutil::{biometric_item, core_in, open_in, reopen, vault_key};
    use crate::{EntryId, crypto};

    const PW: &str = "correct horse";

    impl Core {
        fn unlocked_weak(&self) -> Option<Weak<Unlocked>> {
            self.inner
                .state
                .read()
                .unwrap()
                .as_ref()
                .map(Arc::downgrade)
        }
    }

    fn setup_core() -> (tempfile::TempDir, Core, MemoryKeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        (dir, c, ks)
    }

    fn store_at(dir: &std::path::Path) -> Store {
        Store::open(&dir.join("p2pass.db")).unwrap()
    }

    fn local_key_at(dir: &std::path::Path) -> LocalKey {
        let s = store_at(dir).device_setup().unwrap().unwrap();
        derive_local_key(PW, &s.salt, &s.kdf).unwrap()
    }

    fn titled_row(vault: VaultId, entry: EntryId, author: PeerId) -> IndexRow {
        IndexRow {
            vault,
            entry_id: entry,
            kind: Kind::Login,
            title: Zeroizing::new("Bank".into()),
            username: None,
            urls: vec![],
            rp_id: None,
            folder: None,
            field_names: vec![],
            deleted: false,
            version: (1, 0, author),
        }
    }

    /// Stores one sealed index row with a title, then locks and unlocks so the in-memory
    /// index holds it.
    fn with_titled_row(dir: &std::path::Path, c: &Core) {
        let lk = local_key_at(dir);
        let (v, e) = (VaultId([1; 32]), EntryId([1; 16]));
        let row = titled_row(v, e, c.peer_id());
        store_at(dir)
            .tx(|tx| Store::put_index_row(tx, v, e, (0, 0), row.version, &seal_row(&lk, &row)?))
            .unwrap();
        c.lock();
        c.unlock(PW).unwrap();
        assert_eq!(c.with_unlocked(|u| Ok(u.index().len())).unwrap(), 1);
    }

    /// Every event received so far.
    fn drain(ev: &mut broadcast::Receiver<CoreEvent>) -> Vec<CoreEvent> {
        std::iter::from_fn(|| ev.try_recv().ok()).collect()
    }

    /// The lock state the last event announces.
    fn announced(events: &[CoreEvent]) -> Option<LockState> {
        events.last().map(|e| match e {
            CoreEvent::Locked => LockState::Locked,
            CoreEvent::Unlocked => LockState::Unlocked,
            CoreEvent::VaultsChanged
            | CoreEvent::ClientsChanged
            | CoreEvent::EntriesChanged { .. }
            | CoreEvent::QuarantineChanged { .. }
            | CoreEvent::ForkDetected { .. }
            | CoreEvent::SyncStatus { .. }
            | CoreEvent::LanBlocked { .. }
            | CoreEvent::JoinConfirm { .. }
            | CoreEvent::JoinConfirmClosed { .. }
            | CoreEvent::JoinAdmittedNoAck { .. } => panic!("unexpected {e:?}"),
        })
    }

    #[test]
    fn fresh_core_needs_setup() {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        assert_eq!(c.lock_state(), LockState::NeedsSetup);
        assert!(matches!(c.unlock(PW), Err(Error::NeedsSetup)));
        assert!(matches!(c.with_unlocked(|_| Ok(())), Err(Error::Locked)));
    }

    #[test]
    fn setup_then_unlocked_then_reopen_locked() {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        let mut ev = c.events();
        c.setup(PW).unwrap();
        assert_eq!(c.lock_state(), LockState::Unlocked);
        assert!(matches!(ev.try_recv().unwrap(), CoreEvent::Unlocked));
        drop(c);
        let c = reopen(dir.path(), &ks);
        assert_eq!(c.lock_state(), LockState::Locked);
        let mut ev = c.events();
        c.unlock(PW).unwrap();
        assert_eq!(c.lock_state(), LockState::Unlocked);
        assert!(matches!(ev.try_recv().unwrap(), CoreEvent::Unlocked));
    }

    #[test]
    fn setup_twice_is_error() {
        let (dir, c, ks) = setup_core();
        assert!(matches!(c.setup("x"), Err(Error::AlreadySetUp)));
        c.lock();
        assert!(matches!(c.setup("x"), Err(Error::AlreadySetUp)));
        let c = reopen(dir.path(), &ks);
        assert!(matches!(c.setup("x"), Err(Error::AlreadySetUp)));
        c.unlock(PW).unwrap();
    }

    #[test]
    fn empty_password_refused_at_setup() {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        assert!(matches!(c.setup(""), Err(Error::Schema(m)) if m == "empty password"));
        assert_eq!(c.lock_state(), LockState::NeedsSetup);
        assert_eq!(store_at(dir.path()).device_setup().unwrap(), None);
    }

    #[test]
    fn wrong_password_with_zero_vaults() {
        let (dir, c, _) = setup_core();
        c.lock();
        let before = store_at(dir.path()).device_setup().unwrap();
        for _ in 0..5 {
            assert!(matches!(c.unlock("wrong"), Err(Error::WrongPassword)));
        }
        assert!(matches!(c.unlock(""), Err(Error::WrongPassword)));
        assert_eq!(c.lock_state(), LockState::Locked);
        assert_eq!(store_at(dir.path()).device_setup().unwrap(), before);
        c.unlock(PW).unwrap();
        assert_eq!(c.lock_state(), LockState::Unlocked);
    }

    #[test]
    fn unlock_while_unlocked_checks_password_only() {
        let (_dir, c, _) = setup_core();
        let weak = c.unlocked_weak().unwrap();
        let mut ev = c.events();
        assert!(matches!(c.unlock("wrong"), Err(Error::WrongPassword)));
        assert_eq!(c.lock_state(), LockState::Unlocked);
        c.unlock(PW).unwrap();
        assert!(weak.upgrade().is_some(), "the unlocked state was replaced");
        assert!(ev.try_recv().is_err(), "no second Unlocked event");
    }

    #[test]
    fn kdf_params_stored_next_to_salt() {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        let s = store_at(dir.path()).device_setup().unwrap().unwrap();
        assert_eq!(s.kdf, KdfParams::TEST);
        assert_ne!(s.salt, [0u8; 16]);
        assert_eq!((s.key_generation, s.index_generation), (0, 0));
        let lk = derive_local_key(PW, &s.salt, &s.kdf).unwrap();
        assert!(verify_password_check(&lk, &s.password_check));
        let other = tempfile::tempdir().unwrap();
        let (c2, _, _) = core_in(other.path());
        c2.setup(PW).unwrap();
        let s2 = store_at(other.path()).device_setup().unwrap().unwrap();
        assert_ne!(s.salt, s2.salt, "salt is random per device");
    }

    #[test]
    fn unlock_uses_stored_params_not_config() {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        drop(c);
        let (clock, _) = Clock::manual(0);
        let c = Core::open(CoreConfig {
            db_path: dir.path().join("p2pass.db"),
            keystore: KeyStore::Memory(ks),
            kdf: KdfParams {
                m_kib: 128,
                t: 2,
                p: 1,
            },
            clock,
            device_name: "test".into(),
        })
        .unwrap();
        c.unlock(PW).unwrap();
    }

    #[test]
    fn peer_id_stable_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        let peer = c.peer_id();
        let stored = KeyStore::Memory(ks.clone())
            .get(DEVICE_IDENTITY)
            .unwrap()
            .unwrap();
        assert_eq!(stored.len(), 64);
        assert_eq!(DeviceIdentity::from_bytes(&stored).unwrap().peer_id(), peer);
        assert_eq!(*c.transport_secret_key(), stored[..32]);
        drop(c);
        assert_eq!(reopen(dir.path(), &ks).peer_id(), peer);
        let other = tempfile::tempdir().unwrap();
        assert_ne!(core_in(other.path()).0.peer_id(), peer);
    }

    #[test]
    fn malformed_identity_is_an_error_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let ks = MemoryKeyStore::default();
        KeyStore::Memory(ks.clone())
            .put(DEVICE_IDENTITY, &[1; 10])
            .unwrap();
        let (clock, _) = Clock::manual(0);
        let r = Core::open(CoreConfig {
            db_path: dir.path().join("p2pass.db"),
            keystore: KeyStore::Memory(ks.clone()),
            kdf: KdfParams::TEST,
            clock,
            device_name: "test".into(),
        });
        assert!(matches!(r, Err(Error::Crypto)));
        let kept = KeyStore::Memory(ks).get(DEVICE_IDENTITY).unwrap().unwrap();
        assert_eq!(&*kept, &[1; 10]);
    }

    #[test]
    fn lock_broadcasts_and_zeroizes() {
        let (dir, c, _) = setup_core();
        with_titled_row(dir.path(), &c);
        let weak = c.unlocked_weak().unwrap();
        let mut ev = c.events();
        c.lock();
        assert!(matches!(ev.try_recv().unwrap(), CoreEvent::Locked));
        assert!(weak.upgrade().is_none(), "keys and index outlived lock()");
        assert!(matches!(c.with_unlocked(|_| Ok(())), Err(Error::Locked)));
        assert_eq!(c.lock_state(), LockState::Locked);
    }

    #[test]
    fn lock_when_locked_is_a_quiet_no_op() {
        let (_dir, c, _) = setup_core();
        c.lock();
        let mut ev = c.events();
        c.lock();
        assert!(ev.try_recv().is_err());
        let dir = tempfile::tempdir().unwrap();
        let (fresh, _, _) = core_in(dir.path());
        let mut ev = fresh.events();
        fresh.lock();
        assert!(ev.try_recv().is_err());
        assert_eq!(fresh.lock_state(), LockState::NeedsSetup);
    }

    #[test]
    fn events_without_receivers_do_not_fail() {
        let (_dir, c, _) = setup_core();
        c.lock();
        c.unlock(PW).unwrap();
        c.lock();
    }

    #[test]
    fn lock_fails_in_flight_secret_call() {
        let (dir, c, _) = setup_core();
        with_titled_row(dir.path(), &c);
        let weak = c.unlocked_weak().unwrap();
        let (b1, b2) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let a = {
            let (c, b1, b2) = (c.clone(), Arc::clone(&b1), Arc::clone(&b2));
            std::thread::spawn(move || {
                c.with_unlocked(|u| {
                    b1.wait();
                    b2.wait();
                    Ok(u.index().len())
                })
            })
        };
        b1.wait();
        c.lock();
        b2.wait();
        assert!(matches!(a.join().unwrap(), Err(Error::Locked)));
        assert!(weak.upgrade().is_none(), "keys outlived the in-flight call");
    }

    #[test]
    fn secret_call_after_relock_and_unlock_is_still_locked() {
        // Lock and unlock again while a call runs: the call held the old secrets.
        let (_dir, c, _) = setup_core();
        let (b1, b2) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let a = {
            let (c, b1, b2) = (c.clone(), Arc::clone(&b1), Arc::clone(&b2));
            std::thread::spawn(move || {
                c.with_unlocked(|_| {
                    b1.wait();
                    b2.wait();
                    Ok(())
                })
            })
        };
        b1.wait();
        c.lock();
        c.unlock(PW).unwrap();
        b2.wait();
        assert!(matches!(a.join().unwrap(), Err(Error::Locked)));
        assert!(c.with_unlocked(|_| Ok(())).is_ok());
    }

    #[tokio::test]
    async fn lock_cancels_waiting_async_call() {
        let (_dir, c, _) = setup_core();
        let waiting = c.wait_for_test();
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut waiting)
                .await
                .is_err(),
            "the call should wait while unlocked"
        );
        c.lock();
        assert!(matches!(waiting.await, Err(Error::Locked)));
        assert!(matches!(c.wait_for_test().await, Err(Error::Locked)));
    }

    #[test]
    fn lock_watch_changes_on_lock() {
        let (_dir, c, _) = setup_core();
        let rx = c.lock_watch();
        assert!(!rx.has_changed().unwrap());
        c.lock();
        assert!(rx.has_changed().unwrap());
    }

    #[test]
    fn vault_topics_lists_every_vault_topic_while_locked() {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        assert!(c.vault_topics().unwrap().is_empty());
        let first = c.vault().create("one").unwrap();
        let second = c.vault().create("two").unwrap();
        let topic_of = |v| crypto::topic(&crypto::topic_key(&vault_key(&c, v)));
        let mut want = vec![(first, topic_of(first)), (second, topic_of(second))];
        want.sort_by_key(|(v, _)| *v);
        assert_ne!(want[0].1, want[1].1);
        c.lock();
        assert_eq!(c.lock_state(), LockState::Locked);
        assert_eq!(c.vault_topics().unwrap(), want);
        // A vault without its topic key item cannot sync and is left out.
        c.keystore().delete(&topic_key_account(first)).unwrap();
        assert_eq!(
            c.vault_topics().unwrap(),
            want.into_iter()
                .filter(|(v, _)| *v != first)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn unlock_loads_wrapped_keys_and_index_rows() {
        let (dir, c, ks) = setup_core();
        let lk = local_key_at(dir.path());
        let vault = VaultId([1; 32]);
        let me = c.peer_id();
        let row = |entry| titled_row(vault, entry, me);
        let (good, bad, other_gen) = (EntryId([1; 16]), EntryId([2; 16]), EntryId([3; 16]));
        let mut store = store_at(dir.path());
        store
            .tx(|tx| {
                let wrapped = crypto::wrap_vault_key(&lk, vault, &VaultKey::from_bytes([9; 32]));
                Store::put_wrapped_key(tx, vault, 0, &wrapped)?;
                Store::put_wrapped_key(tx, VaultId([2; 32]), 1, b"next generation")?;
                let v = (1, 0, me);
                Store::put_index_row(tx, vault, good, (0, 0), v, &seal_row(&lk, &row(good))?)?;
                // A row sealed for another entry fails its AAD.
                Store::put_index_row(tx, vault, bad, (0, 0), v, &seal_row(&lk, &row(good))?)?;
                Store::put_index_row(tx, vault, other_gen, (0, 1), v, b"not read")
            })
            .unwrap();
        drop(c);
        let c = reopen(dir.path(), &ks);
        c.unlock(PW).unwrap();
        c.with_unlocked(|u| {
            assert_eq!(u.vault_keys().len(), 1);
            assert_eq!(u.vault_keys()[&vault].as_bytes(), &[9; 32]);
            assert!(u.unreadable_vaults().is_empty());
            assert_eq!(u.index().rows(), [row(good)]);
            assert_eq!(u.index_skipped, 1);
            assert_eq!(u.local_key().as_bytes(), lk.as_bytes());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn damaged_wrapped_key_skips_only_that_vault() {
        let (dir, c, _) = setup_core();
        c.lock();
        let lk = local_key_at(dir.path());
        let (good, damaged) = (VaultId([1; 32]), VaultId([2; 32]));
        store_at(dir.path())
            .tx(|tx| {
                let wrapped = crypto::wrap_vault_key(&lk, good, &VaultKey::from_bytes([9; 32]));
                Store::put_wrapped_key(tx, good, 0, &wrapped)?;
                Store::put_wrapped_key(tx, damaged, 0, &[0; 72])
            })
            .unwrap();
        c.unlock(PW).unwrap();
        assert_eq!(c.lock_state(), LockState::Unlocked);
        c.with_unlocked(|u| {
            assert_eq!(u.vault_keys().keys().collect::<Vec<_>>(), [&good]);
            assert_eq!(u.unreadable_vaults(), [damaged]);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn diagnostics_of_a_clean_core_are_empty() {
        let (_dir, c, _) = setup_core();
        assert_eq!(c.diagnostics().unwrap(), Diagnostics::default());
        c.vault().create("one").unwrap();
        assert_eq!(c.diagnostics().unwrap(), Diagnostics::default());
    }

    #[test]
    fn diagnostics_need_unlocked() {
        let (_dir, c, _) = setup_core();
        c.lock();
        assert!(matches!(c.diagnostics(), Err(Error::Locked)));
    }

    #[test]
    fn diagnostics_report_a_missing_topic_key() {
        let (_dir, c, _) = setup_core();
        let (first, second) = (
            c.vault().create("one").unwrap(),
            c.vault().create("two").unwrap(),
        );
        c.keystore().delete(&topic_key_account(first)).unwrap();
        let d = c.diagnostics().unwrap();
        assert_eq!(d.missing_topic_keys, [first]);
        assert!(d.unreadable_vaults.is_empty() && d.damaged_vaults.is_empty());
        // An item that is not 32 bytes counts as missing too.
        c.keystore()
            .put(&topic_key_account(second), b"short")
            .unwrap();
        let mut want = vec![first, second];
        want.sort();
        assert_eq!(c.diagnostics().unwrap().missing_topic_keys, want);
        // Read only: nothing was written back.
        assert!(
            c.keystore()
                .get(&topic_key_account(first))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn diagnostics_report_an_unreadable_vault() {
        let (dir, c, _) = setup_core();
        let damaged = VaultId([2; 32]);
        store_at(dir.path())
            .tx(|tx| {
                Store::insert_vault(tx, damaged, c.peer_id())?;
                Store::put_wrapped_key(tx, damaged, 0, &[0; 72])
            })
            .unwrap();
        c.lock();
        c.unlock(PW).unwrap();
        let d = c.diagnostics().unwrap();
        assert_eq!(d.unreadable_vaults, [damaged]);
        // No topic key item was ever written for it.
        assert_eq!(d.missing_topic_keys, [damaged]);
        assert_eq!(d.damaged_entries, 0);
    }

    #[test]
    fn diagnostics_count_skipped_index_and_member_rows() {
        let (dir, c, _) = setup_core();
        let (a, b) = (
            c.vault().create("one").unwrap(),
            c.vault().create("two").unwrap(),
        );
        let unreadable = VaultId([2; 32]);
        let me = c.peer_id();
        c.lock();
        store_at(dir.path())
            .tx(|tx| {
                Store::insert_vault(tx, unreadable, me)?;
                Store::put_wrapped_key(tx, unreadable, 0, &[0; 72])?;
                // 2 index rows that do not decrypt, one of them of the unreadable vault.
                Store::put_index_row(tx, a, EntryId([2; 16]), (0, 0), (1, 0, me), b"junk")?;
                Store::put_index_row(tx, unreadable, EntryId([3; 16]), (0, 0), (1, 0, me), b"junk")?;
                // 3 member rows that do not decode, over two vaults.
                for (vault, member) in [(a, 7u8), (b, 8), (b, 9)] {
                    tx.execute(
                        "INSERT INTO members (vault_id, member, added_by, wire) VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![vault.0, [member; 32], [1u8; 32], b"junk".to_vec()],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        c.unlock(PW).unwrap();
        let d = c.diagnostics().unwrap();
        assert_eq!(d.unreadable_vaults, [unreadable]);
        assert_eq!(d.skipped_rows, 5);
    }

    #[test]
    fn diagnostics_after_a_lock_during_the_call_are_locked() {
        let (_dir, c, _) = setup_core();
        c.vault().create("one").unwrap();
        c.set_test_hook("diagnostics_after_ids", Core::lock);
        assert!(matches!(c.diagnostics(), Err(Error::Locked)));
    }

    #[test]
    fn diagnostics_drop_a_vault_left_during_the_call() {
        let (_dir, c, _) = setup_core();
        let (keep, left) = (
            c.vault().create("one").unwrap(),
            c.vault().create("two").unwrap(),
        );
        c.keystore().delete(&topic_key_account(keep)).unwrap();
        // Processing damage of both vaults, as unlock processing records it.
        c.with_unlocked(|u| {
            let mut d = u.diagnostics();
            for v in [keep, left] {
                d.damaged_vaults.insert(v);
                d.damaged_entries.insert((v, EntryId([1; 16])));
            }
            Ok(())
        })
        .unwrap();
        // The leave runs after the vault ids were read, and deletes the topic key item.
        c.set_test_hook("diagnostics_after_ids", move |c: &Core| {
            c.leave_vault(left).unwrap();
        });
        let d = c.diagnostics().unwrap();
        assert_eq!(d.damaged_vaults, [keep]);
        assert_eq!(d.damaged_entries, 1);
        assert_eq!(d.missing_topic_keys, [keep]);
        assert!(d.unreadable_vaults.is_empty());
    }

    #[test]
    fn diagnostics_drop_a_left_vault() {
        let (dir, c, _) = setup_core();
        let damaged = VaultId([2; 32]);
        store_at(dir.path())
            .tx(|tx| {
                Store::insert_vault(tx, damaged, c.peer_id())?;
                Store::put_wrapped_key(tx, damaged, 0, &[0; 72])
            })
            .unwrap();
        c.lock();
        c.unlock(PW).unwrap();
        assert_eq!(c.diagnostics().unwrap().unreadable_vaults, [damaged]);
        c.leave_vault(damaged).unwrap();
        assert_eq!(c.diagnostics().unwrap(), Diagnostics::default());
    }

    #[test]
    fn failed_unlock_processing_is_a_diagnostic_not_an_error() {
        let (_dir, c, _) = setup_core();
        c.lock();
        let rx = c.lock_watch();
        let mut ev = c.events();
        crate::failpoint::arm("process_on_unlock");
        c.unlock(PW).unwrap();
        assert_eq!(c.lock_state(), LockState::Unlocked);
        assert!(matches!(drain(&mut ev)[..], [CoreEvent::Unlocked]));
        assert!(!rx.has_changed().unwrap());
        c.with_unlocked(|u| {
            let d = u.diagnostics();
            assert!(
                matches!(&d.unlock_errors[..], [Error::Storage(m)] if m == "failpoint"),
                "{:?}",
                d.unlock_errors
            );
            Ok(())
        })
        .unwrap();
        // The next unlock processes again, with no error.
        c.lock();
        c.unlock(PW).unwrap();
        c.with_unlocked(|u| {
            assert!(u.diagnostics().unlock_errors.is_empty());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn lock_during_unlock_derivation_is_not_lost() {
        let (_dir, c, _) = setup_core();
        c.lock();
        let mut ev = c.events();
        c.set_test_hook("after_derive", Core::lock);
        assert!(matches!(c.unlock(PW), Err(Error::Locked)));
        assert_eq!(c.lock_state(), LockState::Locked);
        assert!(drain(&mut ev).is_empty());
        c.unlock(PW).unwrap();
        assert_eq!(c.lock_state(), LockState::Unlocked);
    }

    #[test]
    fn lock_during_setup_derivation_is_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        let mut ev = c.events();
        c.set_test_hook("after_derive", Core::lock);
        assert!(matches!(c.setup(PW), Err(Error::Locked)));
        assert_eq!(c.lock_state(), LockState::Locked);
        assert!(drain(&mut ev).is_empty());
        assert!(store_at(dir.path()).device_setup().unwrap().is_some());
        c.unlock(PW).unwrap();
    }

    #[test]
    fn lock_between_install_and_unlocked_event() {
        let (_dir, c, _) = setup_core();
        c.lock();
        let mut ev = c.events();
        c.set_test_hook("unlock_after_install", Core::lock);
        assert!(matches!(c.unlock(PW), Err(Error::Locked)));
        let events = drain(&mut ev);
        assert!(matches!(events[..], [CoreEvent::Locked]), "{events:?}");
        assert_eq!(announced(&events), Some(c.lock_state()));
        assert_eq!(c.lock_state(), LockState::Locked);
    }

    #[test]
    fn unlock_between_lock_state_change_and_locked_event() {
        let (_dir, c, _) = setup_core();
        let mut ev = c.events();
        let second = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&second);
        c.set_test_hook("lock_before_broadcast", move |c: &Core| {
            let c = c.clone();
            *slot.lock().unwrap() = Some(std::thread::spawn(move || c.unlock(PW)));
            // Time for the second unlock to run as far as it can.
            std::thread::sleep(Duration::from_millis(100));
        });
        c.lock();
        let second = second.lock().unwrap().take().unwrap();
        second.join().unwrap().unwrap();
        let events = drain(&mut ev);
        assert!(
            matches!(events[..], [CoreEvent::Locked, CoreEvent::Unlocked]),
            "{events:?}"
        );
        assert_eq!(announced(&events), Some(c.lock_state()));
        assert_eq!(c.lock_state(), LockState::Unlocked);
    }

    #[test]
    fn row_peer_id_without_keychain_item_is_refused() {
        let (dir, c, ks) = setup_core();
        let peer = c.peer_id();
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        keys.delete(DEVICE_IDENTITY).unwrap();
        assert!(
            matches!(open_in(dir.path(), &ks), Err(Error::KeyStore(m)) if m == "device identity missing or changed in the keychain")
        );
        assert!(
            keys.get(DEVICE_IDENTITY).unwrap().is_none(),
            "no new identity"
        );
        assert_eq!(store_at(dir.path()).device_peer_id().unwrap(), Some(peer));
    }

    #[test]
    fn row_peer_id_with_other_keychain_identity_is_refused() {
        let (dir, c, ks) = setup_core();
        let peer = c.peer_id();
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        let other = DeviceIdentity::generate();
        keys.put(DEVICE_IDENTITY, &other.to_bytes()).unwrap();
        assert!(matches!(open_in(dir.path(), &ks), Err(Error::KeyStore(_))));
        assert_eq!(
            &*keys.get(DEVICE_IDENTITY).unwrap().unwrap(),
            &*other.to_bytes()
        );
        assert_eq!(store_at(dir.path()).device_peer_id().unwrap(), Some(peer));
    }

    #[test]
    fn keychain_identity_adopted_by_new_database() {
        let (dir, c, ks) = setup_core();
        let peer = c.peer_id();
        drop(c);
        let fresh = tempfile::tempdir().unwrap();
        let c = open_in(fresh.path(), &ks).unwrap();
        assert_eq!(c.peer_id(), peer);
        assert_eq!(store_at(fresh.path()).device_peer_id().unwrap(), Some(peer));
        assert_eq!(c.lock_state(), LockState::NeedsSetup);
        drop(dir);
    }

    #[test]
    fn stale_biometric_generation_deleted_on_open() {
        let (dir, c, ks) = setup_core();
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(7)).unwrap();
        let _c = reopen(dir.path(), &ks);
        assert!(keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_none());
    }

    #[test]
    fn current_biometric_generation_kept_on_open() {
        let (dir, c, ks) = setup_core();
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(0)).unwrap();
        let _c = reopen(dir.path(), &ks);
        assert_eq!(
            &*keys.get(BIOMETRIC_LOCAL_KEY).unwrap().unwrap(),
            &biometric_item(0)
        );
    }

    #[test]
    fn biometric_item_read_failure_does_not_fail_open() {
        let (dir, c, ks) = setup_core();
        let peer = c.peer_id();
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(7)).unwrap();
        ks.fail_reads_of(BIOMETRIC_LOCAL_KEY);
        let c = open_in(dir.path(), &ks).unwrap();
        assert_eq!(c.peer_id(), peer);
        assert_eq!(c.lock_state(), LockState::Locked);
        c.unlock(PW).unwrap();
    }

    /// Before setup every item is stale: it is deleted without a read (on macOS the item reads
    /// only through the Touch ID prompt).
    #[test]
    fn unset_biometric_item_deleted_without_a_read() {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(0)).unwrap();
        ks.fail_reads_of(BIOMETRIC_LOCAL_KEY);
        let reads = ks.reads();
        let _c = reopen(dir.path(), &ks);
        ks.heal_reads();
        assert!(keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_none());
        // `reopen` read only the device identity.
        assert_eq!(ks.reads() - reads, 2, "the identity, then the check above");
    }

    /// Plan 1D R15: every `lock()` call changes the lock-request watch, also while locked (the
    /// lock watch changes only when an unlocked session ends).
    #[test]
    fn lock_request_watch_changes_on_every_lock() {
        let (_dir, c, _) = setup_core();
        let mut requests = c.lock_request_watch();
        let mut ends = c.lock_watch();
        c.lock();
        assert!(requests.has_changed().unwrap());
        assert!(ends.has_changed().unwrap());
        requests.mark_unchanged();
        ends.mark_unchanged();
        assert_eq!(c.lock_state(), LockState::Locked);
        c.lock();
        assert!(requests.has_changed().unwrap(), "a lock while locked");
        assert!(!ends.has_changed().unwrap(), "no session ended");
        assert_eq!(*requests.borrow_and_update(), c.lock_requests());
    }

    #[test]
    fn malformed_or_unset_biometric_item_deleted_on_open() {
        let (dir, c, ks) = setup_core();
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, b"not cbor").unwrap();
        let _c = reopen(dir.path(), &ks);
        assert!(keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_none());
        // Before setup there is no key generation, so no item is current.
        let fresh = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(fresh.path());
        drop(c);
        let keys = KeyStore::Memory(ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(0)).unwrap();
        let _c = reopen(fresh.path(), &ks);
        assert!(keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_none());
    }
}
