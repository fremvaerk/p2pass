//! `Core`: the one handle every UI uses (§3). This module holds its lifecycle (§7): open,
//! first-run setup, password unlock and lock.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::from_canonical;
use crate::crypto::{
    KdfParams, LocalKey, VaultKey, derive_local_key, password_check, unwrap_vault_key,
    verify_password_check,
};
use crate::hlc::Clock;
use crate::identity::DeviceIdentity;
use crate::index::{Index, open_row};
use crate::keystore::KeyStore;
use crate::store::{DeviceSetup, Store};
use crate::{Error, PeerId, Result, VaultId};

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
#[derive(Clone, Debug)]
pub enum CoreEvent {
    Locked,
    Unlocked,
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
/// (`LocalKey`, `VaultKey` and the `Zeroizing` strings of `IndexRow`), so dropping an
/// `Unlocked` zeroizes it all.
// Readers arrive in Tasks 13–16 (vault and entry calls, search, unlock processing).
#[allow(dead_code)]
pub(crate) struct Unlocked {
    pub(crate) local_key: LocalKey,
    pub(crate) vault_keys: HashMap<VaultId, VaultKey>,
    pub(crate) index: Index,
    /// Index rows that did not decrypt at unlock and are not in `index`.
    pub(crate) index_skipped: usize,
}

/// The handle every UI uses. Clones share one core.
///
/// Lock model (§7): the state holds `Option<Arc<Unlocked>>`. A secret call (`with_unlocked`)
/// clones the `Arc` under a short read lock and runs without the lock. `lock()` swaps in
/// `None`, bumps `epoch` and signals the lock watch, then broadcasts `CoreEvent::Locked`.
/// The keys and the index zeroize when the last `Arc` drops: at once if no call is in
/// flight, else when the in-flight call returns. That call sees `epoch` changed, drops its
/// result and returns `Error::Locked`, so no secret read during a lock reaches a caller.
#[derive(Clone)]
pub struct Core {
    inner: Arc<Inner>,
}

struct Inner {
    cfg: CoreConfig,
    store: Mutex<Store>,
    identity: DeviceIdentity,
    /// True once the devices row has a salt. Cached so `lock_state` never reads SQLite.
    set_up: AtomicBool,
    state: RwLock<Option<Arc<Unlocked>>>,
    /// Bumped by every `lock()` that ends an unlocked session.
    epoch: AtomicU64,
    /// Carries `epoch`; async secret calls wait on it (§7 (b)).
    lock_tx: watch::Sender<u64>,
    events: broadcast::Sender<CoreEvent>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Core>();
};

impl Core {
    /// Opens the database, creates the device identity in the key store when it is missing,
    /// and deletes a biometric cache item of another key generation (§7).
    ///
    /// The identity is created here, before setup, so a transport can bind while the core
    /// needs setup. §7 lists key creation after the password; the order has no security
    /// effect.
    pub fn open(cfg: CoreConfig) -> Result<Core> {
        let mut store = Store::open(&cfg.db_path)?;
        let identity = load_or_create_identity(&cfg.keystore)?;
        store.tx(|tx| Store::set_peer_id(tx, identity.peer_id()))?;
        let setup = store.device_setup()?;
        drop_stale_biometric_cache(&cfg.keystore, setup.as_ref().map(|s| s.key_generation))?;
        let (lock_tx, _) = watch::channel(0);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Ok(Core {
            inner: Arc::new(Inner {
                cfg,
                store: Mutex::new(store),
                identity,
                set_up: AtomicBool::new(setup.is_some()),
                state: RwLock::new(None),
                epoch: AtomicU64::new(0),
                lock_tx,
                events,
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
    pub fn setup(&self, password: &str) -> Result<()> {
        if password.is_empty() {
            return Err(Error::Schema("empty password".into()));
        }
        if self.inner.set_up.load(Ordering::SeqCst) {
            return Err(Error::AlreadySetUp);
        }
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let kdf = self.inner.cfg.kdf;
        // Argon2id runs outside the store lock; the insert re-checks that no salt exists.
        let local_key = derive_local_key(password, &salt, &kdf)?;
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
        let installed = self.install(Unlocked {
            local_key,
            vault_keys: HashMap::new(),
            index: Index::default(),
            index_skipped: 0,
        });
        if installed {
            self.broadcast(CoreEvent::Unlocked);
        }
        Ok(())
    }

    /// Unlock with the master password (§7). On an unlocked core this only checks the
    /// password.
    pub fn unlock(&self, password: &str) -> Result<()> {
        let setup = self.store().device_setup()?.ok_or(Error::NeedsSetup)?;
        // The stored parameters, not `cfg.kdf`: they made the stored check.
        let local_key = derive_local_key(password, &setup.salt, &setup.kdf)?;
        if !verify_password_check(&local_key, &setup.password_check) {
            return Err(Error::WrongPassword);
        }
        if self.current().is_some() {
            return Ok(());
        }
        let (wrapped, rows) = {
            let store = self.store();
            (
                store.wrapped_keys(setup.key_generation)?,
                store.index_rows(setup.key_generation, setup.index_generation)?,
            )
        };
        let mut vault_keys = HashMap::with_capacity(wrapped.len());
        for (vault, w) in wrapped {
            // The password check passed, so a key that does not unwrap is damage: stay locked.
            vault_keys.insert(vault, unwrap_vault_key(&local_key, vault, &w)?);
        }
        let mut index = Index::default();
        let mut index_skipped = 0;
        for (vault, entry, blob) in rows {
            match open_row(&local_key, vault, entry, &blob) {
                Ok(row) => index.push(row),
                // rebuilt by process_on_unlock (Task 16)
                Err(_) => index_skipped += 1,
            }
        }
        let installed = self.install(Unlocked {
            local_key,
            vault_keys,
            index,
            index_skipped,
        });
        if !installed {
            return Ok(());
        }
        if let Err(e) = crate::ingest::process_on_unlock(self) {
            // Never report an error while staying unlocked.
            self.lock();
            return Err(e);
        }
        self.broadcast(CoreEvent::Unlocked);
        Ok(())
    }

    /// Lock (§7). A no-op when not unlocked.
    pub fn lock(&self) {
        let old = {
            let mut state = self
                .inner
                .state
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(old) = state.take() else {
                return;
            };
            // Inside the write section: a `with_unlocked` that saw the old state also sees
            // the new epoch when its call returns.
            let epoch = self.inner.epoch.fetch_add(1, Ordering::SeqCst) + 1;
            self.inner.lock_tx.send_replace(epoch);
            old
        };
        // Zeroizes now, or when the last in-flight call drops its clone.
        drop(old);
        self.broadcast(CoreEvent::Locked);
    }

    /// A new subscription to core events. Events sent before this call are not seen.
    pub fn events(&self) -> broadcast::Receiver<CoreEvent> {
        self.inner.events.subscribe()
    }

    /// Runs `f` on the unlocked secrets. Returns `Error::Locked` if the core is locked, or
    /// if a lock happened while `f` ran (the result of `f` is dropped).
    // Callers arrive in Tasks 13–16.
    #[allow(dead_code)]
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

    /// A receiver that changes on every lock, for async secret calls (§7 (b)). Subscribe
    /// first, then check the state: a lock before the subscription is not signalled.
    // Callers arrive with the async calls of plan 1B (CLI reads waiting for a confirm).
    #[allow(dead_code)]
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

    /// The unlocked state, if any. The read lock is held only for the clone.
    fn current(&self) -> Option<Arc<Unlocked>> {
        self.inner
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Stores `unlocked` unless the core is already unlocked (a concurrent unlock won);
    /// then `unlocked` is dropped and this returns false.
    fn install(&self, unlocked: Unlocked) -> bool {
        let mut state = self
            .inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if state.is_some() {
            return false;
        }
        *state = Some(Arc::new(unlocked));
        true
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.inner
            .store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends to every subscriber. No subscriber is not an error.
    fn broadcast(&self, event: CoreEvent) {
        let _ = self.inner.events.send(event);
    }
}

/// The device identity from the key store, created and stored when there is none. A stored
/// identity that does not parse is an error: replacing it would change this device's id.
fn load_or_create_identity(keys: &KeyStore) -> Result<DeviceIdentity> {
    if let Some(bytes) = keys.get(DEVICE_IDENTITY)? {
        return DeviceIdentity::from_bytes(&bytes);
    }
    let identity = DeviceIdentity::generate();
    keys.put(DEVICE_IDENTITY, &identity.to_bytes())?;
    Ok(identity)
}

/// Deletes the biometric cache item unless it holds the local key of `key_generation`
/// (§7 master-password change). A payload that does not parse is deleted too; before setup
/// (`None`) every item is stale.
fn drop_stale_biometric_cache(keys: &KeyStore, key_generation: Option<u64>) -> Result<()> {
    let Some(item) = keys.get(BIOMETRIC_LOCAL_KEY)? else {
        return Ok(());
    };
    let current = from_canonical::<BiometricCachePayload>(&item)
        .is_ok_and(|p| Some(p.generation) == key_generation);
    if !current {
        keys.delete(BIOMETRIC_LOCAL_KEY)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Barrier, Weak};
    use std::time::Duration;

    use super::*;
    use crate::codec::to_canonical;
    use crate::index::{IndexRow, seal_row};
    use crate::keystore::MemoryKeyStore;
    use crate::model::Kind;
    use crate::testutil::{core_in, reopen};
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

    fn biometric_item(generation: u64) -> Vec<u8> {
        to_canonical(&BiometricCachePayload {
            generation,
            boot_session: 1,
            local_key: vec![0x42; 32],
        })
        .unwrap()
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
        let (_dir, c, _) = setup_core();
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
        let (_dir, c, _) = setup_core();
        let weak = c.unlocked_weak().unwrap();
        let (b1, b2) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        let a = {
            let (c, b1, b2) = (c.clone(), Arc::clone(&b1), Arc::clone(&b2));
            std::thread::spawn(move || {
                c.with_unlocked(|u| {
                    b1.wait();
                    b2.wait();
                    Ok(u.index.len())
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
    fn unlock_loads_wrapped_keys_and_index_rows() {
        let (dir, c, ks) = setup_core();
        let s = store_at(dir.path()).device_setup().unwrap().unwrap();
        let lk = derive_local_key(PW, &s.salt, &s.kdf).unwrap();
        let vault = VaultId([1; 32]);
        let me = c.peer_id();
        let row = |entry: EntryId| IndexRow {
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
            version: (1, 0, me),
        };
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
            assert_eq!(u.vault_keys.len(), 1);
            assert_eq!(u.vault_keys[&vault].as_bytes(), &[9; 32]);
            assert_eq!(u.index.rows(), [row(good)]);
            assert_eq!(u.index_skipped, 1);
            assert_eq!(u.local_key.as_bytes(), lk.as_bytes());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn damaged_wrapped_key_fails_unlock_and_stays_locked() {
        let (dir, c, _) = setup_core();
        c.lock();
        store_at(dir.path())
            .tx(|tx| Store::put_wrapped_key(tx, VaultId([1; 32]), 0, &[0; 72]))
            .unwrap();
        assert!(matches!(c.unlock(PW), Err(Error::Crypto)));
        assert_eq!(c.lock_state(), LockState::Locked);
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
