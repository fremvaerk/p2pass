//! Master-password change (§7): a local generation switch.
//!
//! `change_password` (1) checks `old` against the stored password check and derives the new
//! local key with a fresh salt and `CoreConfig::kdf`, both outside the store mutex; (2) in one
//! transaction rewraps every vault key and reseals every index row of the current generations
//! under the new key, tagged `key_generation + 1`, stores the new salt, parameters and
//! password check with that generation, and deletes every row of another generation; (3)
//! deletes the biometric cache item; (4) leaves re-enrolment to the UI.
//!
//! On macOS the delete of (3) reaches the Touch ID item of the data-protection keychain
//! (`KeyStore::Keychain`, `biometric.rs`); it needs no Touch ID. The desktop reads the Touch ID
//! status after the change and offers the enrolment again (plan 1D R4).
//!
//! A crash before (2) commits leaves the old generation intact. A crash between (2) and (3)
//! leaves a stale biometric item, which `Core::open` deletes because its generation is not
//! `devices.key_generation` (on macOS, where `Core::open` cannot read the item, the Touch ID
//! unlock refuses and deletes it: `check_cache`). (§4.1 says the item is deleted before the
//! commit; §7 and the plan delete it after, and the generation check covers the gap.)
//!
//! A wrapped key that does not unwrap with the old key (a vault the session lists as
//! unreadable) cannot be rewrapped. Its blob moves to the new generation unchanged, so no data
//! is deleted; it stays unreadable. An index row that does not open is skipped and dropped, as
//! unlock skips it; the next unlock writes the entry's row again.

use rand::RngCore;
use rand::rngs::OsRng;

use crate::core::{BIOMETRIC_LOCAL_KEY, Core};
use crate::crypto::{
    derive_local_key, password_check, unwrap_vault_key, verify_password_check, wrap_vault_key,
};
use crate::index::{open_row, seal_row};
use crate::store::Store;
use crate::{Error, Result, failpoint};

impl Core {
    /// Changes the master password (§7). Requires the unlocked state and the right `old`
    /// (`Error::WrongPassword` otherwise, nothing changed). An empty `new` is
    /// `Error::Schema("empty password")`. A `lock()` during the key derivations makes this
    /// return `Error::Locked` and write nothing.
    ///
    /// After the switch commits, the unlocked state uses the new local key and generation for
    /// every later write, and the call returns `Ok` even if a `lock()` comes after the commit.
    /// The biometric cache item is deleted; a failure to delete it is not reported, because
    /// the password did change and `Core::open` deletes an item of another generation.
    pub fn change_password(&self, old: &str, new: &str) -> Result<()> {
        self.change_password_counting(old, new).map(drop)
    }

    /// `change_password`, returning the number of index rows that did not open and were
    /// dropped (diagnostics; tests read it).
    pub(crate) fn change_password_counting(&self, old: &str, new: &str) -> Result<usize> {
        let requests = self.lock_requests();
        if self.current().is_none() {
            return Err(Error::Locked);
        }
        if new.is_empty() {
            return Err(Error::Schema("empty password".into()));
        }
        let verified = self.store().device_setup()?.ok_or(Error::NeedsSetup)?;
        // The stored parameters, not `cfg.kdf`: they made the stored check.
        let old_key = derive_local_key(old, &verified.salt, &verified.kdf)?;
        if !verify_password_check(&old_key, &verified.password_check) {
            return Err(Error::WrongPassword);
        }
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let kdf = self.kdf();
        let new_key = derive_local_key(new, &salt, &kdf)?;
        self.test_hook("password_after_derive");

        let mut store = self.store();
        // No `lock()` since the start: the session that was unlocked then is still the state.
        let u = self.current().ok_or(Error::Locked)?;
        if self.lock_requests() != requests {
            return Err(Error::Locked);
        }
        // Another change may have committed while this one derived: `old` was checked
        // against a password setup that is no longer stored. (An index rebuild changes only
        // `index_generation`, which is not part of the check.)
        let (key_generation, index_generation) = u.generations();
        let stored = store.device_setup()?.ok_or(Error::NeedsSetup)?;
        let same_setup = stored.salt == verified.salt
            && stored.kdf == verified.kdf
            && stored.password_check == verified.password_check
            && stored.key_generation == verified.key_generation;
        if !same_setup || stored.key_generation != key_generation {
            return Err(Error::WrongPassword);
        }
        let next = key_generation
            .checked_add(1)
            .ok_or_else(|| Error::Storage("key generation overflow".into()))?;
        let wrapped = store.wrapped_keys(key_generation)?;
        // A row with a malformed id has the old generation tag: it is deleted with the others
        // and counted as skipped.
        let (rows, damaged) = store.index_rows(key_generation, index_generation)?;
        let skipped = store.tx(|tx| {
            for (vault, blob) in &wrapped {
                let rewrapped = match unwrap_vault_key(&old_key, *vault, blob) {
                    Ok(vk) => wrap_vault_key(&new_key, *vault, &vk),
                    // Damage: kept as it is (module docs).
                    Err(_) => blob.clone(),
                };
                Store::put_wrapped_key(tx, *vault, next, &rewrapped)?;
            }
            let mut skipped = damaged;
            for (vault, entry, blob) in &rows {
                let Ok(row) = open_row(&old_key, *vault, *entry, blob) else {
                    skipped += 1;
                    continue;
                };
                let sealed = seal_row(&new_key, &row)?;
                let tag = (next, index_generation);
                Store::put_index_row(tx, *vault, *entry, tag, row.version, &sealed)?;
            }
            Store::set_password_setup(tx, &salt, &kdf, &password_check(&new_key), next)?;
            Store::delete_wrapped_keys_except(tx, next)?;
            Store::delete_index_rows_except(tx, (next, index_generation))?;
            failpoint::hit("pw_before_commit")?;
            Ok(skipped)
        })?;
        // Still under the store mutex, so no write sees the new generation with the old key.
        u.set_local_key(new_key, next);
        failpoint::hit("pw_after_commit")?;
        // Best effort: the old generation's pages leave the `-wal` file now, not at the next
        // automatic checkpoint. `secure_delete` already cleared them in the database file.
        let _ = store.checkpoint();
        drop(store);
        drop(u);
        let _ = self.keystore().delete(BIOMETRIC_LOCAL_KEY);
        Ok(skipped)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use zeroize::Zeroizing;

    use crate::core::BIOMETRIC_LOCAL_KEY;
    use crate::crypto::{self, VaultKey, derive_local_key, verify_password_check};
    use crate::index::{IndexRow, seal_row};
    use crate::keystore::{KeyStore, MemoryKeyStore};
    use crate::model::{Entry, EntryBody, Kind, Login};
    use crate::store::{DeviceSetup, Store};
    use crate::testutil::{biometric_item, core_in, reopen};
    use crate::{Core, EntryId, Error, FolderFilter, LockState, VaultId, failpoint};

    const OLD: &str = "correct horse";
    const NEW: &str = "battery staple";

    struct Fixture {
        dir: tempfile::TempDir,
        c: Core,
        ks: MemoryKeyStore,
        v: VaultId,
        e: EntryId,
    }

    /// A core set up with `OLD`, one vault and one login in it.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        c.setup(OLD).unwrap();
        let v = c.vault().create("Personal").unwrap();
        let e = c.entry().save(v, &login("Bank")).unwrap();
        Fixture { dir, c, ks, v, e }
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

    fn store_at(dir: &Path) -> Store {
        Store::open(&dir.join("p2pass.db")).unwrap()
    }

    fn setup_at(dir: &Path) -> DeviceSetup {
        store_at(dir).device_setup().unwrap().unwrap()
    }

    /// Every wrapped key and index row on disk, with their generations.
    #[allow(clippy::type_complexity)]
    fn key_rows(dir: &Path) -> (Vec<(u64, VaultId, Vec<u8>)>, Vec<(u64, u64, Vec<u8>)>) {
        let s = store_at(dir);
        let mut wrapped = Vec::new();
        let mut index = Vec::new();
        for kg in 0..4 {
            for (v, w) in s.wrapped_keys(kg).unwrap() {
                wrapped.push((kg, v, w));
            }
            for ig in 0..4 {
                for (_, _, blob) in s.index_rows(kg, ig).unwrap().0 {
                    index.push((kg, ig, blob));
                }
            }
        }
        (wrapped, index)
    }

    /// The titles of every entry in every readable vault, sorted.
    fn titles(c: &Core) -> Vec<String> {
        let mut t = Vec::new();
        for vault in c.vault().list().unwrap() {
            let list = c.entry().list(vault.id, FolderFilter::All).unwrap();
            t.extend(list.into_iter().map(|s| s.title));
        }
        t.sort();
        t
    }

    /// The entry and the vault are readable with the keys of the unlocked state.
    fn assert_intact(c: &Core, v: VaultId, e: EntryId) {
        assert_eq!(c.entry().get(v, e).unwrap().body.title(), "Bank");
        assert!(titles(c).contains(&"Bank".to_owned()));
        assert!(c.vault().list().unwrap().iter().any(|s| s.id == v));
    }

    #[test]
    fn change_password_happy_path() {
        let f = fixture();
        let before = setup_at(f.dir.path());
        f.c.change_password(OLD, NEW).unwrap();
        assert_eq!(f.c.lock_state(), LockState::Unlocked);
        assert_intact(&f.c, f.v, f.e);

        // The live session writes with the new local key and generation.
        let v2 = f.c.vault().create("Work").unwrap();
        let e2 = f.c.entry().save(v2, &login("Mail")).unwrap();
        f.c.entry().save(f.v, &login("Shop")).unwrap();

        let after = setup_at(f.dir.path());
        assert_eq!(after.key_generation, before.key_generation + 1);
        assert_eq!(after.index_generation, before.index_generation);
        assert_ne!(after.salt, before.salt, "a new salt");
        assert_eq!(after.kdf, crate::KdfParams::TEST);
        let lk = derive_local_key(NEW, &after.salt, &after.kdf).unwrap();
        assert!(verify_password_check(&lk, &after.password_check));
        let (wrapped, index) = key_rows(f.dir.path());
        assert!(
            wrapped.iter().all(|(kg, _, _)| *kg == 1),
            "old wrapped keys deleted"
        );
        assert_eq!(wrapped.len(), 2);
        assert!(index.iter().all(|(kg, ig, _)| (*kg, *ig) == (1, 0)));

        f.c.lock();
        assert!(matches!(f.c.unlock(OLD), Err(Error::WrongPassword)));
        f.c.unlock(NEW).unwrap();
        assert_intact(&f.c, f.v, f.e);
        assert_eq!(f.c.entry().get(v2, e2).unwrap().body.title(), "Mail");
        assert_eq!(titles(&f.c), ["Bank", "Mail", "Shop"]);

        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        assert!(matches!(c.unlock(OLD), Err(Error::WrongPassword)));
        c.unlock(NEW).unwrap();
        assert_eq!(titles(&c), ["Bank", "Mail", "Shop"]);
        c.with_unlocked(|u| {
            assert!(u.unreadable_vaults().is_empty());
            assert_eq!(u.index_skipped, 0);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn committed_change_truncates_the_wal() {
        let f = fixture();
        let wal = f.dir.path().join("p2pass.db-wal");
        assert!(std::fs::metadata(&wal).unwrap().len() > 0);
        f.c.change_password(OLD, NEW).unwrap();
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        assert_intact(&f.c, f.v, f.e);
    }

    #[test]
    fn crash_before_commit_keeps_old_generation() {
        let f = fixture();
        let before = setup_at(f.dir.path());
        let rows = key_rows(f.dir.path());
        failpoint::arm("pw_before_commit");
        assert!(f.c.change_password(OLD, NEW).is_err());
        assert_eq!(setup_at(f.dir.path()), before);
        assert_eq!(key_rows(f.dir.path()), rows);
        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        assert!(c.unlock(OLD).is_ok());
        assert!(matches!(c.unlock(NEW), Err(Error::WrongPassword)));
        assert_intact(&c, f.v, f.e);
    }

    #[test]
    fn crash_after_commit_stale_biometric_cache_rejected() {
        let f = fixture();
        let keys = KeyStore::Memory(f.ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(0)).unwrap();
        failpoint::arm("pw_after_commit");
        let _ = f.c.change_password(OLD, NEW);
        assert!(
            keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_some(),
            "the crash came before step (3)"
        );
        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        assert!(keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_none());
        assert!(c.unlock(NEW).is_ok());
        assert_intact(&c, f.v, f.e);
        c.lock();
        assert!(matches!(c.unlock(OLD), Err(Error::WrongPassword)));
    }

    #[test]
    fn crash_after_commit_live_session_writes_with_new_key() {
        let f = fixture();
        failpoint::arm("pw_after_commit");
        assert!(f.c.change_password(OLD, NEW).is_err());
        f.c.entry().save(f.v, &login("Shop")).unwrap();
        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        c.unlock(NEW).unwrap();
        assert_eq!(titles(&c), ["Bank", "Shop"]);
    }

    #[test]
    fn biometric_item_deleted_on_success() {
        let f = fixture();
        let keys = KeyStore::Memory(f.ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(0)).unwrap();
        f.c.change_password(OLD, NEW).unwrap();
        assert!(keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_none());
    }

    #[test]
    fn wrong_old_password_changes_nothing() {
        let f = fixture();
        let keys = KeyStore::Memory(f.ks.clone());
        keys.put(BIOMETRIC_LOCAL_KEY, &biometric_item(0)).unwrap();
        let before = setup_at(f.dir.path());
        let rows = key_rows(f.dir.path());
        assert!(matches!(
            f.c.change_password("wrong", NEW),
            Err(Error::WrongPassword)
        ));
        assert_eq!(setup_at(f.dir.path()), before);
        assert_eq!(key_rows(f.dir.path()), rows);
        assert!(keys.get(BIOMETRIC_LOCAL_KEY).unwrap().is_some());
        assert_eq!(f.c.lock_state(), LockState::Unlocked);
        f.c.entry().save(f.v, &login("Shop")).unwrap();
        f.c.lock();
        assert!(matches!(f.c.unlock(NEW), Err(Error::WrongPassword)));
        f.c.unlock(OLD).unwrap();
        assert_eq!(titles(&f.c), ["Bank", "Shop"]);
    }

    #[test]
    fn empty_new_password_refused() {
        let f = fixture();
        let before = setup_at(f.dir.path());
        assert!(
            matches!(f.c.change_password(OLD, ""), Err(Error::Schema(m)) if m == "empty password")
        );
        assert_eq!(setup_at(f.dir.path()), before);
    }

    #[test]
    fn password_change_while_locked_is_locked() {
        let f = fixture();
        f.c.lock();
        assert!(matches!(f.c.change_password(OLD, NEW), Err(Error::Locked)));
        f.c.unlock(OLD).unwrap();
    }

    #[test]
    fn lock_during_password_derivation_writes_nothing() {
        let f = fixture();
        let before = setup_at(f.dir.path());
        let rows = key_rows(f.dir.path());
        f.c.set_test_hook("password_after_derive", Core::lock);
        assert!(matches!(f.c.change_password(OLD, NEW), Err(Error::Locked)));
        assert_eq!(f.c.lock_state(), LockState::Locked);
        assert_eq!(setup_at(f.dir.path()), before);
        assert_eq!(key_rows(f.dir.path()), rows);
        f.c.unlock(OLD).unwrap();
        assert_intact(&f.c, f.v, f.e);
    }

    #[test]
    fn lock_and_unlock_during_password_derivation_writes_nothing() {
        let f = fixture();
        let before = setup_at(f.dir.path());
        f.c.set_test_hook("password_after_derive", |c: &Core| {
            c.lock();
            c.unlock(OLD).unwrap();
        });
        assert!(matches!(f.c.change_password(OLD, NEW), Err(Error::Locked)));
        assert_eq!(f.c.lock_state(), LockState::Unlocked);
        assert_eq!(setup_at(f.dir.path()), before);
    }

    #[test]
    fn concurrent_password_change_refuses_the_stale_one() {
        // A second change commits while the first derives: the first verified a password
        // that is no longer stored.
        let f = fixture();
        f.c.set_test_hook("password_after_derive", |c: &Core| {
            c.change_password(OLD, "other").unwrap();
        });
        assert!(matches!(
            f.c.change_password(OLD, NEW),
            Err(Error::WrongPassword)
        ));
        assert_eq!(setup_at(f.dir.path()).key_generation, 1);
        f.c.lock();
        assert!(matches!(f.c.unlock(NEW), Err(Error::WrongPassword)));
        f.c.unlock("other").unwrap();
        assert_intact(&f.c, f.v, f.e);
    }

    #[test]
    fn password_change_carries_unreadable_wrapped_key_over() {
        let f = fixture();
        let damaged = VaultId([0xdd; 32]);
        store_at(f.dir.path())
            .tx(|tx| Store::put_wrapped_key(tx, damaged, 0, &[7; 72]))
            .unwrap();
        f.c.lock();
        f.c.unlock(OLD).unwrap();
        f.c.with_unlocked(|u| {
            assert_eq!(u.unreadable_vaults(), [damaged]);
            Ok(())
        })
        .unwrap();
        f.c.change_password(OLD, NEW).unwrap();
        let (wrapped, _) = key_rows(f.dir.path());
        assert!(wrapped.contains(&(1, damaged, vec![7; 72])), "{wrapped:?}");
        assert!(wrapped.iter().all(|(kg, _, _)| *kg == 1));
        f.c.lock();
        f.c.unlock(NEW).unwrap();
        f.c.with_unlocked(|u| {
            assert_eq!(u.unreadable_vaults(), [damaged]);
            Ok(())
        })
        .unwrap();
        assert_intact(&f.c, f.v, f.e);
    }

    #[test]
    fn password_change_counts_a_malformed_index_row_as_skipped() {
        let f = fixture();
        let db = rusqlite::Connection::open(f.dir.path().join("p2pass.db")).unwrap();
        db.execute(
            "UPDATE entry_index SET vault_id = x'00' WHERE entry_id = ?1",
            [f.e.0],
        )
        .unwrap();
        assert_eq!(f.c.change_password_counting(OLD, NEW).unwrap(), 1);
        let damaged: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM entry_index WHERE length(vault_id) != 32",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            damaged, 0,
            "the damaged row is deleted with the old generation"
        );
        f.c.lock();
        f.c.unlock(NEW).unwrap();
        assert_intact(&f.c, f.v, f.e);
    }

    #[test]
    fn password_change_skips_index_rows_that_do_not_open() {
        let f = fixture();
        let s = setup_at(f.dir.path());
        let lk = derive_local_key(OLD, &s.salt, &s.kdf).unwrap();
        let (v, good, bad) = (VaultId([1; 32]), EntryId([1; 16]), EntryId([2; 16]));
        let row = IndexRow {
            vault: v,
            entry_id: good,
            kind: Kind::Login,
            title: Zeroizing::new("Loose".into()),
            username: None,
            urls: vec![],
            rp_id: None,
            folder: None,
            field_names: vec![],
            deleted: false,
            version: (1, 0, f.c.peer_id()),
        };
        store_at(f.dir.path())
            .tx(|tx| {
                let w = crypto::wrap_vault_key(&lk, v, &VaultKey::from_bytes([9; 32]));
                Store::put_wrapped_key(tx, v, 0, &w)?;
                let blob = seal_row(&lk, &row)?;
                Store::put_index_row(tx, v, good, (0, 0), row.version, &blob)?;
                // Sealed for another entry: fails its AAD.
                Store::put_index_row(tx, v, bad, (0, 0), row.version, &blob)
            })
            .unwrap();
        let n_before = key_rows(f.dir.path()).1.len();
        assert_eq!(f.c.change_password_counting(OLD, NEW).unwrap(), 1);
        let (wrapped, index) = key_rows(f.dir.path());
        assert!(wrapped.iter().all(|(kg, _, _)| *kg == 1));
        assert_eq!(index.len(), n_before - 1, "the damaged row is gone");
        assert!(index.iter().all(|(kg, _, _)| *kg == 1));
        let s = setup_at(f.dir.path());
        let nk = derive_local_key(NEW, &s.salt, &s.kdf).unwrap();
        let rows = store_at(f.dir.path()).index_rows(1, 0).unwrap().0;
        let (_, _, blob) = rows
            .iter()
            .find(|(rv, re, _)| (*rv, *re) == (v, good))
            .unwrap();
        assert_eq!(crate::index::open_row(&nk, v, good, blob).unwrap(), row);
        let w = &store_at(f.dir.path()).wrapped_keys(1).unwrap();
        let (_, w) = w.iter().find(|(wv, _)| *wv == v).unwrap();
        assert_eq!(
            crypto::unwrap_vault_key(&nk, v, w).unwrap().as_bytes(),
            &[9; 32]
        );
    }
}
