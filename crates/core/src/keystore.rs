//! Secret storage for the device identity and per-vault topic keys (§4.5). Accounts are
//! `"device-identity"`, `"topic-key/<vault hex>"` and `"biometric-local-key"`.
//!
//! The `"biometric-local-key"` account (the Touch ID cache of the local key, §4.1, plan 1D Task
//! 12) is special only in `KeyStore::Keychain`: there it is the biometry-bound item of the
//! data-protection keychain (`biometric::macos`), which only the Touch ID prompt reads. The other
//! stores keep it as a plain item, as in 1A, except `KeyStore::File`, which refuses it.

use std::collections::HashMap;
#[cfg(any(test, feature = "testutil"))]
use std::collections::VecDeque;
#[cfg(any(unix, feature = "test-keystore"))]
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

#[cfg(any(test, feature = "testutil"))]
use tokio::sync::oneshot;
use zeroize::Zeroizing;

#[cfg(any(test, feature = "testutil"))]
use crate::biometric::LockoutDelete;
use crate::biometric::{BiometricStatus, LockoutReport, Prompt, StatusRead};
#[cfg(any(test, feature = "testutil", target_os = "macos"))]
use crate::core::BIOMETRIC_LOCAL_KEY;
use crate::{Error, Result};

#[cfg(unix)]
mod file;

/// An in-process store for tests. Clones share state, so a test can reopen a core with the
/// same secrets.
#[derive(Clone, Default)]
pub struct MemoryKeyStore {
    items: Arc<Mutex<HashMap<String, Zeroizing<Vec<u8>>>>>,
    /// Accounts whose `get` fails (unit tests only).
    #[cfg(test)]
    failing_reads: Arc<Mutex<std::collections::HashSet<String>>>,
    /// Counts every `get`, a failed one too (unit tests only).
    #[cfg(test)]
    reads: Arc<std::sync::atomic::AtomicUsize>,
    /// The test double of Touch ID (`testutil`, unit tests): see `open_biometric_prompts`.
    #[cfg(any(test, feature = "testutil"))]
    touch_id: Arc<Mutex<TouchIdDouble>>,
}

/// What the Touch ID double of a `MemoryKeyStore` holds: whether Touch ID is there (not by
/// default: a memory store keeps the 1A behaviour until a test turns it on), and the prompts that
/// cores on the store opened, oldest first (a test answers them).
#[cfg(any(test, feature = "testutil"))]
#[derive(Default)]
struct TouchIdDouble {
    available: bool,
    /// The OS has locked Touch ID out (too many failed matches, R149).
    lockout: bool,
    /// Every delete of the Touch ID item fails (R179), as a keychain delete can.
    delete_fails: bool,
    prompts: VecDeque<oneshot::Sender<bool>>,
}

impl MemoryKeyStore {
    /// Makes every later `get` of `account` fail with `Error::KeyStore`, as a keychain read
    /// can fail.
    #[cfg(test)]
    pub(crate) fn fail_reads_of(&self, account: &str) {
        self.failing_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(account.to_owned());
    }

    /// Makes `get` read every account again (undoes `fail_reads_of`).
    #[cfg(test)]
    pub(crate) fn heal_reads(&self) {
        self.failing_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// How many `get` calls this store and its clones took so far.
    #[cfg(test)]
    pub(crate) fn reads(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Touch ID double (`testutil`): with `true` this store has Touch ID; with `false` (the
    /// default) it has none, as a Mac without it or an unsigned build: `BiometricApi` answers
    /// `Unavailable`.
    #[cfg(any(test, feature = "testutil"))]
    pub fn set_biometric_available(&self, available: bool) {
        self.touch_id().available = available;
    }

    /// Touch ID double (`testutil`): with `true` the OS has locked Touch ID out (too many failed
    /// matches, R149); `false` is the OS enabling it again (the device password).
    #[cfg(any(test, feature = "testutil"))]
    pub fn set_biometric_lockout(&self, lockout: bool) {
        self.touch_id().lockout = lockout;
    }

    /// Touch ID double (`testutil`): with `true` every delete of the Touch ID item fails with
    /// `Error::KeyStore` and leaves the item (R179), as a keychain delete can fail; `false` heals
    /// it.
    #[cfg(any(test, feature = "testutil"))]
    pub fn set_biometric_delete_fails(&self, fails: bool) {
        self.touch_id().delete_fails = fails;
    }

    /// Touch ID double (`testutil`): the prompts that cores on this store (and its clones) have
    /// opened and that are still open: not answered, and not closed by a lock or a dropped unlock.
    #[cfg(any(test, feature = "testutil"))]
    pub fn open_biometric_prompts(&self) -> usize {
        let mut touch_id = self.touch_id();
        touch_id.prompts.retain(|p| !p.is_closed());
        touch_id.prompts.len()
    }

    /// Touch ID double (`testutil`): answers the oldest open prompt, `true` as a finger that
    /// matches and `false` as Cancel in the prompt. False when no prompt is open.
    #[cfg(any(test, feature = "testutil"))]
    pub fn answer_biometric_prompt(&self, matched: bool) -> bool {
        let mut touch_id = self.touch_id();
        while let Some(prompt) = touch_id.prompts.pop_front() {
            if prompt.send(matched).is_ok() {
                return true;
            }
        }
        false
    }

    #[cfg(any(test, feature = "testutil"))]
    fn touch_id(&self) -> std::sync::MutexGuard<'_, TouchIdDouble> {
        self.touch_id.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The status read of the double: no item is `NotEnrolled`, as in the keychain; a lockout
    /// deletes the item and reports what the delete found (R149, R179), as the macOS backend
    /// does. Without the double a memory store has no Touch ID.
    fn biometric_status(&self) -> StatusRead {
        #[cfg(any(test, feature = "testutil"))]
        {
            let (available, lockout) = {
                let touch_id = self.touch_id();
                (touch_id.available, touch_id.lockout)
            };
            if available && lockout {
                return StatusRead::LockedOut(self.lockout_delete());
            }
            if available {
                return StatusRead::Status(if self.has_biometric_item() {
                    BiometricStatus::Enrolled
                } else {
                    BiometricStatus::NotEnrolled
                });
            }
        }
        StatusRead::Status(BiometricStatus::Unavailable)
    }

    #[cfg(any(test, feature = "testutil"))]
    fn has_biometric_item(&self) -> bool {
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(BIOMETRIC_LOCAL_KEY)
    }

    /// The delete of a lockout in the double (R149, R179): what it found. A failing delete
    /// (`set_biometric_delete_fails`) leaves the item.
    #[cfg(any(test, feature = "testutil"))]
    fn lockout_delete(&self) -> LockoutDelete {
        if !self.has_biometric_item() {
            LockoutDelete::NoItem
        } else if self.touch_id().delete_fails {
            LockoutDelete::Failed
        } else {
            self.items
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(BIOMETRIC_LOCAL_KEY);
            LockoutDelete::Deleted
        }
    }

    /// The reply to the cancel of a prompt of the double (a lock, R158): during a lockout it is
    /// the lockout, whose delete runs (`lockout_delete`); else Cancel (`None`).
    #[cfg(any(test, feature = "testutil"))]
    pub(crate) fn lockout_reply(&self) -> Option<LockoutDelete> {
        let (available, lockout) = {
            let touch_id = self.touch_id();
            (touch_id.available, touch_id.lockout)
        };
        (available && lockout).then(|| self.lockout_delete())
    }

    /// The double's delete of the Touch ID item fails (`set_biometric_delete_fails`).
    #[cfg(any(test, feature = "testutil"))]
    fn biometric_delete_fails(&self, account: &str) -> bool {
        account == BIOMETRIC_LOCAL_KEY && self.touch_id().delete_fails
    }

    /// A new prompt of the double, open until a test answers it or the unlock drops it. During a
    /// lockout LocalAuthentication answers at once with the lockout: the item goes (R149), and
    /// `report` hears what the delete found (R179).
    #[cfg_attr(not(any(test, feature = "testutil")), allow(unused_variables))]
    fn open_biometric_prompt(&self, report: LockoutReport) -> Result<Prompt> {
        #[cfg(any(test, feature = "testutil"))]
        {
            let (available, lockout) = {
                let touch_id = self.touch_id();
                (touch_id.available, touch_id.lockout)
            };
            if available && lockout {
                report(self.lockout_delete());
                return Err(Error::BiometricInvalidated);
            }
            if available {
                let (tx, rx) = oneshot::channel();
                self.touch_id().prompts.push_back(tx);
                return Ok(Prompt::Manual { answer: rx, report });
            }
        }
        Err(Error::BiometricUnavailable)
    }

    /// Every stored account name, sorted.
    pub fn accounts(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }
}

/// Where secrets live. Platform variants are enum variants (§3).
pub enum KeyStore {
    /// Tests.
    Memory(MemoryKeyStore),
    /// The macOS login keychain, one generic password per account under `service`.
    ///
    /// These are generic passwords in the file-based login keychain. That keychain has no
    /// accessibility classes, and Migration Assistant copies it and Time Machine restores it.
    /// This is the migratable default (Open decision 2, SQ33). `kSecAttrAccessibleAfterFirstUnlock`
    /// and its `ThisDeviceOnly` variant exist only in the data-protection keychain, which this
    /// variant does not use.
    ///
    /// The exception is `"biometric-local-key"` (plan 1D Task 12): a generic password of the
    /// data-protection keychain under the same service, in the access group
    /// `"<Team ID>.<service>"`, `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, bound to
    /// `biometryCurrentSet` (§4.1). `get` refuses it: only the Touch ID prompt reads it
    /// (`BiometricApi::unlock`), so no other read can show a prompt.
    #[cfg(target_os = "macos")]
    Keychain { service: String },
    /// One file per account under a directory. Dev and test processes only: the secrets are
    /// not encrypted. `p2pass-desktop` must never enable `test-keystore`.
    #[cfg(feature = "test-keystore")]
    InsecureFile(PathBuf),
    /// The hardened key file of the headless node (`KeyStore::file`): the key directory, whose
    /// parent is the data directory. Only `device-identity` and `topic-key/<64 hex>`; the
    /// Touch ID item is refused.
    #[cfg(unix)]
    File(PathBuf),
}

/// `errSecItemNotFound`.
#[cfg(target_os = "macos")]
const ITEM_NOT_FOUND: i32 = -25300;

#[cfg(target_os = "macos")]
fn keychain_err(e: security_framework::base::Error) -> Error {
    Error::KeyStore(e.to_string())
}

impl KeyStore {
    /// The secret stored for `account`, or `None` if there is none.
    pub fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self {
            KeyStore::Memory(m) => {
                #[cfg(test)]
                {
                    m.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if m.failing_reads
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains(account)
                    {
                        return Err(Error::KeyStore("injected read failure".into()));
                    }
                }
                Ok(m.items
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(account)
                    .cloned())
            }
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { .. } if account == BIOMETRIC_LOCAL_KEY => Err(Error::KeyStore(
                "the Touch ID item is read only through the Touch ID prompt".into(),
            )),
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } => {
                match security_framework::passwords::get_generic_password(service, account) {
                    Ok(v) => Ok(Some(Zeroizing::new(v))),
                    Err(e) if e.code() == ITEM_NOT_FOUND => Ok(None),
                    Err(e) => Err(keychain_err(e)),
                }
            }
            #[cfg(unix)]
            KeyStore::File(dir) => file::get(dir, account),
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(dir) => match std::fs::read(file_path(dir, account)?) {
                Ok(v) => Ok(Some(Zeroizing::new(v))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(io_err(e)),
            },
        }
    }

    /// Stores `secret` for `account`, replacing any earlier value. `KeyStore::File` may return an
    /// `Err` after the new value is already in place (the directory `fsync` failed).
    pub fn put(&self, account: &str, secret: &[u8]) -> Result<()> {
        match self {
            KeyStore::Memory(m) => {
                m.items
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(account.to_owned(), Zeroizing::new(secret.to_vec()));
                Ok(())
            }
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } if account == BIOMETRIC_LOCAL_KEY => {
                crate::biometric::macos::add(service, secret)
            }
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } => {
                security_framework::passwords::set_generic_password(service, account, secret)
                    .map_err(keychain_err)
            }
            #[cfg(unix)]
            KeyStore::File(dir) => file::put(dir, account, secret),
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(dir) => write_private(dir, &file_path(dir, account)?, secret),
        }
    }

    /// Removes the secret for `account`. A missing item is not an error.
    pub fn delete(&self, account: &str) -> Result<()> {
        match self {
            KeyStore::Memory(m) => {
                #[cfg(any(test, feature = "testutil"))]
                if m.biometric_delete_fails(account) {
                    return Err(Error::KeyStore("injected delete failure".into()));
                }
                m.items
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(account);
                Ok(())
            }
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } if account == BIOMETRIC_LOCAL_KEY => {
                crate::biometric::macos::delete(service)
            }
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } => {
                match security_framework::passwords::delete_generic_password(service, account) {
                    Ok(()) => Ok(()),
                    Err(e) if e.code() == ITEM_NOT_FOUND => Ok(()),
                    Err(e) => Err(keychain_err(e)),
                }
            }
            #[cfg(unix)]
            KeyStore::File(dir) => file::delete(dir, account),
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(dir) => match std::fs::remove_file(file_path(dir, account)?) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(io_err(e)),
            },
        }
    }
}

impl KeyStore {
    /// Touch ID on this store (the core maps it, `BiometricApi::status`): `Unavailable` without
    /// Touch ID or without the keychain entitlements, `Enrolled` when the `"biometric-local-key"`
    /// item exists, else `NotEnrolled`; during the OS lockout it deletes the item and reports
    /// what the delete found (R149, R179). Shows no prompt.
    pub(crate) fn biometric_status(&self) -> StatusRead {
        match self {
            KeyStore::Memory(m) => m.biometric_status(),
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } => crate::biometric::macos::status(service),
            #[cfg(unix)]
            KeyStore::File(_) => StatusRead::Status(BiometricStatus::Unavailable),
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(_) => StatusRead::Status(BiometricStatus::Unavailable),
        }
    }

    /// Opens the Touch ID prompt with `reason` (`BiometricApi::unlock`); the double of a memory
    /// store has no text. A lockout reply deletes the item and calls `report` with what the
    /// delete found, before the answer (R179).
    #[cfg_attr(not(target_os = "macos"), allow(unused_variables))]
    pub(crate) fn open_biometric_prompt(
        &self,
        reason: &str,
        report: LockoutReport,
    ) -> Result<Prompt> {
        match self {
            KeyStore::Memory(m) => m.open_biometric_prompt(report),
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } => {
                crate::biometric::macos::open_prompt(service, reason, report)
                    .map(Prompt::LocalAuthentication)
            }
            #[cfg(unix)]
            KeyStore::File(_) => Err(Error::BiometricUnavailable),
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(_) => Err(Error::BiometricUnavailable),
        }
    }
}

#[cfg(feature = "test-keystore")]
fn io_err(e: std::io::Error) -> Error {
    Error::KeyStore(e.to_string())
}

/// The file for `account`: `/` becomes `_`, and names that could leave `dir` are refused.
#[cfg(feature = "test-keystore")]
fn file_path(dir: &std::path::Path, account: &str) -> Result<PathBuf> {
    let name = account.replace(['/', '\\'], "_");
    if matches!(name.as_str(), "" | "." | "..") || name.contains('\0') || name.starts_with(".tmp-")
    {
        return Err(Error::KeyStore("invalid account name".into()));
    }
    Ok(dir.join(name))
}

/// Writes `secret` to `path` through a 0600 temp file and a rename. `dir` is created 0700.
#[cfg(feature = "test-keystore")]
fn write_private(dir: &std::path::Path, path: &std::path::Path, secret: &[u8]) -> Result<()> {
    use std::io::Write;

    let mut dirs = std::fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
    dirs.create(dir).map_err(io_err)?;

    let file_name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".tmp-{}-{file_name}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let result = options
        .open(&tmp)
        .and_then(|mut f| f.write_all(secret).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(io_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_keystore_roundtrip_and_delete() {
        let ks = KeyStore::Memory(MemoryKeyStore::default());
        assert!(ks.get("device-identity").unwrap().is_none());
        ks.put("device-identity", b"secret").unwrap();
        assert_eq!(&*ks.get("device-identity").unwrap().unwrap(), b"secret");
        ks.put("device-identity", b"newer").unwrap();
        assert_eq!(&*ks.get("device-identity").unwrap().unwrap(), b"newer");
        ks.delete("device-identity").unwrap();
        assert!(ks.get("device-identity").unwrap().is_none());
        ks.delete("device-identity").unwrap();
    }

    #[test]
    fn memory_keystore_clones_share_state() {
        let inner = MemoryKeyStore::default();
        KeyStore::Memory(inner.clone()).put("a", b"1").unwrap();
        assert_eq!(&*KeyStore::Memory(inner).get("a").unwrap().unwrap(), b"1");
    }

    #[cfg(feature = "test-keystore")]
    #[test]
    fn insecure_file_roundtrip_and_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("keys");
        let ks = KeyStore::InsecureFile(root.clone());
        assert!(ks.get("topic-key/ab").unwrap().is_none());
        ks.put("topic-key/ab", b"k1").unwrap();
        ks.put("topic-key/ab", b"k2").unwrap();
        assert_eq!(&*ks.get("topic-key/ab").unwrap().unwrap(), b"k2");
        assert!(root.join("topic-key_ab").is_file());
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join("topic-key_ab")), 0o600);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        ks.delete("topic-key/ab").unwrap();
        ks.delete("topic-key/ab").unwrap();
        assert!(ks.get("topic-key/ab").unwrap().is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "touches the login keychain"]
    fn keychain_roundtrip() {
        let ks = KeyStore::Keychain {
            service: "dk.fremvaerk.p2pass.test".into(),
        };
        let account = "keychain-roundtrip";
        ks.delete(account).unwrap();
        assert!(ks.get(account).unwrap().is_none());
        ks.put(account, b"secret-1").unwrap();
        ks.put(account, b"secret-2").unwrap();
        assert_eq!(&*ks.get(account).unwrap().unwrap(), b"secret-2");
        ks.delete(account).unwrap();
        assert!(ks.get(account).unwrap().is_none());
    }
}
