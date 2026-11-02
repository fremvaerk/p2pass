//! Secret storage for the device identity and per-vault topic keys (§4.5). Accounts are
//! `"device-identity"`, `"topic-key/<vault hex>"` and `"biometric-local-key"`.

use std::collections::HashMap;
#[cfg(feature = "test-keystore")]
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use zeroize::Zeroizing;

use crate::{Error, Result};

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
    #[cfg(target_os = "macos")]
    Keychain { service: String },
    /// One file per account under a directory. Dev and test processes only: the secrets are
    /// not encrypted. `p2pass-desktop` must never enable `test-keystore`.
    #[cfg(feature = "test-keystore")]
    InsecureFile(PathBuf),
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
            KeyStore::Keychain { service } => {
                match security_framework::passwords::get_generic_password(service, account) {
                    Ok(v) => Ok(Some(Zeroizing::new(v))),
                    Err(e) if e.code() == ITEM_NOT_FOUND => Ok(None),
                    Err(e) => Err(keychain_err(e)),
                }
            }
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(dir) => match std::fs::read(file_path(dir, account)?) {
                Ok(v) => Ok(Some(Zeroizing::new(v))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(io_err(e)),
            },
        }
    }

    /// Stores `secret` for `account`, replacing any earlier value.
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
            KeyStore::Keychain { service } => {
                security_framework::passwords::set_generic_password(service, account, secret)
                    .map_err(keychain_err)
            }
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(dir) => write_private(dir, &file_path(dir, account)?, secret),
        }
    }

    /// Removes the secret for `account`. A missing item is not an error.
    pub fn delete(&self, account: &str) -> Result<()> {
        match self {
            KeyStore::Memory(m) => {
                m.items
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(account);
                Ok(())
            }
            #[cfg(target_os = "macos")]
            KeyStore::Keychain { service } => {
                match security_framework::passwords::delete_generic_password(service, account) {
                    Ok(()) => Ok(()),
                    Err(e) if e.code() == ITEM_NOT_FOUND => Ok(()),
                    Err(e) => Err(keychain_err(e)),
                }
            }
            #[cfg(feature = "test-keystore")]
            KeyStore::InsecureFile(dir) => match std::fs::remove_file(file_path(dir, account)?) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(io_err(e)),
            },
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
