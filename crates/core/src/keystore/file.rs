//! The hardened file key store of the headless node (`KeyStore::File`, spec §4.2).
//!
//! The key directory and its parent are owned by the running uid with mode 0700; every account
//! file is a regular file with mode 0600. Every operation opens the key directory without
//! following a symlink, checks it again, and works relative to that descriptor. A write goes to
//! a temp file in the same directory and replaces the account file with a rename.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use rand::RngCore;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags};
use rustix::process::geteuid;
use zeroize::Zeroizing;

use super::KeyStore;
use crate::core::BIOMETRIC_LOCAL_KEY;
use crate::{Error, Result};

fn ks_err(path: &Path, what: impl std::fmt::Display) -> Error {
    Error::KeyStore(format!("{}: {what}", path.display()))
}

/// Opens the directory `name` relative to `base` without following a symlink. No checks yet.
fn open_dir_raw(base: impl AsFd, name: &OsStr, shown: &Path) -> Result<OwnedFd> {
    rustix::fs::openat(
        base,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| ks_err(shown, format!("cannot open the directory: {e}")))
}

/// Checks that `fd` is a directory owned by the running user with mode 0700.
fn check_dir(fd: &OwnedFd, shown: &Path) -> Result<()> {
    let st = rustix::fs::fstat(fd).map_err(|e| ks_err(shown, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(ks_err(shown, "not a directory"));
    }
    if st.st_uid != geteuid().as_raw() {
        return Err(ks_err(shown, "not owned by the running user"));
    }
    if Mode::from_raw_mode(st.st_mode) & Mode::from_bits_truncate(0o777) != Mode::RWXU {
        return Err(ks_err(shown, "mode must be 0700"));
    }
    Ok(())
}

/// Splits `key_dir` into its parent and its single final component (no trailing separator,
/// never `.` or `..`).
fn split(key_dir: &Path) -> Result<(&Path, &OsStr)> {
    let parent = key_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| ks_err(key_dir, "the key directory has no parent"))?;
    let name = key_dir
        .file_name()
        .filter(|n| *n != OsStr::new(".") && *n != OsStr::new(".."))
        .ok_or_else(|| ks_err(key_dir, "the key directory has no name"))?;
    Ok((parent, name))
}

/// Opens and checks the parent, then the key dir by its final component relative to the parent
/// fd, so a trailing separator cannot make the kernel follow a symlink.
fn open_key_dir(key_dir: &Path) -> Result<OwnedFd> {
    let (parent, name) = split(key_dir)?;
    let parent_fd = open_dir_raw(CWD, parent.as_os_str(), parent)?;
    check_dir(&parent_fd, parent)?;
    let fd = open_dir_raw(&parent_fd, name, key_dir)?;
    check_dir(&fd, key_dir)?;
    Ok(fd)
}

/// The accounts the file store keeps, and their file name.
fn file_name(account: &str) -> Result<String> {
    if account == "device-identity" {
        return Ok(account.to_owned());
    }
    if let Some(hex) = account.strip_prefix("topic-key/")
        && hex.len() == 64
        && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(format!("topic-key_{hex}"));
    }
    Err(Error::KeyStore(format!("account not allowed: {account}")))
}

impl KeyStore {
    /// The hardened file store for `key_dir`. The parent (the data directory) must exist and be
    /// a real directory owned by the running user with mode 0700. `key_dir` is created with
    /// mode 0700 when missing, then checked the same way.
    pub fn file(key_dir: PathBuf) -> Result<KeyStore> {
        let (parent, name) = split(&key_dir)?;
        let key_dir = parent.join(name);
        let parent_fd = open_dir_raw(CWD, parent.as_os_str(), parent)?;
        check_dir(&parent_fd, parent)?;
        match rustix::fs::mkdirat(&parent_fd, name, Mode::RWXU) {
            Ok(()) => {
                // The umask may have masked the mode of the new directory.
                let fd = open_dir_raw(&parent_fd, name, &key_dir)?;
                rustix::fs::fchmod(&fd, Mode::RWXU).map_err(|e| ks_err(&key_dir, e))?;
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(ks_err(&key_dir, format!("cannot create it: {e}"))),
        }
        open_key_dir(&key_dir)?;
        Ok(KeyStore::File(key_dir))
    }
}

pub(super) fn get(dir: &Path, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if account == BIOMETRIC_LOCAL_KEY {
        return Ok(None);
    }
    let name = file_name(account)?;
    let dir_fd = open_key_dir(dir)?;
    let path = dir.join(&name);
    let fd = match rustix::fs::openat(
        &dir_fd,
        &name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(ks_err(&path, format!("cannot open it: {e}"))),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| ks_err(&path, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(ks_err(&path, "not a regular file"));
    }
    if st.st_uid != geteuid().as_raw() {
        return Err(ks_err(&path, "not owned by the running user"));
    }
    if Mode::from_raw_mode(st.st_mode) & Mode::from_bits_truncate(0o777)
        != (Mode::RUSR | Mode::WUSR)
    {
        return Err(ks_err(&path, "mode must be 0600"));
    }
    let size = usize::try_from(st.st_size).unwrap_or(0);
    let mut buf = Zeroizing::new(Vec::with_capacity(size.saturating_add(1)));
    std::fs::File::from(fd)
        .read_to_end(&mut buf)
        .map_err(|e| ks_err(&path, e))?;
    Ok(Some(buf))
}

/// Replaces the account file. After an `Err` the account may already hold the new value (the
/// rename succeeded and the directory `fsync` failed); it never holds a partial value.
pub(super) fn put(dir: &Path, account: &str, secret: &[u8]) -> Result<()> {
    if account == BIOMETRIC_LOCAL_KEY {
        return Err(Error::KeyStore(
            "the file store does not keep the Touch ID item".into(),
        ));
    }
    let name = file_name(account)?;
    let dir_fd = open_key_dir(dir)?;
    let mut random = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let tmp = format!(".{name}.{}.tmp", hex::encode(random));
    let tmp_path = dir.join(&tmp);
    let fd = rustix::fs::openat(
        &dir_fd,
        &tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|e| ks_err(&tmp_path, format!("cannot create it: {e}")))?;
    let result = (|| {
        // The umask may have masked the mode of the new file.
        rustix::fs::fchmod(&fd, Mode::RUSR | Mode::WUSR).map_err(|e| ks_err(&tmp_path, e))?;
        let mut file = std::fs::File::from(fd);
        file.write_all(secret)
            .and_then(|()| file.sync_all())
            .map_err(|e| ks_err(&tmp_path, e))?;
        drop(file);
        rustix::fs::renameat(&dir_fd, &tmp, &dir_fd, OsStr::new(&name))
            .map_err(|e| ks_err(&dir.join(&name), format!("cannot replace it: {e}")))?;
        rustix::fs::fsync(&dir_fd).map_err(|e| ks_err(dir, e))
    })();
    if result.is_err() {
        let _ = rustix::fs::unlinkat(&dir_fd, &tmp, AtFlags::empty());
    }
    result
}

pub(super) fn delete(dir: &Path, account: &str) -> Result<()> {
    if account == BIOMETRIC_LOCAL_KEY {
        return Ok(());
    }
    let name = file_name(account)?;
    let dir_fd = open_key_dir(dir)?;
    match rustix::fs::unlinkat(&dir_fd, &name, AtFlags::empty()) {
        Ok(()) => rustix::fs::fsync(&dir_fd).map_err(|e| ks_err(dir, e)),
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(ks_err(&dir.join(&name), format!("cannot delete it: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;

    const TOPIC: &str =
        "topic-key/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A 0700 data dir with a `KeyStore::file` in it.
    fn store() -> (tempfile::TempDir, PathBuf, KeyStore) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let keys = tmp.path().join("keys");
        let ks = KeyStore::file(keys.clone()).unwrap();
        (tmp, keys, ks)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn file_store_round_trips_both_account_kinds() {
        let (_tmp, _keys, ks) = store();
        for account in ["device-identity", TOPIC] {
            assert!(ks.get(account).unwrap().is_none());
            ks.put(account, b"secret").unwrap();
            assert_eq!(&ks.get(account).unwrap().unwrap()[..], b"secret");
            ks.delete(account).unwrap();
            assert!(ks.get(account).unwrap().is_none());
            ks.delete(account).unwrap();
        }
    }

    #[test]
    fn file_store_writes_0700_dirs_and_0600_files() {
        let (tmp, keys, ks) = store();
        ks.put("device-identity", b"x").unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(tmp.path()), 0o700);
        assert_eq!(mode(&keys), 0o700);
        assert_eq!(mode(&keys.join("device-identity")), 0o600);
    }

    #[test]
    fn file_store_refuses_a_data_dir_with_group_or_world_bits() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let err = KeyStore::file(tmp.path().join("keys")).err().unwrap();
        let Error::KeyStore(text) = err else {
            panic!("wrong error kind")
        };
        assert!(text.contains(&tmp.path().display().to_string()), "{text}");
    }

    #[test]
    fn file_store_refuses_a_symlinked_key_dir_and_a_symlinked_account_file() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real, tmp.path().join("keys")).unwrap();
        assert!(matches!(
            KeyStore::file(tmp.path().join("keys")).err().unwrap(),
            Error::KeyStore(_)
        ));
        // A trailing separator must not make the kernel follow the link.
        let mut slash = tmp.path().join("keys").into_os_string();
        slash.push("/");
        assert!(matches!(
            KeyStore::file(PathBuf::from(slash)).err().unwrap(),
            Error::KeyStore(_)
        ));

        let (tmp, keys, ks) = store();
        let target = tmp.path().join("target");
        std::fs::write(&target, b"original").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, keys.join("device-identity")).unwrap();
        assert!(matches!(
            ks.get("device-identity").err().unwrap(),
            Error::KeyStore(_)
        ));
        ks.put("device-identity", b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        let meta = std::fs::symlink_metadata(keys.join("device-identity")).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(&ks.get("device-identity").unwrap().unwrap()[..], b"new");
    }

    #[test]
    fn file_store_accepts_a_key_dir_with_a_trailing_separator() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut slash = tmp.path().join("keys").into_os_string();
        slash.push("/");
        let ks = KeyStore::file(PathBuf::from(slash)).unwrap();
        ks.put("device-identity", b"x").unwrap();
        assert_eq!(&ks.get("device-identity").unwrap().unwrap()[..], b"x");
    }

    #[test]
    fn file_store_refuses_a_non_regular_account_file() {
        let (_tmp, keys, ks) = store();
        let status = std::process::Command::new("mkfifo")
            .arg(keys.join("device-identity"))
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::set_permissions(
            keys.join("device-identity"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(matches!(
            ks.get("device-identity").err().unwrap(),
            Error::KeyStore(_)
        ));
    }

    #[test]
    fn file_store_refuses_other_accounts_and_the_biometric_item() {
        let (_tmp, keys, ks) = store();
        let Error::KeyStore(text) = ks.put("x", b"x").unwrap_err() else {
            panic!("wrong error kind")
        };
        assert!(text.starts_with("account not allowed: x"), "{text}");
        assert!(ks.put(BIOMETRIC_LOCAL_KEY, b"x").is_err());
        assert!(ks.get(BIOMETRIC_LOCAL_KEY).unwrap().is_none());
        assert!(ks.put("x", b"x").is_err());
        assert!(ks.put("topic-key/ABC", b"x").is_err());
        assert!(ks.put("topic-key/../x", b"x").is_err());
        assert!(names(&keys).is_empty());
    }

    #[test]
    fn file_store_failed_rename_leaves_no_temp_file() {
        let (_tmp, keys, ks) = store();
        // The rename of a file onto a directory fails after the temp file was written.
        std::fs::create_dir(keys.join("device-identity")).unwrap();
        let Error::KeyStore(text) = ks.put("device-identity", b"x").unwrap_err() else {
            panic!("wrong error kind")
        };
        assert!(text.contains("cannot replace it"), "{text}");
        assert_eq!(names(&keys), vec!["device-identity".to_owned()]);
    }

    #[test]
    fn file_store_put_refuses_a_key_dir_that_is_not_0700() {
        let (_tmp, keys, ks) = store();
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(ks.put("device-identity", b"x").is_err());
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ks.get("device-identity").unwrap().is_none());
        assert!(names(&keys).is_empty());
    }

    #[test]
    fn file_store_put_replaces_atomically() {
        let (_tmp, keys, ks) = store();
        ks.put("device-identity", b"one").unwrap();
        ks.put("device-identity", b"two").unwrap();
        assert_eq!(&ks.get("device-identity").unwrap().unwrap()[..], b"two");
        assert_eq!(names(&keys), vec!["device-identity".to_owned()]);
    }
}
