//! The files of one node under `DIR`, and the exclusive node lock.

use std::fs::{File, TryLockError};
use std::os::fd::OwnedFd;
use std::path::PathBuf;

use anyhow::{Context, bail};
use p2pass_core::keystore::KeyStore;
use p2pass_core::{Clock, CoreConfig, KdfParams};
use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};
use rustix::process::geteuid;

/// The data directory of the node (default `/var/lib/p2pass`).
pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    pub fn db(&self) -> PathBuf {
        self.dir.join("p2pass.db")
    }
    pub fn keys(&self) -> PathBuf {
        self.dir.join("keys")
    }
    pub fn lock(&self) -> PathBuf {
        self.dir.join("node.lock")
    }
    pub fn socket(&self) -> PathBuf {
        self.dir.join("control.sock")
    }
    pub fn health(&self) -> PathBuf {
        self.dir.join("health.json")
    }
}

/// The core configuration of the node: the hardened file key store, the desktop KDF cost.
pub fn core_config(paths: &Paths, device_name: String) -> anyhow::Result<CoreConfig> {
    Ok(CoreConfig {
        db_path: paths.db(),
        keystore: KeyStore::file(paths.keys())?,
        kdf: KdfParams::DESKTOP,
        clock: Clock::System,
        device_name,
    })
}

/// Checks `DIR` as `KeyStore::file` checks its parent: a real directory (not a symlink), owned by
/// the running user, mode 0700. Returns the open directory.
fn open_data_dir(paths: &Paths) -> anyhow::Result<OwnedFd> {
    let fd = openat(
        CWD,
        &paths.dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("open {}", paths.dir.display()))?;
    let st = fstat(&fd).with_context(|| format!("stat {}", paths.dir.display()))?;
    if st.st_uid != geteuid().as_raw() {
        bail!("{} is not owned by the running user", paths.dir.display());
    }
    if st.st_mode & 0o777 != 0o700 {
        bail!("{}: mode must be 0700", paths.dir.display());
    }
    Ok(fd)
}

/// The exclusive, non-blocking lock on `DIR/node.lock`; held until the file drops. One node
/// runs on one device key. `DIR` is checked first. The lock file is opened without following a
/// symlink and without blocking (a FIFO is refused), and must be a regular file of the running
/// user.
pub fn lock_node(paths: &Paths) -> anyhow::Result<File> {
    let path = paths.lock();
    let dir = open_data_dir(paths)?;
    let fd = openat(
        &dir,
        "node.lock",
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .with_context(|| format!("open {}", path.display()))?;
    let st = fstat(&fd).with_context(|| format!("stat {}", path.display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        bail!("{} is not a regular file", path.display());
    }
    if st.st_uid != geteuid().as_raw() {
        bail!("{} is not owned by the running user", path.display());
    }
    fchmod(&fd, Mode::RUSR | Mode::WUSR)
        .with_context(|| format!("set the mode of {}", path.display()))?;
    let file = File::from(fd);
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!(
            "{} is held by another process (is the service running?)",
            path.display()
        ),
        Err(TryLockError::Error(e)) => Err(e).with_context(|| format!("lock {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::time::Duration;

    use super::*;

    fn dir_0700() -> (tempfile::TempDir, Paths) {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let paths = Paths {
            dir: tmp.path().to_path_buf(),
        };
        (tmp, paths)
    }

    #[test]
    fn lock_node_creates_a_0600_lock_file() {
        let (_tmp, paths) = dir_0700();
        let _lock = lock_node(&paths).unwrap();
        let mode = std::fs::metadata(paths.lock())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn lock_node_refuses_a_symlinked_lock_file() {
        let (tmp, paths) = dir_0700();
        let target = tmp.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        symlink(&target, paths.lock()).unwrap();
        assert!(lock_node(&paths).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }

    #[test]
    fn lock_node_refuses_a_fifo_without_blocking() {
        let (_tmp, paths) = dir_0700();
        let made = std::process::Command::new("mkfifo")
            .arg(paths.lock())
            .status()
            .unwrap();
        assert!(made.success());
        // A blocking open would hang this thread, so wait for it with a deadline. A stuck thread
        // leaks in a failing test, which is acceptable.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(lock_node(&paths).is_err());
        });
        let refused = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("lock_node blocked on a FIFO");
        assert!(refused);
    }

    #[test]
    fn lock_node_refuses_a_dir_with_a_wrong_mode_before_creating_a_file() {
        let (tmp, paths) = dir_0700();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let err = lock_node(&paths).unwrap_err();
        assert!(err.to_string().contains("mode must be 0700"), "{err}");
        assert!(!paths.lock().exists());
    }
}
