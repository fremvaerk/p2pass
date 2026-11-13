//! The files of one node under `DIR`, and the exclusive node lock.

use std::fs::{File, TryLockError};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use p2pass_core::keystore::KeyStore;
use p2pass_core::{Clock, CoreConfig, KdfParams};
use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};
use rustix::process::geteuid;

/// The data directory of the node (default `/var/lib/p2pass`).
#[derive(Clone, Debug)]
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
    /// The device name that `init` set (the core does not store it).
    pub fn device_name(&self) -> PathBuf {
        self.dir.join("device-name")
    }

    /// The error of every command but `init` before `init` ran (Review Focus 4).
    pub fn no_device(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "no device in {}; run `p2pass-headless init` first",
            self.dir.display()
        )
    }

    /// [`Paths::no_device`] unless `DIR/p2pass.db` exists. A `DIR` that cannot be read is its own
    /// error (for example a user other than the service user).
    pub fn require_device(&self) -> anyhow::Result<()> {
        match self.db().try_exists() {
            Ok(true) => Ok(()),
            Ok(false) => Err(self.no_device()),
            Err(e) => Err(e).with_context(|| format!("read {}", self.dir.display())),
        }
    }
}

/// The longest device name file that is read (`hello_name` keeps 511 bytes of a name).
const NAME_FILE_LIMIT: u64 = 4096;

/// Keeps the device name of `init` for `run` (mode 0600).
pub fn save_device_name(paths: &Paths, name: &str) -> anyhow::Result<()> {
    write_private(&paths.device_name(), name.as_bytes())
}

/// The device name that `init` kept; `None` when there is no such file.
pub fn load_device_name(paths: &Paths) -> anyhow::Result<Option<String>> {
    let path = paths.device_name();
    let Some(bytes) = read_private(&path, NAME_FILE_LIMIT)? else {
        return Ok(None);
    };
    let name =
        String::from_utf8(bytes).map_err(|_| anyhow::anyhow!("{} is not UTF-8", path.display()))?;
    // A file edited by hand often ends with a line break.
    Ok(Some(name.trim_end().to_owned()))
}

/// A temp file name that no earlier run left behind: `RandomState` keys are random per process
/// and change on each call.
fn temp_suffix() -> u64 {
    use std::hash::BuildHasher;
    std::collections::hash_map::RandomState::new().hash_one(std::process::id())
}

/// Writes `bytes` to `path` with mode 0600: a new temp file in the same directory (created
/// exclusively, so it never follows a symlink), `fsync`, a rename onto `path`, then an `fsync`
/// of the directory. On an error before the rename the temp file is removed and `path` is
/// unchanged. An error from the directory `fsync` comes after the rename: `path` then holds the
/// new bytes, but the rename may not survive a power loss. The Mac app keeps a copy for its
/// `health.json` (`apps/desktop/src/health_store.rs`, ruling R5): a hardening fix of one belongs
/// in both.
pub fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let name = path
        .file_name()
        .with_context(|| format!("{} has no file name", path.display()))?;
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let temp = dir.join(format!(
        ".{}.{:016x}.tmp",
        name.to_string_lossy(),
        temp_suffix()
    ));
    let write = || -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        // The umask may have masked the mode.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&temp);
        return Err(e).with_context(|| format!("write {}", path.display()));
    }
    // The rename is durable once the directory is synced.
    File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("sync {} after the rename", dir.display()))
}

/// Reads `path` without following a symlink, at most `limit` bytes; `None` when it is missing.
/// It must be a regular file of the running user. The Mac app keeps a copy for its `health.json`
/// (`apps/desktop/src/health_store.rs`, ruling R5): a hardening fix of one belongs in both.
pub fn read_private(path: &Path, limit: u64) -> anyhow::Result<Option<Vec<u8>>> {
    use std::io::Read;

    let fd = match openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    let st = fstat(&fd).with_context(|| format!("stat {}", path.display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        bail!("{} is not a regular file", path.display());
    }
    if st.st_uid != geteuid().as_raw() {
        bail!("{} is not owned by the running user", path.display());
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() as u64 > limit {
        bail!("{} is larger than {limit} bytes", path.display());
    }
    Ok(Some(bytes))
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

    #[test]
    fn require_device_needs_the_database() {
        let (tmp, paths) = dir_0700();
        let err = paths.require_device().unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "no device in {}; run `p2pass-headless init` first",
                tmp.path().display()
            )
        );
        // A missing DIR is no device too.
        let missing = Paths {
            dir: tmp.path().join("missing"),
        };
        assert!(
            missing
                .require_device()
                .unwrap_err()
                .to_string()
                .starts_with("no device in ")
        );
        std::fs::write(paths.db(), b"").unwrap();
        paths.require_device().unwrap();
    }

    #[test]
    fn device_name_round_trips_with_mode_0600() {
        let (_tmp, paths) = dir_0700();
        assert_eq!(load_device_name(&paths).unwrap(), None);
        save_device_name(&paths, "p2pass backup (box)").unwrap();
        assert_eq!(
            load_device_name(&paths).unwrap().as_deref(),
            Some("p2pass backup (box)")
        );
        let mode = std::fs::metadata(paths.device_name())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A file edited by hand ends with a line break; the name does not.
        write_private(&paths.device_name(), b"box\n").unwrap();
        assert_eq!(load_device_name(&paths).unwrap().as_deref(), Some("box"));
    }

    #[test]
    fn write_private_replaces_and_never_follows_a_symlink() {
        let (tmp, _paths) = dir_0700();
        let path = tmp.path().join("file");
        write_private(&path, b"one").unwrap();
        write_private(&path, b"two").unwrap();
        assert_eq!(read_private(&path, 16).unwrap().unwrap(), b"two");
        // A symlink at the path is replaced by the rename; its target stays as it was.
        let target = tmp.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        let link = tmp.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(read_private(&link, 16).is_err());
        write_private(&link, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert_eq!(read_private(&link, 16).unwrap().unwrap(), b"new");
        // Over the limit is an error; no temp file is left behind.
        assert!(read_private(&path, 2).is_err());
        let mut names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["file", "link", "target"]);
    }
}
