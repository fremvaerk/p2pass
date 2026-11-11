//! The files of one node under `DIR`, and the exclusive node lock.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::PathBuf;

use anyhow::{Context, bail};
use p2pass_core::keystore::KeyStore;
use p2pass_core::{Clock, CoreConfig, KdfParams};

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

/// The exclusive, non-blocking lock on `DIR/node.lock`; held until the file drops. One node
/// runs on one device key.
pub fn lock_node(paths: &Paths) -> anyhow::Result<File> {
    let path = paths.lock();
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => bail!(
            "{} is held by another process (is the service running?)",
            path.display()
        ),
        Err(TryLockError::Error(e)) => Err(e).with_context(|| format!("lock {}", path.display())),
    }
}
