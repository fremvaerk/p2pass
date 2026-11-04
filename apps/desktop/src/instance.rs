//! One app instance per user (R20). The file lock on `app.lock` in the data directory is the
//! authority: the process that holds it is the primary instance. The file has no content; a
//! second instance finds the first one through `platform::activate_other_instance`, not through
//! the file.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a second instance that finds no other app waits for the lock (the owner may be
/// quitting).
pub const LOCK_RETRY: Duration = Duration::from_secs(2);
const RETRY_STEP: Duration = Duration::from_millis(100);

/// The held lock. Dropping it (or the process ending) releases it.
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    /// Takes the lock on `path` (created if needed). `Ok(None)`: another open file holds it.
    pub fn try_acquire(path: &Path) -> io::Result<Option<InstanceLock>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(InstanceLock { _file: file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    /// [`InstanceLock::try_acquire`] until it succeeds or `wait` has passed.
    pub fn acquire_within(path: &Path, wait: Duration) -> io::Result<Option<InstanceLock>> {
        let deadline = Instant::now() + wait;
        loop {
            if let Some(lock) = Self::try_acquire(path)? {
                return Ok(Some(lock));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            std::thread::sleep(RETRY_STEP.min(deadline - now));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_is_exclusive_and_released_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.lock");

        let first = InstanceLock::try_acquire(&path).unwrap();
        assert!(first.is_some(), "the first try takes the lock");
        assert!(
            InstanceLock::try_acquire(&path).unwrap().is_none(),
            "a second try is refused while the lock is held"
        );
        let started = Instant::now();
        assert!(
            InstanceLock::acquire_within(&path, Duration::from_millis(300))
                .unwrap()
                .is_none()
        );
        assert!(started.elapsed() >= Duration::from_millis(300));

        drop(first);
        assert!(
            InstanceLock::try_acquire(&path).unwrap().is_some(),
            "the lock is free after the drop"
        );
    }

    #[test]
    fn waiting_instance_gets_the_lock_when_the_owner_lets_go() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.lock");
        let owner = InstanceLock::try_acquire(&path).unwrap().unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(owner);
        });
        let lock = InstanceLock::acquire_within(&path, LOCK_RETRY).unwrap();
        release.join().unwrap();
        assert!(lock.is_some(), "the lock is taken once the owner drops it");
    }
}
