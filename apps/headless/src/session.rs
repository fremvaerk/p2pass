//! The one unlocked session of the service (design §4.4a, the session ownership contract).
//!
//! The core's unlock is global, so the service owns the session state:
//!
//! 1. A connection reserves the one [`Slot`] before it schedules the unlock
//!    ([`Reservation::start_unlock`]). A connection without the slot can never unlock, run a
//!    privileged request, or run the cleanup: only a [`Reservation`] can, and only one exists.
//! 5. The cleanup ([`Reservation::release`]): cancel the operation, wait for its worker and for
//!    an unlock that still runs, lock the core, then free the slot. A new session cannot start
//!    before the slot is free, so an old cleanup never locks a newer session, and an unlock that
//!    finishes after the cleanup began is locked by it.
//!
//! Rules 2 to 4 (which requests a session takes, the confirm of a named request, the watch on
//! the stream and the deadline) live in the connection task (`service.rs`) and in `ops.rs`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use p2pass_core::{Core, Error, Node, Transport};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;
use zeroize::Zeroizing;

use crate::proto::Reply;

/// The longest unlocked session (design §4.4a); `ServiceOpts::session_limit` (ruling R6).
pub const SESSION_LIMIT: Duration = Duration::from_secs(15 * 60);

/// A control connection of the service, numbered from 1.
pub type ConnId = u64;

/// Why a session's operation is cancelled: the text of its last reply.
pub type CancelReason = Option<&'static str>;

/// The one session slot of a core.
pub struct Slot {
    core: Core,
    /// The connection that holds the slot.
    held: Mutex<Option<ConnId>>,
    /// The service stops: an unlock that has not begun does not begin, and one that ends now
    /// is locked again at once (finding K3).
    closing: AtomicBool,
    /// Test seam: the unlock thread sleeps this long before and after `Core::unlock`.
    #[cfg(test)]
    unlock_delays: Mutex<(Duration, Duration)>,
}

impl Slot {
    pub fn new(core: Core) -> Arc<Slot> {
        Arc::new(Slot {
            core,
            held: Mutex::new(None),
            closing: AtomicBool::new(false),
            #[cfg(test)]
            unlock_delays: Mutex::new((Duration::ZERO, Duration::ZERO)),
        })
    }

    /// The service stops: no unlock takes effect from now on. Call it before the sessions are
    /// cancelled and before the last lock.
    pub fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub fn set_unlock_delays(&self, before: Duration, after: Duration) {
        *self
            .unlock_delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = (before, after);
    }

    /// The slot for `conn`, or `None` while another connection holds it (reply `Busy`).
    pub fn try_reserve(self: &Arc<Self>, conn: ConnId) -> Option<Reservation> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.is_some() {
            return None;
        }
        *held = Some(conn);
        let (cancel, _) = watch::channel(None);
        Some(Reservation {
            slot: Arc::clone(self),
            conn,
            unlocked: false,
            cancel,
            unlock: None,
            worker: None,
            released: false,
        })
    }

    /// Whether a connection holds the slot now (also an aborted session whose cleanup task has
    /// not ended yet).
    pub fn is_held(&self) -> bool {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    fn free(&self, conn: ConnId) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if *held == Some(conn) {
            *held = None;
        }
    }
}

/// What finished in a session (`Reservation::finished`).
pub enum Finished {
    /// The unlock: `Ok` or the core's error; `None` when its task panicked.
    Unlock(Option<p2pass_core::Result<()>>),
    /// The operation, with its last reply; `None` when its task panicked.
    Worker(Option<Reply>),
}

/// The session of the connection that holds the slot. It ends only through
/// [`Reservation::release`]; a reservation dropped without it (a panic) locks the core at once
/// and leaves the rest of the cleanup to a task.
pub struct Reservation {
    slot: Arc<Slot>,
    conn: ConnId,
    unlocked: bool,
    cancel: watch::Sender<CancelReason>,
    /// The unlock (Argon2 on a blocking thread), until it finished.
    unlock: Option<JoinHandle<p2pass_core::Result<()>>>,
    /// The operation (`ops::invite` or `ops::join`), until it finished.
    worker: Option<JoinHandle<Reply>>,
    released: bool,
}

impl Reservation {
    pub fn conn(&self) -> ConnId {
        self.conn
    }

    /// Whether the unlock of this session succeeded.
    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    pub fn unlock_running(&self) -> bool {
        self.unlock.is_some()
    }

    pub fn has_worker(&self) -> bool {
        self.worker.is_some()
    }

    /// Starts `Core::unlock(password)` on a blocking thread (Argon2 takes long). The password is
    /// zeroized when the unlock returns. After `Slot::close`, the thread does not unlock
    /// (`Error::Locked`), also when it starts late; an unlock that ends after the close is
    /// locked again at once and returns `Error::Locked`.
    pub fn start_unlock(&mut self, password: Zeroizing<String>) {
        let slot = Arc::clone(&self.slot);
        #[cfg(test)]
        let (before, after) = *self
            .slot
            .unlock_delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.unlock = Some(tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            std::thread::sleep(before);
            if slot.is_closing() {
                return Err(Error::Locked);
            }
            let unlocked = slot.core.unlock(&password);
            #[cfg(test)]
            std::thread::sleep(after);
            // A close before the unlock returned: the stop sequence may have locked already.
            if unlocked.is_ok() && slot.is_closing() {
                slot.core.lock();
                return Err(Error::Locked);
            }
            unlocked
        }));
    }

    /// The signal that ends the operation, for `ops::link`.
    pub fn cancel_watch(&self) -> watch::Receiver<CancelReason> {
        self.cancel.subscribe()
    }

    /// Runs `op` as the session's worker.
    pub fn start_worker(&mut self, op: impl Future<Output = Reply> + Send + 'static) {
        self.worker = Some(tokio::spawn(op));
    }

    /// Asks the operation to end; its last reply then says `reason`.
    pub fn cancel(&self, reason: &'static str) {
        self.cancel.send_if_modified(|r| {
            if r.is_some() {
                return false;
            }
            *r = Some(reason);
            true
        });
    }

    /// The next of the unlock and the worker to finish; pending while neither runs. Cancel
    /// safe: a handle is dropped only after it finished.
    pub async fn finished(&mut self) -> Finished {
        if let Some(unlock) = self.unlock.as_mut() {
            let result = unlock.await.ok();
            self.unlock = None;
            if matches!(result, Some(Ok(()))) {
                self.unlocked = true;
            }
            return Finished::Unlock(result);
        }
        if let Some(worker) = self.worker.as_mut() {
            let reply = worker.await.ok();
            self.worker = None;
            return Finished::Worker(reply);
        }
        std::future::pending().await
    }

    /// The cleanup (rule 5): cancel the operation, wait for its worker and for an unlock that
    /// still runs, lock the core, then free the slot.
    pub async fn release<T: Transport>(mut self, node: &Node<T>) {
        self.cancel("the session ended");
        // Not needed for the rule, but sooner: a lock while the unlock derives its key makes
        // `Core::unlock` return `Locked` without installing anything.
        node.core().lock();
        // The handles stay in `self` until they finished: if this future is dropped half-way,
        // `Drop` still waits for them.
        if let Some(worker) = self.worker.as_mut() {
            let _ = worker.await;
            self.worker = None;
        }
        if let Some(unlock) = self.unlock.as_mut() {
            let _ = unlock.await;
            self.unlock = None;
        }
        node.core().lock();
        self.slot.free(self.conn);
        self.released = true;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        // Only after a panic or an aborted task: lock now, and free the slot only after the
        // worker and the unlock finished (rule 5), in a task.
        self.cancel.send_replace(Some("the session ended"));
        let core = self.slot.core.clone();
        core.lock();
        let (slot, conn) = (Arc::clone(&self.slot), self.conn);
        let (worker, unlock) = (self.worker.take(), self.unlock.take());
        warn!("session {conn} ended without its cleanup; locking");
        // Without a runtime to wait in, the slot stays held, so no session can start (fail
        // closed).
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Some(worker) = worker {
                    let _ = worker.await;
                }
                if let Some(unlock) = unlock {
                    let _ = unlock.await;
                }
                core.lock();
                slot.free(conn);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use p2pass_core::testutil::{PAIRED_PASSWORD, core_in};
    use p2pass_core::transport::mem::MemNetwork;
    use p2pass_core::{LockState, NodeOptions};

    use super::*;

    fn node() -> (
        tempfile::TempDir,
        Node<p2pass_core::transport::mem::MemTransport>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (core, _, _) = core_in(dir.path());
        core.setup(PAIRED_PASSWORD).unwrap();
        core.lock();
        let net = MemNetwork::new();
        let transport = net.transport(core.peer_id());
        (
            dir,
            Node::start_with(core, transport, NodeOptions::default()),
        )
    }

    #[tokio::test]
    async fn one_reservation_at_a_time_and_release_locks_then_frees() {
        let (_dir, node) = node();
        let slot = Slot::new(node.core().clone());
        let mut first = slot.try_reserve(1).unwrap();
        assert!(slot.try_reserve(2).is_none());
        first.start_unlock(Zeroizing::new(PAIRED_PASSWORD.into()));
        assert!(matches!(
            first.finished().await,
            Finished::Unlock(Some(Ok(())))
        ));
        assert!(first.is_unlocked());
        assert_eq!(node.core().lock_state(), LockState::Unlocked);
        // A worker that ends only on cancel.
        let mut cancel = first.cancel_watch();
        first.start_worker(async move {
            let _ = cancel.wait_for(|r| r.is_some()).await;
            Reply::Done
        });
        first.release(&node).await;
        assert_eq!(node.core().lock_state(), LockState::Locked);
        assert!(!slot.is_held());
        assert!(slot.try_reserve(2).is_some());
        node.shutdown().await;
    }

    // K3: an unlock thread that starts after the service began to stop does not unlock.
    #[tokio::test]
    async fn an_unlock_that_starts_after_close_does_not_unlock() {
        let (_dir, node) = node();
        let slot = Slot::new(node.core().clone());
        slot.set_unlock_delays(Duration::from_millis(300), Duration::ZERO);
        let mut r = slot.try_reserve(1).unwrap();
        r.start_unlock(Zeroizing::new(PAIRED_PASSWORD.into()));
        slot.close();
        let finished = r.finished().await;
        assert!(
            matches!(finished, Finished::Unlock(Some(Err(Error::Locked)))),
            "the unlock went on after close"
        );
        assert_eq!(node.core().lock_state(), LockState::Locked);
        r.release(&node).await;
        node.shutdown().await;
    }

    // K3: an unlock that returns after the service began to stop is locked again at once.
    #[tokio::test]
    async fn an_unlock_that_ends_after_close_locks_again() {
        let (_dir, node) = node();
        let slot = Slot::new(node.core().clone());
        slot.set_unlock_delays(Duration::ZERO, Duration::from_millis(500));
        let mut r = slot.try_reserve(1).unwrap();
        r.start_unlock(Zeroizing::new(PAIRED_PASSWORD.into()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while node.core().lock_state() != LockState::Unlocked {
            assert!(tokio::time::Instant::now() < deadline, "no unlock");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        slot.close();
        let finished = r.finished().await;
        assert!(
            matches!(finished, Finished::Unlock(Some(Err(Error::Locked)))),
            "the unlock stood after close"
        );
        assert_eq!(node.core().lock_state(), LockState::Locked);
        r.release(&node).await;
        node.shutdown().await;
    }

    #[tokio::test]
    async fn a_dropped_reservation_locks_and_frees_after_its_worker() {
        let (_dir, node) = node();
        let slot = Slot::new(node.core().clone());
        let mut r = slot.try_reserve(1).unwrap();
        r.start_unlock(Zeroizing::new(PAIRED_PASSWORD.into()));
        assert!(matches!(r.finished().await, Finished::Unlock(Some(Ok(())))));
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        r.start_worker(async move {
            let _ = wait.await;
            Reply::Done
        });
        drop(r);
        // Locked at once; the slot stays held while the worker runs.
        assert_eq!(node.core().lock_state(), LockState::Locked);
        tokio::task::yield_now().await;
        assert!(slot.is_held());
        go.send(()).unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while slot.is_held() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the slot stays held"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        node.shutdown().await;
    }
}
