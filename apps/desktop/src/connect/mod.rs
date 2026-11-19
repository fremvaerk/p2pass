//! The connected-app server (design 2026-11-19 §4.2, §5, §7.1): the unix socket `ext.sock` that
//! the browser extension reaches through the native host. It serves on the app's runtime, also
//! while the app is locked (a token check needs no key).
//!
//! It has no Slint dependency: the dialogs and the window go through [`ConnectUi`], which the
//! bridge implements and the tests fake. Every synchronous core call runs on the runtime's
//! blocking pool, never on an async worker or the UI thread.
//!
//! - [`proto`]: the messages and their JSON.
//! - `server`: the accept loop, the connections, the token check, the pushes.
//! - `handlers`: the answers to `Status` and the entry messages, checked again before they go.
//! - `pairing`: the pairing dialog, one at a time.
//! - [`host_manifest`]: Chrome's manifest of the native host, written at the start.

use std::time::Duration;

use crate::core_api::{EntryId, VaultId};

mod handlers;
pub mod host_manifest;
mod pairing;
pub mod proto;
mod server;

pub use pairing::{PairingId, PairingReply};
pub use server::{ConnectServer, start};

/// The most connections at one time; one more is closed at once.
pub const MAX_CONNECTIONS: usize = 16;
/// The most requests of one connection that wait for their answer; one more gets `Busy`.
pub const MAX_OPEN_REQUESTS: usize = 8;
/// A pairing dialog with no answer for this long closes, and the browser gets `Denied`.
pub const PAIRING_TIMEOUT: Duration = Duration::from_secs(120);
/// The most items of a `PopupSearch` answer.
pub const SEARCH_LIMIT: usize = 50;

/// What the server needs from the app. Every method returns at once: the app posts the work to
/// its UI thread.
pub trait ConnectUi: Send + Sync + 'static {
    /// Shows the pairing dialog `id` for the browser `label`. The user's answer goes to `reply`.
    fn ask_pairing(&self, id: PairingId, label: String, reply: PairingReply);
    /// Closes the dialog `id` without an answer: the time ran out, the browser's connection
    /// closed or it cancelled the request.
    fn close_pairing(&self, id: PairingId);
    /// Brings the app to the front (`ShowApp`), with the lock screen when it is locked.
    fn show_app(&self);
    /// Shows `entry` of `vault` (`OpenEntry`).
    fn open_entry(&self, vault: VaultId, entry: EntryId);
}

/// Test seams (the `test-seams` feature).
#[cfg(feature = "test-seams")]
pub mod testing {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, PoisonError};
    use std::time::Duration;

    use super::ConnectServer;
    use crate::core_api::Core;

    static HANDLER_DELAY_MS: AtomicU64 = AtomicU64::new(0);

    /// Every request handler that starts after this call waits `delay` first; zero turns it
    /// off. The setting is for the whole process, so a test that sets it resets it at its end.
    pub fn delay_handlers(delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        HANDLER_DELAY_MS.store(ms, Ordering::SeqCst);
    }

    pub(super) async fn handler_delay() {
        let ms = HANDLER_DELAY_MS.load(Ordering::SeqCst);
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    /// A hook of [`after_core_call`] or [`after_final_check`].
    pub(super) type Hook = Box<dyn FnOnce(&Core) + Send>;

    /// The hooks of one server; each one runs once.
    #[derive(Default)]
    pub(super) struct Hooks {
        after_core_call: Mutex<Option<Hook>>,
        after_final_check: Mutex<Option<Hook>>,
    }

    fn take(slot: &Mutex<Option<Hook>>) -> Option<Hook> {
        slot.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    fn set(slot: &Mutex<Option<Hook>>, hook: Hook) {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(hook);
    }

    impl Hooks {
        pub(super) fn take_after_core_call(&self) -> Option<Hook> {
            take(&self.after_core_call)
        }

        pub(super) fn take_after_final_check(&self) -> Option<Hook> {
            take(&self.after_final_check)
        }
    }

    /// Runs `hook` once, in the next handler of `server` that answers with vault data
    /// (`Status`, `Matches`, `Credential`, `SearchResults`, `LoginCheck`): on the blocking pool,
    /// after its core call and before its final check (design §4.2 "Answers check again").
    /// Only the handlers of `server` see it, so tests that run at the same time do not.
    pub fn after_core_call(server: &ConnectServer, hook: impl FnOnce(&Core) + Send + 'static) {
        set(&server.hooks().after_core_call, Box::new(hook));
    }

    /// Runs `hook` once, in the next handler of `server` whose answer with vault data passed its
    /// final check: on the blocking pool, after that check and before the answer goes into the
    /// queue. The handler waits for the hook, so a hook that waits holds the answer back.
    pub fn after_final_check(server: &ConnectServer, hook: impl FnOnce(&Core) + Send + 'static) {
        set(&server.hooks().after_final_check, Box::new(hook));
    }
}
