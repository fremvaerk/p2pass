//! Onboarding and the lock screen (Task 4; spec §7): the first-run setup, the password unlock
//! and the explicit lock.
//!
//! `setup` and `unlock_password` derive an Argon2id key (64 MiB on the desktop), so they run
//! through `dispatch_blocking` (R23) with `busy` on while the key derives: the fields and the
//! button of the screen are disabled. Their results apply only in the session they started in.
//! A `lock()` on the lock screen starts a new session first, so an unlock completion after it is
//! dropped, and `lock()` has already put the screen back to idle (review N1). On the onboarding
//! page `lock()` does nothing (R27): the setup runs to its end.
//!
//! The passwords come as `Zeroizing<String>` (the bridge copies the Slint string into one): the
//! blocking call owns its copy and wipes it when the call ends.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::{AppController, Page};
use crate::core_api::{Error, Transport};
use crate::runtime::RtHandle;

/// Onboarding: the message under the fields for an empty password.
const SETUP_EMPTY: &str = "Enter a master password.";
/// Onboarding: the message under the fields when the confirmation differs.
const SETUP_MISMATCH: &str = "The passwords do not match.";
/// Lock screen: the message under the field on `Error::WrongPassword`.
const WRONG_PASSWORD: &str = "Wrong password";

impl<T: Transport> AppController<T> {
    /// First run (§7, onboarding). An empty password or a confirmation that differs is refused
    /// with the message under the fields, and core is not called. Otherwise `core.setup` runs
    /// with `busy` on; on success core unlocks and the main window shows (the `Unlocked` event
    /// reloads it). Task 12 adds the Touch ID offer after it.
    pub fn setup(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        password: Zeroizing<String>,
        confirm: Zeroizing<String>,
    ) {
        let core = {
            let mut c = Self::guard(this);
            if c.ui.busy {
                return;
            }
            if password.is_empty() {
                c.ui.setup_error = Some(SETUP_EMPTY.into());
                return;
            }
            if *password != *confirm {
                c.ui.setup_error = Some(SETUP_MISMATCH.into());
                return;
            }
            c.ui.setup_error = None;
            c.ui.toast = None;
            c.ui.busy = true;
            c.node.core().clone()
        };
        drop(confirm);
        Self::dispatch_blocking(
            this,
            rt,
            move || core.setup(&password),
            |c, result| {
                c.ui.busy = false;
                match result {
                    Ok(()) => c.ui.page = Page::Main,
                    // Set up already: a setup whose completion a new session dropped (an event
                    // lag, R14) still stored its salt and check (core.rs `setup`), and onboarding
                    // stayed on screen. The lock screen takes over.
                    Err(Error::AlreadySetUp) => c.ui.page = Page::Lock,
                    // A lock in this session: no text (the `Locked` event shows the lock screen).
                    Err(Error::Locked) => {}
                    Err(e) => c.ui.setup_error = Some(format!("Could not set up p2pass: {e}")),
                }
                Vec::new()
            },
        );
    }

    /// The lock screen (§7): `core.unlock(password)` with `busy` on. "Wrong password" on
    /// `WrongPassword`; on success the main window (the `Unlocked` event reloads it). An empty
    /// field is ignored: core would only answer `WrongPassword`, after a full Argon2id run.
    pub fn unlock_password(this: &Arc<Mutex<Self>>, rt: &RtHandle, password: Zeroizing<String>) {
        let core = {
            let mut c = Self::guard(this);
            if c.ui.busy || password.is_empty() {
                return;
            }
            c.ui.lock_error = None;
            c.ui.toast = None;
            c.ui.busy = true;
            c.node.core().clone()
        };
        Self::dispatch_blocking(
            this,
            rt,
            move || core.unlock(&password),
            |c, result| {
                c.ui.busy = false;
                match result {
                    Ok(()) => c.ui.page = Page::Main,
                    Err(Error::WrongPassword) => c.ui.lock_error = Some(WRONG_PASSWORD.into()),
                    // A lock in this session: no text (1A carry-forward). Every lock of the
                    // desktop goes through `lock()`, which drops this completion before it
                    // gets here.
                    Err(Error::Locked) => {}
                    // Nothing stored: a setup that never completed.
                    Err(Error::NeedsSetup) => c.ui.page = Page::Onboarding,
                    Err(e) => c.ui.lock_error = Some(format!("Could not unlock: {e}")),
                }
                Vec::new()
            },
        );
    }

    /// The explicit lock: ⌘L and the menu's Lock (Task 11); idle and sleep call it only while
    /// unlocked (Task 11). First a new session (R13, review N1): epoch + 1, so an unlock that
    /// still derives is dropped when it completes, and the entry state, `busy`, the screen
    /// messages and (through the rendered epoch, R25) every mounted password field reset. Then
    /// `core.lock()` on the UI thread (it only swaps the core state), always, also while an
    /// unlock is in progress (R16): core then refuses that unlock with `Err(Locked)`. While
    /// locked, core sends no `Locked` event, so this method alone resets the lock screen.
    ///
    /// On the onboarding page it does nothing (R27): nothing is unlocked there, and core stores
    /// a setup even when a lock comes during it (core.rs `setup`), so a lock would only put the
    /// UI out of step with core and give back the form for a second setup.
    ///
    /// Call it on the guard (`AppController::guard(&ctl).lock()`), not as `Mutex::lock` on the
    /// `Arc<Mutex<_>>`.
    pub fn lock(&mut self) {
        if self.ui.page == Page::Onboarding {
            return;
        }
        self.new_session();
        self.node.core().lock();
        self.ui.page = Page::Lock;
    }
}
