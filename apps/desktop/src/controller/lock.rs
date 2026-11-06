//! Onboarding and the lock screen (Task 4; spec §7): the first-run setup, the password unlock
//! and the explicit lock.
//!
//! `setup` and `unlock_password` derive an Argon2id key (64 MiB on the desktop), so they run
//! through `dispatch_blocking` (R23) with `busy` on while the key derives: the fields and the
//! button of the screen are disabled. Their results apply only in the session they started in.
//! A `lock()` on the lock screen starts a new session first, so an unlock completion after it is
//! dropped, and `lock()` has already put the screen back to idle (review N1). A `lock()` during a
//! setup is kept and runs when the setup ends (R28): core stores a setup even when a lock comes
//! during it, so the lock follows the setup instead of cutting it.
//!
//! The passwords come as `Zeroizing<String>` (the bridge copies the Slint string into one): the
//! blocking call owns its copy and wipes it when the call ends.

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::{AppController, Followup, Page, page_for};
use crate::core_api::{Error, LockState, Transport};
use crate::runtime::RtHandle;

/// Onboarding: the message under the fields for an empty password (also Settings → General, for
/// an empty new password).
pub(super) const SETUP_EMPTY: &str = "Enter a master password.";
/// Onboarding: the message under the fields when the confirmation differs (also Settings →
/// General).
pub(super) const SETUP_MISMATCH: &str = "The passwords do not match.";
/// Lock screen: the message under the field on `Error::WrongPassword` (also Settings → General,
/// under the current password).
pub(super) const WRONG_PASSWORD: &str = "Wrong password";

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
            // R28: one setup at a time, also after an event lag reset `busy`.
            if c.ui.busy || c.ui.setup_in_flight {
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
            c.ui.setup_in_flight = true;
            // R135: the attempt's stamp, now (on the UI thread, at dispatch).
            c.stamp_attempt();
            c.node.core().clone()
        };
        drop(confirm);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.setup(&password),
            Self::end_setup,
            |c, result| {
                c.ui.busy = false;
                match result {
                    Ok(()) => {
                        c.enter_main();
                    }
                    // Set up already (for example by an earlier run of the app): the lock screen
                    // takes over.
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
    /// `WrongPassword`; on success the main window through `enter_main` (the `Unlocked` event
    /// reloads it). An empty field is ignored: core would only answer `WrongPassword`, after a
    /// full Argon2id run.
    ///
    /// R135: the attempt is stamped on the lock fence now, on the UI thread, when it is
    /// dispatched (not in the worker): a lock that comes after this moment and before the
    /// attempt's success is newer than the attempt, and `enter_main` then locks instead of
    /// showing page Main.
    pub fn unlock_password(this: &Arc<Mutex<Self>>, rt: &RtHandle, password: Zeroizing<String>) {
        let core = {
            let mut c = Self::guard(this);
            if c.ui.busy || password.is_empty() {
                return;
            }
            c.ui.lock_error = None;
            c.ui.toast = None;
            c.ui.busy = true;
            c.stamp_attempt();
            c.node.core().clone()
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.unlock(&password),
            |c| {
                c.unlock_ends += 1;
                Vec::new()
            },
            |c, result| {
                c.ui.busy = false;
                match result {
                    Ok(()) => {
                        c.enter_main();
                    }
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

    /// The explicit lock: the toolbar's Lock button and the menu's Lock (⌘L, Task 11); idle and
    /// sleep call it only on the main window while core is unlocked (`settings.rs`, R16, R121).
    /// It decides on the core state, not on the page (R28):
    ///
    /// - Unlocked: lock now (`lock_now`). This also covers a setup that core has finished while
    ///   the page still shows onboarding (its completion and `Unlocked` event not yet here).
    /// - A setup in flight, core not yet unlocked: the lock is kept and runs when the setup ends
    ///   (`end_setup` or the `Unlocked` event, whichever comes first). The form stays busy; no
    ///   new session and no `core.lock()` now, so the setup completes and UI and core never
    ///   disagree.
    /// - Locked (the lock screen, also while an unlock derives): lock now. `core.lock()` then
    ///   makes core refuse that unlock (`Err(Locked)`, R16), and the new session resets the lock
    ///   screen; while locked, core sends no `Locked` event, so this call alone does it.
    /// - Needs setup, no setup in flight: nothing to lock.
    ///
    /// Call it on the guard (`AppController::guard(&ctl).lock()`), not as `Mutex::lock` on the
    /// `Arc<Mutex<_>>`.
    pub fn lock(&mut self) {
        let state = self.node.core().lock_state();
        if state != LockState::Unlocked && self.ui.setup_in_flight {
            self.lock_after_setup = true;
        } else if state != LockState::NeedsSetup {
            self.lock_now();
        }
    }

    /// The lock path: first a new session (R13, review N1): epoch + 1, so an unlock that still
    /// derives is dropped when it completes, and the entry state, `busy`, the screen messages
    /// and (through the rendered epoch, R25) every mounted password field reset. Then
    /// `core.lock()` on the UI thread (it only swaps the core state), always (R16). Then the lock
    /// screen.
    pub(super) fn lock_now(&mut self) {
        self.stamp_lock();
        self.new_session();
        self.node.core().lock();
        self.ui.page = Page::Lock;
    }

    /// R135: a new attempt (an unlock or a setup) starts now: its stamp on the lock fence.
    pub(super) fn stamp_attempt(&mut self) {
        self.lock_fence += 1;
        self.newest_attempt = self.lock_fence;
    }

    /// R135: a lock happens now: its stamp on the lock fence.
    fn stamp_lock(&mut self) {
        self.lock_fence += 1;
        self.newest_lock = self.lock_fence;
    }

    /// R135: the one way to page Main after an unlock or a setup — the `Unlocked` event, the event
    /// lag's recovery, and the unlock's and the setup's own completions call it. True when page
    /// Main shows.
    ///
    /// 1. The fence first, before any followup: when the newest lock is newer than the newest
    ///    attempt start, the unlock that got here started before a lock (a sleep, ⌘L): the lock
    ///    runs again instead (`lock_now` while core is unlocked; while core is locked already, only
    ///    `core.lock()`, which cancels an attempt that may still derive, and page Lock — no new
    ///    session, so the field of the lock screen keeps what the user types).
    /// 2. A late event of a session that a lock has ended (its `Locked` event follows): nothing.
    /// 3. Page Main, and the hook of a committed password change whose result a lock dropped
    ///    (R132, R136: once).
    pub(super) fn enter_main(&mut self) -> bool {
        let state = self.node.core().lock_state();
        if self.newest_lock > self.newest_attempt {
            if state == LockState::Unlocked {
                self.lock_now();
            } else {
                self.stamp_lock();
                self.node.core().lock();
                self.ui.page = page_for(state);
            }
            return false;
        }
        if state == LockState::Locked {
            return false;
        }
        self.ui.page = Page::Main;
        if std::mem::take(&mut self.reenrol_pending) {
            self.after_password_change();
        }
        true
    }

    /// The `finish` of a setup (R28): runs in every completion of the setup, in any session. The
    /// setup has ended; a lock kept for its end runs now, unless the setup stored nothing (core
    /// still needs setup: the onboarding form shows the setup's error).
    fn end_setup(&mut self) -> Vec<Followup> {
        self.ui.setup_in_flight = false;
        if std::mem::take(&mut self.lock_after_setup)
            && self.node.core().lock_state() != LockState::NeedsSetup
        {
            self.lock_now();
        }
        Vec::new()
    }

    /// The unlock attempts that have ended, in any session (tests settle on them).
    pub fn unlock_ends(&self) -> u64 {
        self.unlock_ends
    }
}
