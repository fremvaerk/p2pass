//! Onboarding and the lock screen (Task 4; spec §7): the first-run setup, the password unlock,
//! the Touch ID unlock (Task 12) and the explicit lock.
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
//!
//! Touch ID (Task 12, ADR 0010; R15, R135, R139, R145, R148–R153). The lock screen shows "Unlock
//! with Touch ID" when the newest status (R153) says `Enrolled`. One attempt at a time, not while
//! a password unlock runs; while it runs (`touch_id_attempt`, R152) the prompt can show, its button
//! is busy and the password field is disabled; an event lag keeps it. The attempt is
//! `core.biometric().unlock()`, called on the UI thread when the attempt is dispatched (a lock
//! after that call cancels it) and awaited through `dispatch`: it is stamped on the lock fence
//! then, its own completion records its end (`Ok` only after a match, R148), and its `Unlocked`
//! reaches page Main only through `enter_main`. A lock (⌘L, menu Lock, the sleep) frees the
//! attempt and starts a new session, which resets the lock screen, and its `core.lock()` closes
//! the prompt; the attempt's completion is then dropped. Once per lock, the app's activation
//! starts the attempt by itself (it reads the status first); any attempt spends that, so a Cancel
//! in the prompt does not start it again. Cancel shows no text; `BiometricInvalidated` (a reboot,
//! a password change, other fingers, the OS lockout: core deleted the item) and any other failure
//! show a text under the field, with no OS text (R85). The main window offers Touch ID (a
//! confirmation: "Use Touch ID" enrols, `settings.rs`): once after the setup, after a change of
//! the master password, and after an attempt that ended `BiometricInvalidated` or a status read
//! that saw the lockout (R150), at the next page Main after an unlock.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use zeroize::Zeroizing;

use super::{AppController, ConfirmAction, Followup, Modal, Page, page_for};
use crate::core_api::{BiometricStatus, Core, Error, LockState, Result, Transport};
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
/// Onboarding: under the fields when core refused the setup for another reason (R184: the reason
/// goes to stderr only, R85).
const SETUP_FAILED: &str = "Could not set up p2pass. Try again.";
/// Lock screen: under the field when core refused the unlock for another reason (R184).
const UNLOCK_FAILED: &str = "Could not unlock p2pass. Try again.";
/// Lock screen: under the field after a Touch ID attempt ended with `BiometricInvalidated` (R145).
pub(super) const TOUCH_ID_RESET: &str = "Touch ID is no longer set up. Unlock with your password.";
/// Lock screen: under the field after any other failure of a Touch ID attempt (R145).
pub(super) const TOUCH_ID_FAILED: &str = "Touch ID could not unlock p2pass. Use your password.";
/// The offer (R145): its title, its buttons, and its text after the setup.
pub(super) const OFFER_TITLE: &str = "Use Touch ID to unlock";
pub(super) const OFFER_BUTTON: &str = "Use Touch ID";
pub(super) const OFFER_LATER: &str = "Not Now";
const SETUP_OFFER: &str = "Unlock p2pass with your fingerprint instead of the master password. \
     After the Mac restarts, p2pass asks for the master password, then offers Touch ID again.";
/// R150: the offer's text after Touch ID was turned off (core deleted the item).
const RESET_OFFER: &str = "Touch ID was turned off for p2pass, so p2pass asked for the master \
     password. Unlock p2pass with your fingerprint again?";
/// R4: the offer's text after a change of the master password (the change turned Touch ID off).
pub(super) const REENROL_OFFER: &str = "The master password changed, so Touch ID was turned off \
     for p2pass. Unlock p2pass with your fingerprint again?";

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
            (
                c.node.core().clone(),
                c.stamp_attempt(),
                Arc::clone(&c.touch_id_clock),
            )
        };
        let (core, stamp, clock) = core;
        drop(confirm);
        // R139: the setup ended Ok; read by its `finish`, which runs in any session. R145: with
        // the Touch ID status, read in the same call right after the setup.
        let ok = Arc::new(Mutex::new(None));
        let done = Arc::clone(&ok);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let result = core.setup(&password);
                if result.is_ok() {
                    *done.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(stamped_status(&core, &clock));
                }
                result
            },
            move |c| {
                let status = ok.lock().unwrap_or_else(PoisonError::into_inner).take();
                c.end_setup(stamp, status)
            },
            |c, result| {
                c.ui.busy = false;
                match result {
                    // Page Main came (or waits) through the `finish` (R139).
                    Ok(()) => {}
                    // Set up already (for example by an earlier run of the app): the lock screen
                    // takes over.
                    Err(Error::AlreadySetUp) => c.ui.page = Page::Lock,
                    // A lock in this session: no text (the `Locked` event shows the lock screen).
                    Err(Error::Locked) => {}
                    // R184 (R85): a fixed text; core's reason goes to stderr.
                    Err(e) => {
                        eprintln!("p2pass-desktop: could not set up p2pass: {e}");
                        c.ui.setup_error = Some(SETUP_FAILED.into());
                    }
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
    /// R135, R139: the attempt is stamped on the lock fence now, on the UI thread, when it is
    /// dispatched (not in the worker), and is in flight until its completion's `finish` (in any
    /// session) records its end: page Main needs an attempt that started after the newest lock
    /// and ended Ok (`enter_main`).
    pub fn unlock_password(this: &Arc<Mutex<Self>>, rt: &RtHandle, password: Zeroizing<String>) {
        let core = {
            let mut c = Self::guard(this);
            // Task 12, R152: not while a Touch ID attempt runs (its field is disabled).
            if c.ui.busy || c.touch_id_attempt.is_some() || password.is_empty() {
                return;
            }
            c.ui.lock_error = None;
            c.ui.toast = None;
            c.ui.busy = true;
            #[cfg(feature = "test-seams")]
            let gate = c.unlock_gate.clone();
            #[cfg(not(feature = "test-seams"))]
            let gate: Option<Arc<dyn Fn(u64) + Send + Sync>> = None;
            (c.node.core().clone(), c.stamp_attempt(), gate)
        };
        let (core, stamp, gate) = core;
        // R139: the attempt ended Ok; read by its `finish`, which runs in any session.
        let ok = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&ok);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                // R140 test seam: only in test builds (R183).
                if let Some(gate) = gate {
                    gate(stamp);
                }
                let result = core.unlock(&password);
                done.store(result.is_ok(), Ordering::SeqCst);
                result
            },
            move |c| {
                c.unlock_ends += 1;
                c.attempt_ended(stamp, ok.load(Ordering::SeqCst))
            },
            |c, result| {
                c.ui.busy = false;
                match result {
                    // Page Main came (or waits) through the `finish` (R139).
                    Ok(()) => {}
                    Err(Error::WrongPassword) => c.ui.lock_error = Some(WRONG_PASSWORD.into()),
                    // A lock in this session: no text (1A carry-forward). Every lock of the
                    // desktop goes through `lock()`, which drops this completion before it
                    // gets here.
                    Err(Error::Locked) => {}
                    // Nothing stored: a setup that never completed.
                    Err(Error::NeedsSetup) => c.ui.page = Page::Onboarding,
                    // R184 (R85): a fixed text; core's reason goes to stderr.
                    Err(e) => {
                        eprintln!("p2pass-desktop: could not unlock: {e}");
                        c.ui.lock_error = Some(UNLOCK_FAILED.into());
                    }
                }
                Vec::new()
            },
        );
    }

    /// The explicit lock: the toolbar's Lock button and the menu's Lock (⌘L, Task 11). The idle
    /// tick calls it only on the main window while core is unlocked (`settings.rs`, R16, R121);
    /// the system sleep calls it in every state (R135). It decides on the core state, not on the
    /// page (R28):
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
        self.clear_idle_record();
        // R152: its `core.lock()` below closes a Touch ID prompt; the attempt's completion is
        // dropped, and its `finish` (a stale stamp) changes nothing.
        self.free_touch_id_before(self.newest_lock);
        self.new_session();
        self.node.core().lock();
        self.ui.page = Page::Lock;
        self.arm_touch_id();
    }

    /// R135, R139: a new attempt (an unlock or a setup) starts now: its stamp on the lock fence,
    /// in flight until its end.
    pub(super) fn stamp_attempt(&mut self) -> u64 {
        self.lock_fence += 1;
        self.in_flight.push(self.lock_fence);
        self.lock_fence
    }

    /// R135: a lock happens now: its stamp on the lock fence.
    fn stamp_lock(&mut self) {
        self.lock_fence += 1;
        self.newest_lock = self.lock_fence;
    }

    /// R139: the attempt `stamp` has ended (`ok`: core unlocked or set up), in its completion's
    /// `finish` (any session, a stale or a panicked call too). It leaves the attempts in flight;
    /// an `Ok` raises `ok_stamp`. While core is unlocked, `enter_main` decides again: the window
    /// may wait for this attempt (page Main), or the attempt failed while an older one unlocked
    /// core (the lock path).
    fn attempt_ended(&mut self, stamp: u64, ok: bool) -> Vec<Followup> {
        self.in_flight.retain(|s| *s != stamp);
        if ok {
            self.ok_stamp = self.ok_stamp.max(stamp);
        }
        if self.node.core().lock_state() == LockState::Unlocked {
            self.enter_main()
        } else {
            Vec::new()
        }
    }

    /// R135, R139: the one way to page Main after an unlock or a setup — the `Unlocked` event,
    /// the event lag's recovery and the end of each attempt (`attempt_ended`) call it. It returns
    /// the reloads of the main window when it shows it now.
    ///
    /// 0. A lock kept for a setup in flight (R28, R140): nothing; the setup's end locks.
    /// 1. An attempt that started after the newest lock ended Ok (`ok_stamp`), or there was no
    ///    lock since the start: page Main (unless core is locked: a late event of a session that
    ///    a lock ended, whose `Locked` event follows), and the hook of a committed password
    ///    change whose result a lock dropped (R132, R136: once).
    /// 2. Else, an attempt that started after the newest lock is still in flight: wait (no page
    ///    Main, no lock); its end calls this again.
    /// 3. Else (core was unlocked by an attempt older than the newest lock, or by none): the lock
    ///    runs again — `lock_now` while core is unlocked; while core is locked already, only
    ///    `core.lock()` (it cancels an attempt that may still derive) and the lock screen, with
    ///    no new session, so the field of the lock screen keeps what the user types.
    pub(super) fn enter_main(&mut self) -> Vec<Followup> {
        let state = self.node.core().lock_state();
        // R140: a lock kept for the end of a setup in flight (R28): no page Main; the setup's end
        // (`end_setup`, or its `Unlocked` event) locks. The lag recovery gets here with it.
        if self.lock_after_setup {
            return Vec::new();
        }
        if self.newest_lock == 0 || self.ok_stamp > self.newest_lock {
            if state == LockState::Locked {
                return Vec::new();
            }
            let shown = self.ui.page == Page::Main;
            self.ui.page = Page::Main;
            // The unlocked interval starts (kept when it runs: an event lag).
            self.seed_idle_record();
            self.offer_after_unlock();
            return if shown {
                Vec::new()
            } else {
                vec![Followup::ReloadAll, Followup::Diagnostics]
            };
        }
        if self.in_flight.iter().any(|s| *s > self.newest_lock) {
            return Vec::new();
        }
        if state == LockState::Unlocked {
            self.lock_now();
        } else {
            self.stamp_lock();
            self.clear_idle_record();
            self.free_touch_id_before(self.newest_lock);
            self.node.core().lock();
            self.ui.page = page_for(state);
        }
        Vec::new()
    }

    /// The offers of page Main after an unlock, from the newest status (R153), one at a time: the
    /// change of the master password (R132, R136, R4: spent here; when its offer shows it spends
    /// the reset obligation too, R162); else Touch ID turned off (R150, R159: only with the status
    /// `NotEnrolled`, and only then spent; else it waits for a later page Main); else the setup's
    /// (R145, spent here).
    fn offer_after_unlock(&mut self) {
        let status = self.touch_id;
        let changed = std::mem::take(&mut self.reenrol_pending);
        let setup = std::mem::take(&mut self.setup_offer);
        if changed {
            self.after_password_change(status.unwrap_or(BiometricStatus::Unavailable));
        } else if self.reset_offer.is_some() && status == Some(BiometricStatus::NotEnrolled) {
            // R159, R162: spent when an offer shows (this one, or one that still waits).
            self.offer_touch_id(RESET_OFFER);
            self.reset_offer = None;
        } else if setup {
            self.offer_touch_id(SETUP_OFFER);
        }
    }

    /// The `finish` of setup `stamp` (R28, R139): runs in every completion of the setup, in any
    /// session (`status`: core set up, with the Touch ID status read then). The setup has ended;
    /// a lock kept for its end runs now, unless the setup stored nothing (core still needs setup:
    /// the onboarding form shows the setup's error); else the end of an attempt (R139). R145: when
    /// Touch ID can be set up, page Main offers it once (`enter_main`).
    fn end_setup(&mut self, stamp: u64, status: Option<(u64, BiometricStatus)>) -> Vec<Followup> {
        let ok = status.is_some();
        if let Some((status_stamp, status)) = status {
            self.store_touch_id(status_stamp, status);
            self.setup_offer = status == BiometricStatus::NotEnrolled;
        }
        self.ui.setup_in_flight = false;
        if std::mem::take(&mut self.lock_after_setup)
            && self.node.core().lock_state() != LockState::NeedsSetup
        {
            self.in_flight.retain(|s| *s != stamp);
            self.lock_now();
            return Vec::new();
        }
        self.attempt_ended(stamp, ok)
    }

    /// R140 test seam: `gate` runs in each unlock attempt's worker, with the attempt's stamp,
    /// before core reads its lock count; a test holds the attempt there until it lets it go. Only
    /// in test builds (the `test-seams` feature, R183).
    #[cfg(feature = "test-seams")]
    pub fn set_unlock_gate(&mut self, gate: impl Fn(u64) + Send + Sync + 'static) {
        self.unlock_gate = Some(Arc::new(gate));
    }

    /// The unlock attempts that have ended, in any session (tests settle on them).
    pub fn unlock_ends(&self) -> u64 {
        self.unlock_ends
    }

    // ------------------------------------------------------------------------------ Touch ID

    /// "Unlock with Touch ID", and the automatic attempt of a lock (R145): the Touch ID prompt,
    /// and on a match the unlock with the cached key. Only on the lock screen, with the newest
    /// status `Enrolled`, and not while a password unlock or another attempt runs.
    ///
    /// R15, R24: `core.biometric().unlock()` is called here, on the UI thread, so a lock after
    /// this call cancels the attempt (also before its future first runs). R135, R139: the
    /// attempt is stamped on the lock fence now, and its completion's `finish` (in any session)
    /// records its end: page Main needs an attempt that started after the newest lock and ended
    /// Ok (`enter_main`). Its `Unlocked` event reaches `enter_main` as for the password unlock.
    pub fn unlock_touch_id(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (unlock, stamp) = {
            let mut c = Self::guard(this);
            if c.ui.page != Page::Lock
                || c.ui.busy
                || c.touch_id_attempt.is_some()
                || c.touch_id != Some(BiometricStatus::Enrolled)
            {
                return;
            }
            c.ui.lock_error = None;
            c.ui.toast = None;
            // R145: any attempt spends the automatic one of this lock.
            c.touch_id_auto = false;
            c.touch_id_activated = false;
            let unlock = c.node.core().biometric().unlock();
            let stamp = c.stamp_attempt();
            // R152: it lives until its own `finish` or a lock.
            c.touch_id_attempt = Some(stamp);
            (unlock, stamp)
        };
        // R139: the attempt ended Ok (after a match, R148); R150: it ended
        // `BiometricInvalidated`. Read by its `finish`, which runs in any session.
        let ok = Arc::new(AtomicBool::new(false));
        let invalidated = Arc::new(AtomicBool::new(false));
        let (done, reset) = (Arc::clone(&ok), Arc::clone(&invalidated));
        let _ = Self::dispatch_finally(
            this,
            rt,
            async move {
                let result = unlock.await;
                done.store(result.is_ok(), Ordering::SeqCst);
                reset.store(
                    matches!(result, Err(Error::BiometricInvalidated)),
                    Ordering::SeqCst,
                );
                result
            },
            move |c| {
                c.touch_id_attempt_ended(
                    stamp,
                    ok.load(Ordering::SeqCst),
                    invalidated.load(Ordering::SeqCst),
                )
            },
            |c, result| c.apply_touch_id(result),
        );
    }

    /// The `finish` of Touch ID attempt `stamp` (R139, R150, R152, R159): it runs in every
    /// completion of the attempt, in any session, also after a panic (then `ok` and `invalidated`
    /// are false). The attempt is no longer the one that runs (unless a newer one is);
    /// `BiometricInvalidated` (core deleted the item) leaves the re-enrol obligation; then the end
    /// of an attempt (`attempt_ended`); an attempt that did not end Ok reads the status again
    /// (here, not in the session-guarded `apply`, so a lag or a late `Locked` event cannot keep a
    /// stale `Enrolled`). Public so that a test can end an attempt with no result: core has no
    /// panic to inject.
    pub fn touch_id_attempt_ended(
        &mut self,
        stamp: u64,
        ok: bool,
        invalidated: bool,
    ) -> Vec<Followup> {
        if self.touch_id_attempt == Some(stamp) {
            self.touch_id_attempt = None;
        }
        self.touch_id_ends += 1;
        if invalidated {
            // R163: stamped now, on the clock of the status reads (the attempt has ended).
            let stamp = self.touch_id_clock.fetch_add(1, Ordering::SeqCst) + 1;
            self.note_reset(stamp);
        }
        let mut followups = self.attempt_ended(stamp, ok);
        if !ok {
            followups.push(Followup::TouchIdStatus);
        }
        followups
    }

    /// R152: a lock with the fence stamp `lock` frees a Touch ID attempt that started before it
    /// (its `core.lock()` closed that attempt's prompt); a newer attempt stays.
    pub(super) fn free_touch_id_before(&mut self, lock: u64) {
        if self.touch_id_attempt.is_some_and(|stamp| stamp < lock) {
            self.touch_id_attempt = None;
        }
    }

    /// The result of a Touch ID attempt, in its session (R13); its `finish` has freed the button
    /// already (R152). `Ok`:
    /// page Main came (or waits) through the `finish` (R139). Cancel in the prompt and a lock:
    /// no text. `BiometricInvalidated`: "Touch ID is no longer set up. Unlock with your
    /// password." (the item is gone or refused; Settings → General then offers the enrolment
    /// again: its switch is off). Any other failure: "Touch ID could not unlock p2pass. Use your
    /// password." and the reason on stderr only (R85). After a failure the status is read again.
    /// Public so that a test can give it an error that core does not make on demand.
    pub fn apply_touch_id(&mut self, result: Result<()>) -> Vec<Followup> {
        match result {
            Ok(()) | Err(Error::BiometricCancelled | Error::Locked) => Vec::new(),
            // Nothing stored: a setup that never completed.
            Err(Error::NeedsSetup) => {
                self.ui.page = Page::Onboarding;
                Vec::new()
            }
            Err(Error::BiometricInvalidated) => {
                self.ui.lock_error = Some(TOUCH_ID_RESET.into());
                Vec::new()
            }
            Err(e) => {
                eprintln!("p2pass-desktop: Touch ID did not unlock: {e}");
                self.ui.lock_error = Some(TOUCH_ID_FAILED.into());
                Vec::new()
            }
        }
    }

    /// R145: the app became active (`NSApplicationDidBecomeActiveNotification`). On the lock
    /// screen the status is read again, and its result starts the automatic attempt of this lock
    /// (`show_touch_id_status`).
    pub fn on_app_activated(&mut self) -> Vec<Followup> {
        self.touch_id_activated = true;
        if self.ui.page == Page::Lock {
            vec![Followup::TouchIdStatus]
        } else {
            Vec::new()
        }
    }

    /// A read of the Touch ID status (a keychain query and an `LAContext` check: the blocking
    /// pool, R23); the result applies in its session (R13).
    pub(super) fn read_touch_id(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (core, clock) = {
            let mut c = Self::guard(this);
            c.touch_id_reads_started += 1;
            (c.node.core().clone(), Arc::clone(&c.touch_id_clock))
        };
        // R153: the status goes to the `finish`, which stores it in any session.
        let read = Arc::new(Mutex::new(None));
        let done = Arc::clone(&read);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                *done.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(stamped_status(&core, &clock));
            },
            move |c| {
                c.touch_id_reads += 1;
                let read = read.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some((stamp, status)) = read {
                    c.store_touch_id(stamp, status);
                }
                Vec::new()
            },
            |c, ()| c.maybe_start_touch_id(),
        );
    }

    /// R153: the status that the read or change `stamp` gave becomes the newest, unless a newer
    /// one is stored already. R150: `LockedOut` means that core deleted the item for a lockout:
    /// the re-enrol obligation, whatever the stamp.
    pub(super) fn store_touch_id(&mut self, stamp: u64, status: BiometricStatus) {
        if status == BiometricStatus::LockedOut {
            self.note_reset(stamp);
        }
        if stamp > self.touch_id_stamp {
            self.touch_id_stamp = stamp;
            self.touch_id = Some(status);
        }
    }

    /// R150, R163: the reset obligation, with the newest stamp of what set it.
    pub(super) fn note_reset(&mut self, stamp: u64) {
        self.reset_offer = Some(self.reset_offer.map_or(stamp, |s| s.max(stamp)));
    }

    /// A status that a read gave, as the newest (the lock screen and Settings show it), then the
    /// automatic attempt if it is due (`maybe_start_touch_id`). Public so that a test can give a
    /// status that core's double does not have.
    pub fn show_touch_id_status(&mut self, status: BiometricStatus) -> Vec<Followup> {
        let stamp = self.touch_id_clock.fetch_add(1, Ordering::SeqCst) + 1;
        self.store_touch_id(stamp, status);
        self.maybe_start_touch_id()
    }

    /// R145: on the lock screen, after an activation that no attempt has used and while no
    /// attempt of this lock has started, a newest status of `Enrolled` starts the automatic
    /// attempt; a password unlock or an attempt that runs spends the activation instead.
    fn maybe_start_touch_id(&mut self) -> Vec<Followup> {
        if !(self.touch_id_auto && self.touch_id_activated && self.ui.page == Page::Lock) {
            return Vec::new();
        }
        self.touch_id_activated = false;
        if self.ui.busy
            || self.touch_id_attempt.is_some()
            || self.touch_id != Some(BiometricStatus::Enrolled)
        {
            return Vec::new();
        }
        vec![Followup::TouchIdUnlock]
    }

    /// R145: a lock: the next activation of the app may start the Touch ID attempt once.
    pub(super) fn arm_touch_id(&mut self) {
        self.touch_id_auto = true;
        self.touch_id_activated = false;
    }

    /// R4, R145: the offer to unlock with Touch ID, as a confirmation of the main window ("Use
    /// Touch ID" enrols, "Not Now" closes it); an offer that waits already is not added again.
    pub(super) fn offer_touch_id(&mut self, text: &str) {
        let offered = self.ui.modals.iter().any(|m| {
            matches!(
                m,
                Modal::Confirm {
                    action: ConfirmAction::EnrollTouchId,
                    ..
                }
            )
        });
        if !offered {
            self.push_prompt(Modal::Confirm {
                text: text.into(),
                action: ConfirmAction::EnrollTouchId,
            });
        }
    }

    /// The lock screen's Touch ID button: shown (on the lock screen, the newest status says
    /// `Enrolled`, or an attempt runs) and busy (an attempt runs: the field is disabled too).
    pub fn touch_id_button(&self) -> (bool, bool) {
        let busy = self.touch_id_attempt.is_some();
        let shown = self.ui.page == Page::Lock
            && (busy || self.touch_id == Some(BiometricStatus::Enrolled));
        (shown, shown && busy)
    }

    /// R150, R159: the re-enrol obligation waits for its offer (tests).
    pub fn touch_id_offer_pending(&self) -> bool {
        self.reset_offer.is_some()
    }

    /// The lock-fence stamp of the Touch ID attempt that runs (R152).
    pub fn touch_id_attempt(&self) -> Option<u64> {
        self.touch_id_attempt
    }

    /// The newest Touch ID status a read gave (tests).
    pub fn touch_id_status(&self) -> Option<BiometricStatus> {
        self.touch_id
    }

    /// The status reads and the Touch ID attempts that have ended, in any session (tests settle
    /// on them).
    pub fn touch_id_reads(&self) -> u64 {
        self.touch_id_reads
    }

    /// The status reads started so far (tests: all have ended when this equals `touch_id_reads`).
    pub fn touch_id_reads_started(&self) -> u64 {
        self.touch_id_reads_started
    }

    pub fn touch_id_ends(&self) -> u64 {
        self.touch_id_ends
    }
}

/// R160: the Touch ID status of `core` with its stamp, taken from `clock` in the worker right
/// before the read: statuses are ordered by when they were read, not by when their call was
/// dispatched. One clock for every read (`AppController::touch_id_clock`).
pub(super) fn stamped_status(core: &Core, clock: &AtomicU64) -> (u64, BiometricStatus) {
    let stamp = clock.fetch_add(1, Ordering::SeqCst) + 1;
    (stamp, core.biometric().status())
}
