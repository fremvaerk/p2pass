//! The Settings sheet (Task 9 R94, Task 11), its "General" section, and the auto-lock (spec §7).
//!
//! The sheet has a list of sections: "General" (first; the gear button and the menu's
//! "Settings…" open the sheet on it) and "Devices" (`devices.rs`). It opens only on the main
//! window with no other sheet and no dialog open (R123), and a new session empties it (R50).
//!
//! Auto-lock (R121, R130). There is no cached value: the 15 s tick (`on_idle_tick`), only on the
//! main window while core is unlocked, reads the stored minutes on the blocking pool, and its
//! completion locks through [`AppController::lock`] when `should_lock` holds, core is still
//! unlocked and the session is the same (R13). A read error gives 15, the core default, and a
//! stderr line (R85). Below 60 s of idle time no stored value can lock, so the tick reads nothing
//! then. One read at a time. While locked the tick does nothing (R16): a `lock()` then would
//! cancel an unlock in progress; only an explicit lock (the menu's Lock, ⌘L) or the system sleep
//! does that. The system sleep (`on_system_sleep`, R122, R135) is exactly ⌘L.
//!
//! A missed interval (the menu bar fix rounds, 2026-11-07). The idle time of macOS gives only the
//! time since the newest input, so when checks are held back (App Nap while the window is hidden,
//! a busy main thread), a late check alone cannot tell whether the user was away long enough in
//! between. The controller keeps an observation record of the unlocked interval: (`t0`, `I0`),
//! the monotonic time and the idle time of the previous observation. An unlock seeds it (the time
//! of the unlock, idle 0); it stays over an event lag (R14) and any other new session while the
//! vault stays unlocked; a lock and the quit clear it. A check at `t` with idle `I` judges the
//! larger of `I` and `I0 + (t - t0) - I`: the longest idle stretch that can have ended between the
//! two observations (exact when there was one input in between, an upper bound otherwise), and
//! locks when that reaches the auto-lock time (auto-lock off never locks); then the record is
//! (`t`, `I`), only once the read of the stored minutes has decided: a completion that decides
//! nothing (stale, or a panic) leaves the older record (fail closed), and a show of the window
//! that waits for it does not run with no decision. On-time checks (15 s) with input in between
//! never reach it. The monotonic clock
//! (`Instant`) does not advance while the Mac sleeps, so a sleep adds nothing; the sleep locks by
//! itself (R122). A modal open or save panel (`rfd`) runs its modal loop inside the event handler,
//! so no check runs while it is open: when it closes, the record starts again from that moment
//! (`modal_panel_closed`), as the user was working in it. Known limit: a user who leaves the Mac
//! with such a panel open is not covered (as before this rule), until the panel closes.
//!
//! General (R124, R125). The auto-lock picker offers 1, 5, 15, 30 and 60 minutes and Never (0); a
//! stored value outside that list is one more choice, "{n} minutes", so the picker never shows a
//! value that is not stored. The sheet reads the stored value when it opens (R130). A pick sets
//! the value and reads it back in one call on the blocking pool, one set at a time; a failed set
//! says "Could not save the setting. Try again.", and the picker shows the stored value.
//! "Change master password": the current, the new and the confirmed password. An empty new
//! password, a confirmation that differs and an empty current password are refused here, with the
//! texts of the lock and onboarding screens, before core is called. Otherwise
//! `core.change_password` runs on the blocking pool (two Argon2id runs) with the section busy: its
//! fields, its button and the sheet's close are disabled (R58). The result applies only to the
//! change that started it (R53, its number) and in the same session (R13); a panic frees the
//! section (R59). After a success the window empties the three fields, the section says "The
//! master password was changed.", and `after_password_change` runs once. The passwords come as
//! `Zeroizing<String>` (the bridge copies them out of the Slint strings) and are held only for the
//! call: no `UiState` field, no log and no `Debug` output has them.
//!
//! Touch ID (Task 12, R146). The switch "Unlock with Touch ID" shows the newest status (read when
//! the sheet opens): `Unavailable` disables it, with "Touch ID is not available on this Mac.". On
//! enrols (`BiometricApi::enroll`, which needs the unlocked state), off disables; one change at a
//! time (in any session) on the blocking pool, which reads the status back in the same call; its
//! result applies in its session (R13) and to the newest change (R53). A failure says "Could not
//! change Touch ID. Try again." (the reason on stderr only, R85), and the switch shows the status
//! read back. The offer of the main window (after the setup, after a change of the master
//! password: R4, R145) enrols through the same call. After a committed change of the master
//! password (core deleted the Touch ID item), the change's own call reads the status back, and
//! `after_password_change` offers Touch ID again unless the newest status is `Unavailable` (R4).
//! R153, R160: every status read (a read of its own, or the read-back of a change) takes its stamp
//! in the worker right before it reads, and its `finish` (in any session) keeps the newest status;
//! the failure text stays session state.
//!
//! General also has the switch "Keep running in the menu bar when the window closes": its cache,
//! its start read and its set are in `window.rs`; only its failure text is sheet state here.

use std::sync::{Arc, Mutex, PoisonError};

use zeroize::Zeroizing;

use super::devices::{DeviceRowVm, VaultMembers};
use super::lock::{REENROL_OFFER, SETUP_EMPTY, SETUP_MISMATCH, WRONG_PASSWORD, stamped_status};
use super::{AppController, Followup, IdleWaiter, Page};
use crate::core_api::{BiometricStatus, Error, LockState, Result, Transport};
use crate::runtime::RtHandle;

/// The core's default auto-lock, in minutes; also the value after a read error (R121).
pub const AUTO_LOCK_DEFAULT: u32 = 15;
/// The minutes of the auto-lock picker, in order; 0 is Never.
const AUTO_LOCK_CHOICES: [u32; 5] = [1, 5, 15, 30, 60];

const GENERAL: &str = "General";
const DEVICES: &str = "Devices";
const NEVER: &str = "Never";
const SAVE_FAILED: &str = "Could not save the setting. Try again.";
const CHANGE_FAILED: &str = "Could not change the master password. Try again.";
const CHANGED: &str = "The master password was changed.";
const TOUCH_ID_UNAVAILABLE: &str = "Touch ID is not available on this Mac.";
/// R146: also the toast when the offer's enrolment fails with no sheet open.
pub(super) const TOUCH_ID_CHANGE_FAILED: &str = "Could not change Touch ID. Try again.";

/// True when `idle_secs` of no input reach the auto-lock of `minutes`; 0 minutes is Never.
pub fn should_lock(idle_secs: u64, minutes: u32) -> bool {
    minutes != 0 && idle_secs >= u64::from(minutes) * 60
}

/// A section of the Settings sheet, in the order of its list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SettingsSection {
    General,
    Devices,
}

impl SettingsSection {
    const ALL: [SettingsSection; 2] = [SettingsSection::General, SettingsSection::Devices];

    fn label(self) -> &'static str {
        match self {
            SettingsSection::General => GENERAL,
            SettingsSection::Devices => DEVICES,
        }
    }
}

/// The open Settings sheet (R94, Task 11).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SettingsSheet {
    pub section: SettingsSection,
    /// Devices: the member lists of the last read; `None` until the first ends.
    pub devices: Option<Vec<VaultMembers>>,
    /// Devices: the last read failed.
    pub error: Option<&'static str>,
    /// Devices: the number of the newest read (`AppController::devices_token`).
    pub read: u64,
    /// General (Task 11).
    pub general: GeneralState,
}

/// The state of Settings → General. It holds no password.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct GeneralState {
    /// The stored auto-lock minutes as the last read gave them (R130: read when the sheet opens
    /// and after a set); `None` until the first read ends.
    pub stored: Option<u32>,
    /// The number of the newest read of `stored` (`AppController::auto_lock_reads`): an older one
    /// that ends later is dropped.
    pub read: u64,
    /// The last set of the auto-lock failed (R124).
    pub save_failed: bool,
    pub password: PasswordState,
    /// R146: the last change of Touch ID failed.
    pub touch_id_failed: bool,
    /// The last set of "Keep running in the menu bar when the window closes" failed (`window.rs`).
    pub keep_running_failed: bool,
}

/// "Change master password" (R125).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct PasswordState {
    /// A change runs: the fields, the button and the sheet's close are disabled.
    pub busy: bool,
    /// The number of the last change started (`AppController::password_serial`): its result
    /// applies only while this is still the number (R53).
    pub serial: u64,
    /// The message under one field.
    pub problem: Option<PasswordProblem>,
    /// The last change failed for another reason (or ended with no result, R59).
    pub failed: bool,
    /// The last change succeeded.
    pub changed: bool,
    /// The successes in this sheet: the window empties its three fields when it changes.
    pub cleared: u64,
}

/// What the message under a field of "Change master password" says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PasswordProblem {
    /// Under the current password: "Wrong password".
    WrongPassword,
    /// Under the new password: "Enter a master password.".
    EmptyNew,
    /// Under the confirmation: "The passwords do not match.".
    Mismatch,
}

/// One choice of the auto-lock picker.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AutoLockChoice {
    /// 0 is Never.
    pub minutes: u32,
    pub label: String,
}

/// Settings → General as the window shows it.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct GeneralVm {
    pub choices: Vec<AutoLockChoice>,
    /// The stored value among `choices`; `None` before the first read of the session.
    pub chosen: Option<usize>,
    /// A set runs: the picker is disabled.
    pub saving: bool,
    pub save_error: String,
    pub current_error: String,
    pub new_error: String,
    pub confirm_error: String,
    pub busy: bool,
    /// "The master password was changed." after a success; else empty.
    pub done: String,
    /// "Could not change the master password. Try again." after a failure; else empty.
    pub failure: String,
    /// `PasswordState::cleared`.
    pub cleared: u64,
    /// R146: the switch "Unlock with Touch ID": on (`Enrolled`), usable (a status that can
    /// change, no change running), the line under it ("Touch ID is not available on this Mac."
    /// for `Unavailable`; else empty), and the failure ("Could not change Touch ID. Try again.";
    /// else empty).
    pub touch_id_on: bool,
    pub touch_id_enabled: bool,
    pub touch_id_line: String,
    pub touch_id_error: String,
    /// The switch "Keep running in the menu bar when the window closes" (`window.rs`): on (the
    /// cached value), usable (the start read has ended and no set runs), and the failure ("Could
    /// not save the setting. Try again."; else empty).
    pub keep_running_on: bool,
    pub keep_running_enabled: bool,
    pub keep_running_error: String,
}

/// The Settings sheet as the window shows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SettingsVm {
    pub sections: Vec<String>,
    /// The shown section, an index into `sections`, and which one it is.
    pub section: usize,
    pub shown: SettingsSection,
    /// Devices: the rows.
    pub rows: Vec<DeviceRowVm>,
    /// Devices: while loading, with no vault, or after a failed read; else empty.
    pub message: String,
    pub general: GeneralVm,
}

/// The stored auto-lock minutes, or 15 (the core default) with a stderr line when they do not read
/// (R121, R85).
fn stored_or_default(result: Result<u32>) -> u32 {
    result.unwrap_or_else(|e| {
        eprintln!(
            "p2pass-desktop: could not read the auto-lock setting ({e}); {AUTO_LOCK_DEFAULT} \
             minutes apply"
        );
        AUTO_LOCK_DEFAULT
    })
}

/// The picker's choices for the stored value `stored`, and the index of `stored` among them.
fn auto_lock_choices(stored: Option<u32>) -> (Vec<AutoLockChoice>, Option<usize>) {
    let mut minutes = AUTO_LOCK_CHOICES.to_vec();
    if let Some(m) = stored.filter(|m| *m != 0 && !minutes.contains(m)) {
        minutes.push(m);
        minutes.sort_unstable();
    }
    let mut choices: Vec<AutoLockChoice> = minutes
        .into_iter()
        .map(|minutes| AutoLockChoice {
            minutes,
            label: if minutes == 1 {
                "1 minute".into()
            } else {
                format!("{minutes} minutes")
            },
        })
        .collect();
    choices.push(AutoLockChoice {
        minutes: 0,
        label: NEVER.into(),
    });
    let chosen = stored.and_then(|m| choices.iter().position(|c| c.minutes == m));
    (choices, chosen)
}

impl<T: Transport> AppController<T> {
    // ------------------------------------------------------------------------ the sheet

    /// The gear button and the menu's "Settings…": the sheet on "General", and the read of the
    /// devices. Only on the main window with no sheet and no dialog open (R123); else nothing.
    pub fn open_settings(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        {
            let mut c = Self::guard(this);
            if c.ui.page != Page::Main || c.covered() {
                return;
            }
            c.ui.settings = Some(SettingsSheet {
                section: SettingsSection::General,
                devices: None,
                error: None,
                read: 0,
                general: GeneralState::default(),
            });
        }
        Self::load_devices(this, rt);
        Self::read_auto_lock(this, rt);
        // R146: the switch shows the status of now.
        Self::read_touch_id(this, rt);
    }

    /// A sheet or a dialog of the main window is open (the "About sync" sheet is the window's
    /// own: the window does not ask while it shows).
    fn covered(&self) -> bool {
        let ui = &self.ui;
        ui.settings.is_some()
            || ui.create_vault.is_some()
            || ui.folder_sheet.is_some()
            || ui.move_sheet.is_some()
            || ui.invite.is_some()
            || ui.join.is_some()
            || !ui.modals.is_empty()
            || !ui.notices.is_empty()
    }

    /// Done, or Escape. Refused while the master password changes (R58).
    pub fn close_settings(&mut self) {
        if self
            .ui
            .settings
            .as_ref()
            .is_some_and(|s| s.general.password.busy)
        {
            return;
        }
        self.ui.settings = None;
    }

    /// A click (or Return) on a section of the list: `index` into `SettingsVm::sections`.
    pub fn select_settings_section(&mut self, index: usize) {
        if let (Some(sheet), Some(section)) =
            (self.ui.settings.as_mut(), SettingsSection::ALL.get(index))
        {
            sheet.section = *section;
        }
    }

    /// The Settings sheet as the window shows it.
    pub fn settings_vm(&self) -> Option<SettingsVm> {
        let sheet = self.ui.settings.as_ref()?;
        let (rows, message) = Self::devices_vm(sheet);
        let section = SettingsSection::ALL
            .iter()
            .position(|s| *s == sheet.section)
            .unwrap_or(0);
        Some(SettingsVm {
            sections: SettingsSection::ALL
                .iter()
                .map(|s| s.label().to_owned())
                .collect(),
            section,
            shown: sheet.section,
            rows,
            message: message.into(),
            general: self.general_vm(&sheet.general),
        })
    }

    fn general_vm(&self, general: &GeneralState) -> GeneralVm {
        let (choices, chosen) = auto_lock_choices(general.stored);
        let (keep_running_on, keep_running_enabled) = self.keep_running_switch();
        let pw = &general.password;
        let problem = |p: PasswordProblem, text: &str| {
            if pw.problem == Some(p) { text } else { "" }.to_owned()
        };
        GeneralVm {
            choices,
            chosen,
            saving: self.auto_lock_saving || general.stored.is_none(),
            save_error: if general.save_failed { SAVE_FAILED } else { "" }.into(),
            current_error: problem(PasswordProblem::WrongPassword, WRONG_PASSWORD),
            new_error: problem(PasswordProblem::EmptyNew, SETUP_EMPTY),
            confirm_error: problem(PasswordProblem::Mismatch, SETUP_MISMATCH),
            busy: pw.busy,
            done: if pw.changed { CHANGED } else { "" }.into(),
            failure: if pw.failed { CHANGE_FAILED } else { "" }.into(),
            cleared: pw.cleared,
            touch_id_on: self.touch_id == Some(BiometricStatus::Enrolled),
            touch_id_enabled: matches!(
                self.touch_id,
                Some(BiometricStatus::NotEnrolled | BiometricStatus::Enrolled)
            ) && !self.touch_id_setting,
            touch_id_line: if matches!(
                self.touch_id,
                Some(BiometricStatus::Unavailable | BiometricStatus::LockedOut)
            ) {
                TOUCH_ID_UNAVAILABLE
            } else {
                ""
            }
            .into(),
            touch_id_error: if general.touch_id_failed {
                TOUCH_ID_CHANGE_FAILED
            } else {
                ""
            }
            .into(),
            keep_running_on,
            keep_running_enabled,
            keep_running_error: if general.keep_running_failed {
                SAVE_FAILED
            } else {
                ""
            }
            .into(),
        }
    }

    // -------------------------------------------------------------------------- auto-lock

    /// The 15 s tick (R121, R130): `idle_secs` since the last input of the user (macOS). The idle
    /// check of the timer; [`AppController::check_idle_then`] runs the same check before an
    /// explicit show of the window.
    pub fn on_idle_tick(this: &Arc<Mutex<Self>>, rt: &RtHandle, idle_secs: u64) {
        Self::idle_check(this, rt, idle_secs, None);
    }

    /// The idle check before an explicit show of the window (the menu bar icon, "Open main window",
    /// "Unlock", a start of p2pass or another activation while the close button has the window
    /// hidden): the check of the timer, and `then` on the UI thread when it has ended. At once
    /// when it needs no read; else after the read's completion has locked (or not), so a due lock
    /// comes before the window shows vault content. `then` runs as a followup, with no guard held.
    pub fn check_idle_then(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        idle_secs: u64,
        then: IdleWaiter,
    ) {
        Self::idle_check(this, rt, idle_secs, Some(then));
    }

    /// The idle check (R121, R130, and the missed interval of the module doc). Only on the main
    /// window while core is unlocked. With the observation record (`t0`, `I0`) and this check at
    /// `t` with idle `I`, the longest idle stretch to judge is the larger of `I` and
    /// `I0 + (t - t0) - I`. Below 60 s of it (no setting locks sooner) the record becomes (`t`,
    /// `I`) at once. Else it reads the stored minutes on the blocking pool, one read at a time, and
    /// leaves the record as it is: the read's `apply` decides (it locks through `lock()` when
    /// `should_lock` holds, the page is still the main window and core is still unlocked) and only
    /// then makes (`t`, `I`) the record (while one runs, and unless a newer one replaced it: a
    /// modal panel). A completion whose `apply` is skipped (stale: a new session, an event lag, came
    /// while it ran; or a panic) decides nothing and leaves the older record, so the next check
    /// still finds the missed interval (fail closed).
    ///
    /// A check that finds a read running records nothing (the next one measures from the older
    /// record: still an upper bound), and its `then` joins that read: it uses that read's decision
    /// (the read started a few milliseconds earlier, from the same record). The shows that wait run
    /// only after a decision ([`AppController::release_idle_waiters`]).
    fn idle_check(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        idle_secs: u64,
        mut then: Option<IdleWaiter>,
    ) {
        let read = {
            let mut c = Self::guard(this);
            let unlocked = c.node.core().lock_state() == LockState::Unlocked;
            if !unlocked {
                c.idle_record = None;
            }
            if c.idle_read {
                c.idle_waiters.extend(then.take());
                None
            } else if c.ui.page != Page::Main || !unlocked {
                None
            } else {
                let now = c.monotonic_now();
                let missed_secs = c.idle_record.map_or(0, |(then_at, then_idle)| {
                    (then_idle + now.saturating_duration_since(then_at).as_secs())
                        .saturating_sub(idle_secs)
                });
                let longest_secs = idle_secs.max(missed_secs);
                if longest_secs < 60 {
                    c.idle_record = Some((now, idle_secs));
                    None
                } else {
                    c.idle_read = true;
                    c.idle_reads += 1;
                    c.idle_decided = false;
                    c.idle_pending = Some((c.epoch, now, idle_secs));
                    c.idle_waiters.extend(then.take());
                    Some((c.node.core().clone(), now, longest_secs))
                }
            }
        };
        let Some((core, now, longest_secs)) = read else {
            if let Some(then) = then {
                then();
            }
            return;
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.settings().auto_lock_minutes(),
            |c| {
                c.idle_read = false;
                c.idle_reads_ended += 1;
                // R137, R140: nothing that shows changed; a stale tick (its `apply` skipped)
                // renders nothing either.
                c.no_render = true;
                // The shows that wait for this check: after `apply` (its decision), as followups.
                if c.idle_waiters.is_empty() {
                    Vec::new()
                } else {
                    vec![Followup::IdleWaiters]
                }
            },
            move |c, result| {
                let minutes = stored_or_default(result);
                c.idle_decided = true;
                // R137: only a tick that locked renders.
                if c.lock_when_unlocked(|| should_lock(longest_secs, minutes)) {
                    c.no_render = false;
                }
                // The decision ran: this observation becomes the record (a lock cleared it).
                if c.idle_record.is_some_and(|(then_at, _)| then_at <= now) {
                    c.idle_record = Some((now, idle_secs));
                }
                Vec::new()
            },
        );
    }

    /// `Followup::IdleWaiters`, after the completion of an idle read (`apply` has run or was
    /// skipped). After a decision the shows run (a due lock has run first). After a stale
    /// completion (a new session while the read ran) the idle check runs again for them, under the
    /// current session: a new decision comes first. Its idle time is the stale check's, plus the
    /// time since it (no input assumed: a few milliseconds). After a panic of the read (the same
    /// session, no decision) they are dropped, with a stderr line: the window does not show, and a
    /// new click asks again (fail closed, and no loop of reads that panic).
    pub(super) fn release_idle_waiters(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        enum Next {
            Show,
            CheckAgain(u64),
            Drop,
        }
        let (waiters, next) = {
            let mut c = Self::guard(this);
            let waiters = std::mem::take(&mut c.idle_waiters);
            let pending = c.idle_pending.take();
            let next = match pending {
                _ if c.idle_decided => Next::Show,
                Some((epoch, at, idle_secs)) if epoch != c.epoch => {
                    let since = c.monotonic_now().saturating_duration_since(at).as_secs();
                    Next::CheckAgain(idle_secs + since)
                }
                _ => Next::Drop,
            };
            (waiters, next)
        };
        match next {
            Next::Show => waiters.into_iter().for_each(|show| show()),
            Next::CheckAgain(idle_secs) => {
                for show in waiters {
                    Self::idle_check(this, rt, idle_secs, Some(show));
                }
            }
            Next::Drop => eprintln!(
                "p2pass-desktop: the idle check before a show of the window ended with no \
                 decision; the window does not show"
            ),
        }
    }

    /// A modal panel (the open and save panels of a Secret's files, `rfd`) has closed, with
    /// `idle_secs` of idle time now. The panel's modal loop runs inside the event handler, so no
    /// check ran while it was open; the user was working in it, so its time is not a missed
    /// interval: the record starts again here (only while there is one: unlocked).
    pub fn modal_panel_closed(&mut self, idle_secs: u64) {
        if self.idle_record.is_some() {
            self.idle_record = Some((self.monotonic_now(), idle_secs));
        }
    }

    /// The observation record of the idle check starts: at an unlock (page Main), with the time of
    /// the unlock and no idle time. A record that runs (an event lag while unlocked) stays.
    pub(super) fn seed_idle_record(&mut self) {
        if self.idle_record.is_none() {
            self.idle_record = Some((self.monotonic_now(), 0));
        }
    }

    /// The vault locks (or the app quits): no record until the next unlock.
    pub(super) fn clear_idle_record(&mut self) {
        self.idle_record = None;
    }

    /// The reads of the idle tick started so far (tests).
    pub fn idle_reads(&self) -> u64 {
        self.idle_reads
    }

    /// The reads of the idle tick that have ended, in any session (tests settle on them).
    pub fn idle_reads_ended(&self) -> u64 {
        self.idle_reads_ended
    }

    /// The Mac goes to sleep (R122, R135; spec §7: auto-lock on system sleep): exactly ⌘L,
    /// `lock()`, in every state; R28 decides. Core unlocked: the lock path at once (any page).
    /// A setup in flight: the lock is kept for the setup's end. Core locked: the lock path too
    /// (a new session), whose `core.lock()` cancels every unlock attempt that has already read
    /// core's lock count; an attempt that reads it later and succeeds meets the lock fence in
    /// `enter_main` (it started before the sleep's lock, R139). Needs setup, nothing in flight:
    /// nothing.
    pub fn on_system_sleep(&mut self) {
        self.lock();
    }

    /// The idle lock's guard (R16, R121): never a `lock()` while core is not unlocked (it would
    /// cancel an unlock in progress), and none off the main window.
    fn lock_when_unlocked(&mut self, due: impl FnOnce() -> bool) -> bool {
        if self.ui.page != Page::Main
            || self.node.core().lock_state() != LockState::Unlocked
            || !due()
        {
            return false;
        }
        self.lock();
        true
    }

    /// A set of the auto-lock runs.
    pub fn auto_lock_saving(&self) -> bool {
        self.auto_lock_saving
    }

    /// The picker's read of the stored minutes (R130), when the sheet opens: on the blocking
    /// pool; the newest read applies.
    fn read_auto_lock(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let (core, token) = {
            let mut c = Self::guard(this);
            c.auto_lock_reads += 1;
            let token = c.auto_lock_reads;
            let Some(sheet) = c.ui.settings.as_mut() else {
                return;
            };
            sheet.general.read = token;
            (c.node.core().clone(), token)
        };
        Self::dispatch_blocking(
            this,
            rt,
            move || core.settings().auto_lock_minutes(),
            move |c, result| {
                c.show_stored_auto_lock(token, result);
                Vec::new()
            },
        );
    }

    /// The stored minutes of read `token` into the picker, if it is still the newest read.
    fn show_stored_auto_lock(&mut self, token: u64, result: Result<u32>) {
        let minutes = stored_or_default(result);
        if let Some(sheet) = self
            .ui
            .settings
            .as_mut()
            .filter(|s| s.general.read == token)
        {
            sheet.general.stored = Some(minutes);
        }
    }

    /// A pick of the auto-lock picker (R124): `minutes` (0 is Never) into the store and read
    /// back, in one call on the blocking pool, one set at a time (also across sessions). A
    /// failure says so; the picker shows the value read back, which is the stored one.
    pub fn set_auto_lock(this: &Arc<Mutex<Self>>, rt: &RtHandle, minutes: u32) {
        let (core, token) = {
            let mut guard = Self::guard(this);
            let c = &mut *guard;
            if c.auto_lock_saving {
                return;
            }
            let Some(general) = c.ui.settings.as_mut().map(|s| &mut s.general) else {
                return;
            };
            general.save_failed = false;
            match general.stored {
                // Before the first read nothing is shown to pick from; the same value is a no-op.
                None => return,
                Some(stored) if stored == minutes => return,
                Some(_) => {}
            }
            c.auto_lock_reads += 1;
            general.read = c.auto_lock_reads;
            c.auto_lock_saving = true;
            (c.node.core().clone(), c.auto_lock_reads)
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let settings = core.settings();
                (
                    settings.set_auto_lock_minutes(minutes),
                    settings.auto_lock_minutes(),
                )
            },
            |c| {
                c.auto_lock_saving = false;
                Vec::new()
            },
            move |c, (set, stored)| {
                if let Err(e) = set {
                    eprintln!("p2pass-desktop: could not save the auto-lock setting: {e}");
                    if let Some(sheet) = c.ui.settings.as_mut() {
                        sheet.general.save_failed = true;
                    }
                }
                c.show_stored_auto_lock(token, stored);
                Vec::new()
            },
        );
    }

    // -------------------------------------------------------------- change master password

    /// "Change password" (§7, R125): `old`, `new` and its confirmation, from the three fields.
    pub fn change_password(
        this: &Arc<Mutex<Self>>,
        rt: &RtHandle,
        old: Zeroizing<String>,
        new: Zeroizing<String>,
        confirm: Zeroizing<String>,
    ) {
        let (core, serial, clock) = {
            let mut guard = Self::guard(this);
            let c = &mut *guard;
            let Some(pw) = c.ui.settings.as_mut().map(|s| &mut s.general.password) else {
                return;
            };
            if pw.busy {
                return;
            }
            pw.problem = None;
            pw.failed = false;
            pw.changed = false;
            // A stored master password is never empty (setup refuses one): an empty current one
            // is wrong without an Argon2id run.
            pw.problem = if new.is_empty() {
                Some(PasswordProblem::EmptyNew)
            } else if *new != *confirm {
                Some(PasswordProblem::Mismatch)
            } else if old.is_empty() {
                Some(PasswordProblem::WrongPassword)
            } else {
                None
            };
            if pw.problem.is_some() {
                return;
            }
            c.password_serial += 1;
            pw.busy = true;
            pw.serial = c.password_serial;
            (
                c.node.core().clone(),
                c.password_serial,
                Arc::clone(&c.touch_id_clock),
            )
        };
        drop(confirm);
        // R132: core committed the change (it returns `Ok` also when a lock comes after the
        // commit), with the Touch ID status read right after it in the same call (R4: core has
        // deleted the item). Read by the completion's `finish`, which runs in any session.
        let committed = Arc::new(Mutex::new(None));
        let done = Arc::clone(&committed);
        Self::dispatch_blocking_finally(
            this,
            rt,
            // `old` and `new` are wiped when the call ends.
            move || {
                let result = core.change_password(&old, &new);
                if result.is_ok() {
                    *done.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(stamped_status(&core, &clock));
                }
                result
            },
            move |c| {
                let status = committed
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some((status_stamp, status)) = status {
                    // R153, R160: the status read back, kept when it is the newest.
                    c.store_touch_id(status_stamp, status);
                    c.reenrol_pending = true;
                    // R136: in an unlocked session on the main window (this change's own, or one
                    // that an unlock opened before this completion came), the hook runs now.
                    if c.ui.page == Page::Main && c.node.core().lock_state() == LockState::Unlocked
                    {
                        c.reenrol_pending = false;
                        let newest = c.touch_id.unwrap_or(BiometricStatus::Unavailable);
                        c.after_password_change(newest);
                    }
                }
                c.password_change_ended(serial)
            },
            move |c, result| c.apply_password_change(serial, result),
        );
    }

    /// The end of change number `serial`, in every completion (R59): it runs before the result
    /// applies. The section is free again and says that the change failed, which the result then
    /// replaces; so a change that ends with no result (a panic) says so. Public so that a test
    /// can end a change with no result: core has no panic to inject.
    pub fn password_change_ended(&mut self, serial: u64) -> Vec<Followup> {
        if let Some(pw) = self.password_state(serial).filter(|pw| pw.busy) {
            pw.busy = false;
            pw.failed = true;
        }
        Vec::new()
    }

    /// The result of change number `serial` (R125), in its session only. Public so that a test
    /// can give it an error that core cannot make on demand.
    pub fn apply_password_change(&mut self, serial: u64, result: Result<()>) -> Vec<Followup> {
        let Some(pw) = self.password_state(serial) else {
            return Vec::new();
        };
        pw.busy = false;
        pw.failed = false;
        match result {
            // The hook ran in the completion's `finish`, which saw core's `Ok` (R132, R136).
            Ok(()) => {
                pw.changed = true;
                pw.cleared += 1;
            }
            Err(Error::WrongPassword) => pw.problem = Some(PasswordProblem::WrongPassword),
            // A lock in this session: no text.
            Err(Error::Locked) => {}
            Err(e) => {
                eprintln!("p2pass-desktop: could not change the master password: {e}");
                pw.failed = true;
            }
        }
        Vec::new()
    }

    /// The section's change state, while it belongs to change number `serial`.
    fn password_state(&mut self, serial: u64) -> Option<&mut PasswordState> {
        self.ui
            .settings
            .as_mut()
            .map(|s| &mut s.general.password)
            .filter(|pw| pw.serial == serial)
    }

    /// The one hook after a successful change of the master password (§7 step 4, R4): `status`
    /// is the newest Touch ID status (R153: the change's own read-back, or a newer read; core
    /// deleted the item). Unless Touch ID is `Unavailable` (or `LockedOut`), the main window
    /// offers it again (a confirmation in front of the Settings sheet: "Use Touch ID" enrols). It
    /// counts its calls (tests) and stores no status. It runs once per committed change (R132,
    /// R136): in the change's completion when that finds an unlocked session on the main window
    /// (its own, or one that an unlock opened first), else at the next page Main after an unlock
    /// (`reenrol_pending`). Public so that a test can give each status.
    pub fn after_password_change(&mut self, status: BiometricStatus) {
        self.password_changes += 1;
        if !matches!(
            status,
            BiometricStatus::Unavailable | BiometricStatus::LockedOut
        ) {
            self.offer_touch_id(REENROL_OFFER);
            // R162: one offer shown spends both obligations; a decline brings no second offer.
            self.reset_offer = None;
        }
    }

    /// R132: a change that core committed waits for its `after_password_change` (a lock dropped
    /// its result).
    pub fn reenrol_pending(&self) -> bool {
        self.reenrol_pending
    }

    // ------------------------------------------------------------------------------ Touch ID

    /// The switch "Unlock with Touch ID" (R146), and "Use Touch ID" of the offer (`on`): on
    /// enrols, off disables, on the blocking pool with the status read back in the same call.
    /// Only on the main window (core decides: `enroll` needs the unlocked state) and one change at
    /// a time; the switch is disabled while it runs. A failure says so in Settings → General when
    /// the sheet is open, else in the toast; the reason goes to stderr only (R85).
    pub fn set_touch_id(this: &Arc<Mutex<Self>>, rt: &RtHandle, on: bool) {
        let (core, serial, clock) = {
            let mut guard = Self::guard(this);
            let c = &mut *guard;
            if c.touch_id_setting || c.ui.page != Page::Main {
                return;
            }
            c.touch_id_setting = true;
            c.touch_id_serial += 1;
            if let Some(sheet) = c.ui.settings.as_mut() {
                sheet.general.touch_id_failed = false;
            }
            (
                c.node.core().clone(),
                c.touch_id_serial,
                Arc::clone(&c.touch_id_clock),
            )
        };
        // R153, R160: the status read back goes to the `finish`, which keeps it in any session;
        // R159: so does a successful enrolment, which spends the re-enrol obligation.
        let read_back = Arc::new(Mutex::new(None));
        let done = Arc::clone(&read_back);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let touch_id = core.biometric();
                let result = if on {
                    touch_id.enroll()
                } else {
                    touch_id.disable()
                };
                let enrolled = on && result.is_ok();
                *done.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((enrolled, stamped_status(&core, &clock)));
                result
            },
            // R59: the switch is free again in every completion, a stale or a panicked one too.
            move |c| {
                let read = read_back
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                c.touch_id_change_ended(
                    read.map(|(enrolled, (stamp, status))| (enrolled, stamp, status)),
                )
            },
            move |c, result| {
                if let Err(e) = result
                    && c.touch_id_serial == serial
                {
                    eprintln!("p2pass-desktop: could not change Touch ID: {e}");
                    match c.ui.settings.as_mut() {
                        Some(sheet) => sheet.general.touch_id_failed = true,
                        None => c.ui.toast = Some(TOUCH_ID_CHANGE_FAILED.into()),
                    }
                }
                Vec::new()
            },
        );
    }

    /// The `finish` of a change of Touch ID (R59, R153, R159, R163): it runs in every completion,
    /// a stale or a panicked one too (`read` is `None` then): the switch is free again; the status
    /// read back (`read`: the enrolment succeeded, the stamp of the read-back and its status) is
    /// kept when it is the newest; a successful enrolment spends the reset obligation only when
    /// its read-back is newer than what set the obligation and says `Enrolled` (a lockout read
    /// after it, or its own `LockedOut` read-back, keeps it). Public so that a test can end a
    /// change with a status that core does not make on demand.
    pub fn touch_id_change_ended(
        &mut self,
        read: Option<(bool, u64, BiometricStatus)>,
    ) -> Vec<Followup> {
        self.touch_id_setting = false;
        if let Some((enrolled, stamp, status)) = read {
            self.store_touch_id(stamp, status);
            if enrolled
                && status == BiometricStatus::Enrolled
                && self.reset_offer.is_some_and(|set| set < stamp)
            {
                self.reset_offer = None;
            }
        }
        Vec::new()
    }

    /// A change of Touch ID runs (R146).
    pub fn touch_id_setting(&self) -> bool {
        self.touch_id_setting
    }

    /// The calls of `after_password_change` so far.
    pub fn password_changes(&self) -> u64 {
        self.password_changes
    }
}
