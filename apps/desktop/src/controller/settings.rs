//! The Settings sheet (Task 9 R94, Task 11), its "General" section, and the auto-lock (spec §7).
//!
//! The sheet has a list of sections: "General" (first; the gear button and the menu's
//! "Settings…" open the sheet on it) and "Devices" (`devices.rs`). It opens only on the main
//! window with no other sheet and no dialog open (R123), and a new session empties it (R50).
//!
//! Auto-lock (R121, R122). The minutes are cached here: read once after each `Unlocked` (and when
//! the main window comes back after an event lag, `page_followups`) on the blocking pool, and
//! updated by a successful set. A read error gives 15, the core default, and a stderr line (R85).
//! The 15 s idle tick (`on_idle_tick`) and the system sleep (`on_system_sleep`) make no core call:
//! they lock through [`AppController::lock`] only on the main window and only while core is
//! unlocked. While locked they do nothing (R16): a `lock()` then would cancel an unlock in
//! progress; only an explicit lock (the menu's Lock, ⌘L) does that.
//!
//! General (R124, R125). The auto-lock picker offers 1, 5, 15, 30 and 60 minutes and Never (0); a
//! stored value outside that list is one more choice, "{n} minutes", so the picker never shows a
//! value that is not stored. A pick sets the value on the blocking pool, one set at a time; a
//! failed set says "Could not save the setting. Try again.", and the picker shows the stored value.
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

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use super::devices::{DeviceRowVm, VaultMembers};
use super::lock::{SETUP_EMPTY, SETUP_MISMATCH, WRONG_PASSWORD};
use super::{AppController, Followup, Page};
use crate::core_api::{Error, LockState, Result, Transport};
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
    /// The last set of the auto-lock failed (R124).
    pub save_failed: bool,
    pub password: PasswordState,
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
        let (choices, chosen) = auto_lock_choices(self.auto_lock);
        let pw = &general.password;
        let problem = |p: PasswordProblem, text: &str| {
            if pw.problem == Some(p) { text } else { "" }.to_owned()
        };
        GeneralVm {
            choices,
            chosen,
            saving: self.auto_lock_saving || self.auto_lock.is_none(),
            save_error: if general.save_failed { SAVE_FAILED } else { "" }.into(),
            current_error: problem(PasswordProblem::WrongPassword, WRONG_PASSWORD),
            new_error: problem(PasswordProblem::EmptyNew, SETUP_EMPTY),
            confirm_error: problem(PasswordProblem::Mismatch, SETUP_MISMATCH),
            busy: pw.busy,
            done: if pw.changed { CHANGED } else { "" }.into(),
            failure: if pw.failed { CHANGE_FAILED } else { "" }.into(),
            cleared: pw.cleared,
        }
    }

    // -------------------------------------------------------------------------- auto-lock

    /// The 15 s tick (R121): `idle_secs` since the last input of the user (macOS). It locks when
    /// the cached auto-lock is reached, only on the main window and only while core is unlocked;
    /// it makes no core call besides `lock_state()`. True when it locked.
    pub fn on_idle_tick(&mut self, idle_secs: u64) -> bool {
        let minutes = self.auto_lock.unwrap_or(AUTO_LOCK_DEFAULT);
        self.lock_when_unlocked(|| should_lock(idle_secs, minutes))
    }

    /// The Mac goes to sleep (R122): a lock, with the guard of the idle tick. True when it locked.
    pub fn on_system_sleep(&mut self) -> bool {
        self.lock_when_unlocked(|| true)
    }

    /// R16: never a `lock()` while core is not unlocked (it would cancel an unlock in progress),
    /// and none off the main window.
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

    /// The cached auto-lock minutes: `None` before the first read (the idle tick uses 15 then).
    pub fn auto_lock(&self) -> Option<u32> {
        self.auto_lock
    }

    /// The reads of the auto-lock that have ended, in any session (tests settle on them).
    pub fn auto_lock_reads(&self) -> u64 {
        self.auto_lock_reads
    }

    /// A set of the auto-lock runs.
    pub fn auto_lock_saving(&self) -> bool {
        self.auto_lock_saving
    }

    /// `Followup::AutoLock`: the stored minutes into the cache, on the blocking pool.
    pub(super) fn load_auto_lock(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let core = Self::guard(this).node.core().clone();
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.settings().auto_lock_minutes(),
            |c| {
                c.auto_lock_reads += 1;
                Vec::new()
            },
            |c, result| {
                c.auto_lock = Some(result.unwrap_or_else(|e| {
                    eprintln!(
                        "p2pass-desktop: could not read the auto-lock setting ({e}); \
                         {AUTO_LOCK_DEFAULT} minutes apply"
                    );
                    AUTO_LOCK_DEFAULT
                }));
                Vec::new()
            },
        );
    }

    /// A pick of the auto-lock picker (R124): `minutes` (0 is Never) into the store, on the
    /// blocking pool, one set at a time. The cache follows a success; a failure says so, and the
    /// picker keeps the stored value.
    pub fn set_auto_lock(this: &Arc<Mutex<Self>>, rt: &RtHandle, minutes: u32) {
        let core = {
            let mut c = Self::guard(this);
            if c.auto_lock_saving || c.auto_lock.is_none() {
                return;
            }
            let unchanged = c.auto_lock == Some(minutes);
            let Some(sheet) = c.ui.settings.as_mut() else {
                return;
            };
            sheet.general.save_failed = false;
            if unchanged {
                return;
            }
            c.auto_lock_saving = true;
            c.node.core().clone()
        };
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || core.settings().set_auto_lock_minutes(minutes),
            |c| {
                c.auto_lock_saving = false;
                Vec::new()
            },
            move |c, result| {
                match result {
                    Ok(()) => c.auto_lock = Some(minutes),
                    Err(e) => {
                        eprintln!("p2pass-desktop: could not save the auto-lock setting: {e}");
                        if let Some(sheet) = c.ui.settings.as_mut() {
                            sheet.general.save_failed = true;
                        }
                    }
                }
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
        let (core, serial) = {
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
            (c.node.core().clone(), c.password_serial)
        };
        drop(confirm);
        Self::dispatch_blocking_finally(
            this,
            rt,
            // `old` and `new` are wiped when the call ends.
            move || core.change_password(&old, &new),
            move |c| c.password_change_ended(serial),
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
        let changed = match result {
            Ok(()) => {
                pw.changed = true;
                pw.cleared += 1;
                true
            }
            Err(Error::WrongPassword) => {
                pw.problem = Some(PasswordProblem::WrongPassword);
                false
            }
            // A lock in this session: no text.
            Err(Error::Locked) => false,
            Err(e) => {
                eprintln!("p2pass-desktop: could not change the master password: {e}");
                pw.failed = true;
                false
            }
        };
        if changed {
            self.after_password_change();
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

    /// The one hook after a successful change of the master password (§7 step 4). Task 12 gives
    /// it the argument `status: BiometricStatus` and the offer to enrol Touch ID again when
    /// `status != Unavailable` (R4: `BiometricApi` does not exist before Task 12). Here it only
    /// counts (tests).
    fn after_password_change(&mut self) {
        self.password_changes += 1;
    }

    /// The calls of `after_password_change` so far.
    pub fn password_changes(&self) -> u64 {
        self.password_changes
    }
}
