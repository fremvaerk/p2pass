//! The window's close button and the menu bar icon (the user's request of 2026-11-07).
//!
//! "Keep running in the menu bar when the window closes" is a device setting (core's
//! `SettingsApi::keep_running_on_close`, default on). On, the close button hides the window and
//! p2pass keeps running (sync too, ADR 0009); off, it quits. The controller caches the value: the
//! bridge's close handler reads only the cache ([`AppController::close_action`]), never the store.
//! The cache is the default (on) until the start read ends ([`AppController::start_settings_read`],
//! once at the app start, on the blocking pool: R23, no store read on the UI thread; it reads the
//! auto-lock minutes for their cache too, `settings.rs`). A read that fails keeps the default and
//! prints a stderr line, as the auto-lock keeps 15 minutes after a read error (R121, R85).
//!
//! R13: the value is a device setting, not session state. The cache and its flags are controller
//! fields outside `UiState`, which `new_session()` does not touch. The start read and the set of
//! the switch store what they read in their `finish` (`dispatch_blocking_finally`), which runs in
//! every completion, also a stale one: a lock between the dispatch and the completion does not drop
//! the value (the LAN banner grace keeps its flag over a lock in the same way, `vaults.rs`). Only
//! the failure text of a set is the sheet's, so it applies in its session (`apply`).
//!
//! Settings → General shows the cache as a switch: disabled until the start read ends and while a
//! set runs. A click asks for the other value (the switch does not flip by itself). A set writes the
//! value and reads it back in one call on the blocking pool, one set at a time (in any session); a
//! failed set says "Could not save the setting. Try again." (R124's text), and the switch shows the
//! value read back, which is the stored one.
//!
//! The icon's menu has "Lock" on the main window, "Unlock" on the lock screen and neither before
//! the first setup ([`AppController::tray_lock_item`]); the bridge pushes it from `render`.
//!
//! When the close button hides the window, a running scan stops ([`AppController::window_hidden`],
//! R109).

use std::sync::{Arc, Mutex, PoisonError};

use super::{AppController, Followup, Page};
use crate::core_api::{Result, Transport};
use crate::runtime::RtHandle;

/// The setting's default (core's): keep running.
const KEEP_RUNNING_DEFAULT: bool = true;

/// What the window's close button does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CloseAction {
    /// The window hides; p2pass keeps running in the menu bar.
    Hide,
    /// p2pass quits (the quit sequence).
    Quit,
}

/// The Lock/Unlock item of the menu bar icon's menu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrayLockItem {
    /// Before the first setup: neither item.
    None,
    /// p2pass is unlocked: "Lock".
    Lock,
    /// p2pass is locked: "Unlock" (it opens the window on the lock screen).
    Unlock,
}

/// The cache of the setting. Not session state (R13).
#[derive(Debug)]
pub(super) struct KeepRunning {
    /// The value; the default until the start read ends.
    on: bool,
    /// The start read has ended (with a value, an error or a panic).
    known: bool,
    /// A set runs (one at a time, in any session).
    saving: bool,
}

impl Default for KeepRunning {
    fn default() -> Self {
        KeepRunning {
            on: KEEP_RUNNING_DEFAULT,
            known: false,
            saving: false,
        }
    }
}

/// The stored value, or the default with a stderr line when it does not read (R85).
fn stored_or_default(result: Result<bool>) -> bool {
    result.unwrap_or_else(|e| {
        eprintln!(
            "p2pass-desktop: could not read the keep-running setting ({e}); it stays on \
             (the default)"
        );
        KEEP_RUNNING_DEFAULT
    })
}

impl<T: Transport> AppController<T> {
    /// What the close button does now: from the cache only (no store read).
    pub fn close_action(&self) -> CloseAction {
        if self.keep_running.on {
            CloseAction::Hide
        } else {
            CloseAction::Quit
        }
    }

    /// The Lock/Unlock item of the icon's menu, from the page.
    pub fn tray_lock_item(&self) -> TrayLockItem {
        match self.ui.page {
            Page::Onboarding => TrayLockItem::None,
            Page::Lock => TrayLockItem::Unlock,
            Page::Main => TrayLockItem::Lock,
        }
    }

    /// The close button hid the window ("Keep running…" on). R109: the camera of a scan stops, as at
    /// quit (the join sheet stays, on its paste view): no camera runs with no window. It never
    /// locks.
    pub fn window_hidden(&mut self) {
        self.stop_scan();
    }

    /// The start read has ended.
    pub fn keep_running_known(&self) -> bool {
        self.keep_running.known
    }

    /// A set of the setting runs.
    pub fn keep_running_saving(&self) -> bool {
        self.keep_running.saving
    }

    /// Settings → General: the switch shows the cache; it is usable once the start read has ended
    /// and while no set runs.
    pub(super) fn keep_running_switch(&self) -> (bool, bool) {
        let k = &self.keep_running;
        (k.on, k.known && !k.saving)
    }

    /// The start read of the device settings (once, at the app start): "Keep running…" and the
    /// auto-lock minutes into their caches, in one call on the blocking pool. Its `finish` stores
    /// them, in any session (R13); the auto-lock minutes only while no set of them has started
    /// (`settings.rs`).
    pub fn start_settings_read(this: &Arc<Mutex<Self>>, rt: &RtHandle) {
        let core = Self::guard(this).node.core().clone();
        let read = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&read);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let settings = core.settings();
                *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some((
                    settings.keep_running_on_close(),
                    settings.auto_lock_minutes(),
                ));
            },
            move |c| {
                c.keep_running.known = true;
                // `None` after a panic: the defaults stay.
                if let Some((keep_running, auto_lock)) =
                    read.lock().unwrap_or_else(PoisonError::into_inner).take()
                {
                    c.keep_running.on = stored_or_default(keep_running);
                    c.cache_start_read(auto_lock);
                }
                Vec::new()
            },
            |_, ()| Vec::new(),
        );
    }

    /// The switch of Settings → General asks for `on`: into the store and read back, in one call
    /// on the blocking pool, one set at a time, only after the start read. The value read back
    /// goes into the cache in any session (R13); a failure says so under the switch.
    pub fn set_keep_running(this: &Arc<Mutex<Self>>, rt: &RtHandle, on: bool) {
        let core = {
            let mut guard = Self::guard(this);
            let c = &mut *guard;
            if c.keep_running.saving || !c.keep_running.known {
                return;
            }
            let Some(general) = c.ui.settings.as_mut().map(|s| &mut s.general) else {
                return;
            };
            general.keep_running_failed = false;
            if on == c.keep_running.on {
                return;
            }
            c.keep_running.saving = true;
            c.node.core().clone()
        };
        let read_back = Arc::new(Mutex::new(None));
        let slot = Arc::clone(&read_back);
        Self::dispatch_blocking_finally(
            this,
            rt,
            move || {
                let settings = core.settings();
                let set = settings.set_keep_running_on_close(on);
                *slot.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(settings.keep_running_on_close());
                set
            },
            move |c| {
                c.keep_running.saving = false;
                // `None` after a panic: the cache stays.
                if let Some(stored) = read_back
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                {
                    c.keep_running.on = stored_or_default(stored);
                }
                Vec::new()
            },
            |c, set| -> Vec<Followup> {
                if let Err(e) = set {
                    eprintln!("p2pass-desktop: could not save the keep-running setting: {e}");
                    if let Some(sheet) = c.ui.settings.as_mut() {
                        sheet.general.keep_running_failed = true;
                    }
                }
                Vec::new()
            },
        );
    }
}
