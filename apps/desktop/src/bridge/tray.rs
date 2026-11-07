//! The menu bar icon and the window's close button ("Keep running in the menu bar when the window
//! closes"): the glue between `platform::status_item`, `platform::dock` and the controller
//! (`controller/window.rs`). Main thread only: its state is thread-local.
//!
//! - The close button ([`install_close_handler`]) reads the controller's cache
//!   (`close_action`; the guard only for that read, so no quit starts with the guard held, which
//!   `Quit::run` takes). Hide: the window hides (Slint's `HideWindow`; the event loop runs on,
//!   `main` uses `run_event_loop_until_quit`), and on the next turn of the event loop, if it is
//!   still hidden, the app leaves the Dock and gives up the focus (`dock::leave_dock`). It never
//!   locks: the idle check and the sleep lock go on (they do not look at the window). Quit:
//!   `slint::quit_event_loop()`; `main` runs the quit sequence when the loop returns, as before.
//! - The icon ([`install_status_item`]) is made on the first turn of the event loop (after AppKit
//!   has finished launching) and kept until the process ends. Its actions go to the event loop
//!   (never inside AppKit's menu tracking): a left click, "Open main window" and "Unlock" show the
//!   window ([`show_window`]); "Lock" is the app menu's Lock (`menu_lock`, through the bridge
//!   link, so a render follows); "Quit" is `NSApp terminate:`, the path of ⌘Q (the will-terminate
//!   observer runs the quit sequence once).
//! - A start of p2pass while the window is hidden (Finder, Spotlight, `open`, a second process
//!   through R20) activates the app: [`will_become_active`] puts the Dock icon back before the
//!   activation, so the app becomes active as a regular app with its menu bar, and the bridge's
//!   did-become-active hook opens the window ([`show_if_hidden`]). A click on the icon or its menu
//!   does not activate the app, so it opens nothing by itself.
//! - `render` pushes the Lock/Unlock item ([`push_lock_item`]), only when it changes.

use std::cell::Cell;
use std::sync::{Arc, Mutex};

use objc2::MainThreadMarker;
use slint::{CloseRequestResponse, ComponentHandle};

use super::{Ctl, Link, menu_lock};
use crate::AppWindow;
use crate::controller::{AppController, CloseAction, TrayLockItem};
use crate::platform::status_item::{LockItem, StatusItem};
use crate::platform::{dock, terminate};
use crate::runtime::RtHandle;

thread_local! {
    /// The close button hid the window, and it has not opened since.
    static HIDDEN: Cell<bool> = const { Cell::new(false) };
    /// The icon, once made; kept until the process ends.
    static STATUS_ITEM: Cell<Option<&'static StatusItem>> = const { Cell::new(None) };
    /// The Lock/Unlock item that `render` pushed last.
    static LOCK_ITEM: Cell<Option<TrayLockItem>> = const { Cell::new(None) };
}

/// The close button: hide or quit, from the controller's cache.
pub(super) fn install_close_handler(app: &AppWindow, ctl: &Arc<Mutex<Ctl>>) {
    let ctl = Arc::downgrade(ctl);
    app.window().on_close_requested(move || {
        // The guard only for this read: it is dropped before a quit starts.
        let action = ctl.upgrade().map_or(CloseAction::Quit, |ctl| {
            AppController::guard(&ctl).close_action()
        });
        match action {
            CloseAction::Hide => {
                HIDDEN.set(true);
                // After Slint has hidden the window (when this returns).
                let _ = slint::invoke_from_event_loop(|| {
                    if HIDDEN.get() {
                        dock::leave_dock();
                    }
                });
            }
            // `main` runs the quit sequence when the event loop returns.
            CloseAction::Quit => {
                let _ = slint::quit_event_loop();
            }
        }
        CloseRequestResponse::HideWindow
    });
}

/// The icon, made on the first turn of the event loop. Its closures only post to the event loop.
pub(super) fn install_status_item(app: &AppWindow, ctl: &Arc<Mutex<Ctl>>, rt: &RtHandle) {
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    let _ = slint::invoke_from_event_loop(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let open = {
            let app = link.app.clone();
            move || {
                let _ = app.upgrade_in_event_loop(|app| show_window(&app));
            }
        };
        let lock = move || {
            let link = link.clone();
            let _ = slint::invoke_from_event_loop(move || link.call(|ctl, _| menu_lock(ctl)));
        };
        let quit = || {
            let _ = slint::invoke_from_event_loop(terminate::terminate_app);
        };
        let item: &'static StatusItem = Box::leak(Box::new(StatusItem::new(mtm, open, lock, quit)));
        item.set_lock_item(LOCK_ITEM.get().map_or(LockItem::None, lock_item));
        STATUS_ITEM.set(Some(item));
    });
}

/// Opens the window and brings it to the front: the Dock icon, the app unhidden, the window (also
/// out of the Dock when it was minimized), then the activation.
fn show_window(app: &AppWindow) {
    HIDDEN.set(false);
    dock::enter_dock();
    dock::unhide();
    let window = app.window();
    if window.is_minimized() {
        window.set_minimized(false);
    }
    if let Err(e) = window.show() {
        eprintln!("p2pass-desktop: could not show the window: {e}");
    }
    dock::activate();
}

/// The app became active (the did-become-active hook, on the event loop): the window opens when
/// the close button hid it.
pub(super) fn show_if_hidden(app: &AppWindow) {
    if HIDDEN.get() {
        show_window(app);
    }
}

/// The app is about to become active (AppKit's will-become-active, on the main thread): while the
/// close button has the window hidden, the Dock icon comes back first.
pub(super) fn will_become_active() {
    if MainThreadMarker::new().is_some() && HIDDEN.get() {
        dock::enter_dock();
    }
}

/// From `render` (the guard held): the Lock/Unlock item to the icon's menu, only when it changed.
/// Only AppKit menu items change here; nothing calls back into the controller.
pub(super) fn push_lock_item(item: TrayLockItem) {
    if !lock_item_changed(item) {
        return;
    }
    if let Some(status) = STATUS_ITEM.get() {
        status.set_lock_item(lock_item(item));
    }
}

/// True when `item` differs from the item pushed last (and records it).
fn lock_item_changed(item: TrayLockItem) -> bool {
    LOCK_ITEM.replace(Some(item)) != Some(item)
}

/// The controller's item as the platform's.
fn lock_item(item: TrayLockItem) -> LockItem {
    match item {
        TrayLockItem::None => LockItem::None,
        TrayLockItem::Lock => LockItem::Lock,
        TrayLockItem::Unlock => LockItem::Unlock,
    }
}

#[cfg(test)]
mod tests {
    use super::{lock_item, lock_item_changed};
    use crate::controller::TrayLockItem;
    use crate::platform::status_item::LockItem;

    /// Render pushes the Lock/Unlock item to the icon's menu only when it changes.
    #[test]
    fn the_lock_item_is_pushed_only_when_it_changes() {
        assert!(lock_item_changed(TrayLockItem::Lock), "the first push");
        assert!(!lock_item_changed(TrayLockItem::Lock));
        assert!(lock_item_changed(TrayLockItem::Unlock));
        assert!(!lock_item_changed(TrayLockItem::Unlock));
        assert!(lock_item_changed(TrayLockItem::None));
    }

    #[test]
    fn the_lock_item_maps_to_the_menu_item() {
        assert_eq!(lock_item(TrayLockItem::None), LockItem::None);
        assert_eq!(lock_item(TrayLockItem::Lock), LockItem::Lock);
        assert_eq!(lock_item(TrayLockItem::Unlock), LockItem::Unlock);
    }
}
