//! The menu bar icon and the window's close button ("Keep running in the menu bar when the window
//! closes"): the glue between `platform::status_item`, `platform::dock`, `platform::activity`,
//! `platform::window` and the controller (`controller/window.rs`). Main thread only: its state is
//! thread-local.
//!
//! - The close button ([`install_close_handler`]) reads the controller's cache (`close_action`,
//!   under the guard, which is dropped before a quit starts: `Quit::run` takes it). Hide: a new
//!   hide generation ([`HideState`]), the camera of a scan stops (`window_hidden`, R109) and the
//!   window renders; the window hides (Slint's `HideWindow`; the event loop runs on, `main` uses
//!   `run_event_loop_until_quit`), and on the next turn of the event loop, if it is still hidden
//!   in that generation, the app leaves the Dock and gives up the focus (`dock::leave_dock`). It
//!   never locks: the idle check and the sleep lock go on. Quit: `slint::quit_event_loop()`; `main`
//!   runs the quit sequence when the loop returns, as before.
//! - The icon ([`install_status_item`]) is made on the first turn of the event loop (after AppKit
//!   has finished launching) and kept until the process ends. Its actions go to the event loop
//!   (never inside AppKit's menu tracking): a left click, "Open main window" and "Unlock" show the
//!   window ([`request_show`]); "Lock" is the app menu's Lock (`menu_lock`, through the bridge
//!   link, so a render follows); "Quit" ends the event loop (`slint::quit_event_loop()`, as the
//!   close button with the option off), and `main` runs the quit sequence. Not `NSApp terminate:`
//!   from the event loop: winit's will-terminate handler would run inside winit's own event
//!   handler and abort the process. ⌘Q and the app menu's Quit keep `terminate:` (AppKit calls it
//!   outside winit's handler).
//! - A start of p2pass while the window is hidden (Finder, Spotlight, `open`, a second process
//!   through R20) activates the app: [`will_become_active`] puts the Dock icon back before the
//!   activation, so the app becomes active as a regular app with its menu bar, and the bridge's
//!   did-become-active hook opens the window ([`activation_ticket`], [`show_if_hidden`]). The hook
//!   takes its ticket (the hide generation) when the notification comes, and its posted half shows
//!   the window only while it is still hidden in that generation, so a late half does not reopen a
//!   window that the user closed after that activation. Every activation counts, on purpose: a join
//!   request while hidden (R91: the attention activates the app) shows the window with its dialog,
//!   which needs the user's answer. The end of a Touch ID prompt (after a close during the prompt)
//!   can show the window too; it is then on the lock screen, with no vault content. A click on the
//!   icon or its menu does not activate the app, so it opens nothing by itself.
//! - Every explicit show ([`request_show`]) runs the idle check first (`check_idle_then`, the
//!   timer's check), and shows the window only when the check has ended: a lock that is due (late
//!   checks, App Nap) comes before the window shows vault content.
//! - The place of the window (`platform::window`). The window has `MoveToActiveSpace` (set on the
//!   first turn of the event loop and again at each show, when the `NSWindow` exists): when it
//!   comes to the front, it comes to the active Space, and macOS does not switch Spaces. That is
//!   true for every show and activation. Each show also orders it to the front itself
//!   (`order_front`), as Slint's show does nothing for a window that is shown already (on another
//!   Space). Only a show from the icon (a left click, "Open main window", "Unlock") moves the
//!   window: to the center of the display of the click (the display is read at the click), when
//!   the window is on another display; a window on that display stays where it is. A minimized
//!   window moves while it is still in the Dock (AppKit keeps its normal frame there), then comes
//!   back, so the restore animation ends on the clicked display ([`place_steps`]). The order to the
//!   front does not run when Slint's show fails. The other shows (an activation, a second start,
//!   the join attention, the end of a Touch ID prompt) keep its place.
//! - `render` pushes the Lock/Unlock item ([`push_lock_item`]), only when it changes, and with it
//!   the App Nap activity: held while the icon's menu has "Lock" (unlocked), ended on a lock and at
//!   quit ([`end_activity`]).

use std::cell::{Cell, RefCell};
use std::sync::{Arc, Mutex};

use objc2::MainThreadMarker;
use slint::{CloseRequestResponse, ComponentHandle};

use super::{Ctl, Link, menu_lock, render};
use crate::AppWindow;
use crate::controller::{AppController, CloseAction, TrayLockItem};
use crate::core_api::Transport;
use crate::platform::activity::Activity;
use crate::platform::dock;
use crate::platform::status_item::{LockItem, StatusItem};
use crate::platform::window::{self, Display};
use crate::runtime::RtHandle;

/// Why the App Nap activity runs (Activity Monitor and `pmset -g assertions` show it).
const ACTIVITY_REASON: &str = "p2pass auto-lock while unlocked";

/// Whether the close button has the window hidden, and the number of its hides. A ticket (the
/// generation when an activation came) shows the window only while it is still hidden in that
/// generation.
#[derive(Clone, Copy, Default, Debug)]
struct HideState {
    hidden: bool,
    generation: u64,
}

impl HideState {
    /// The close button hid the window: a new generation.
    fn hide(&mut self) {
        self.hidden = true;
        self.generation += 1;
    }

    /// The window shows (any way).
    fn show(&mut self) {
        self.hidden = false;
    }

    fn hidden(&self) -> bool {
        self.hidden
    }

    /// The ticket of something that happens now (an activation, the Dock step of a hide).
    fn ticket(&self) -> u64 {
        self.generation
    }

    /// The window is still hidden in the generation of `ticket`.
    fn still_hidden(&self, ticket: u64) -> bool {
        self.hidden && self.generation == ticket
    }
}

thread_local! {
    /// The close button's hide state.
    static HIDE: Cell<HideState> = Cell::new(HideState::default());
    /// The icon, once made; kept until the process ends.
    static STATUS_ITEM: Cell<Option<&'static StatusItem>> = const { Cell::new(None) };
    /// The Lock/Unlock item that `render` pushed last.
    static LOCK_ITEM: Cell<Option<TrayLockItem>> = const { Cell::new(None) };
    /// The app has its icon (`install_status_item` ran): the pushes reach AppKit. Not in the tests,
    /// whose `render` must start no activity.
    static INSTALLED: Cell<bool> = const { Cell::new(false) };
    /// The App Nap activity, while unlocked.
    static ACTIVITY: RefCell<Option<Activity>> = const { RefCell::new(None) };
}

/// A change of the hide state.
fn with_hide<R>(f: impl FnOnce(&mut HideState) -> R) -> R {
    HIDE.with(|cell| {
        let mut state = cell.get();
        let out = f(&mut state);
        cell.set(state);
        out
    })
}

/// The close button: hide or quit, from the controller's cache.
pub(super) fn install_close_handler(app: &AppWindow, ctl: &Arc<Mutex<Ctl>>) {
    let weak_app = app.as_weak();
    let ctl = Arc::downgrade(ctl);
    app.window().on_close_requested(move || {
        let action = ctl.upgrade().map_or(CloseAction::Quit, |ctl| {
            let mut c = AppController::guard(&ctl);
            let action = c.close_action();
            if action == CloseAction::Hide {
                // R109: no camera with no window; the render empties the preview.
                c.window_hidden();
                if let Some(app) = weak_app.upgrade() {
                    render(&app, &c);
                }
            }
            action
            // The guard drops here, before a quit starts.
        });
        match action {
            CloseAction::Hide => {
                let ticket = with_hide(|state| {
                    state.hide();
                    state.ticket()
                });
                // After Slint has hidden the window (when this returns).
                let _ = slint::invoke_from_event_loop(move || {
                    if HIDE.get().still_hidden(ticket) {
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
    INSTALLED.set(true);
    if let Some(item) = LOCK_ITEM.get() {
        set_activity(holds_activity(item));
    }
    let link = Link {
        app: app.as_weak(),
        ctl: Arc::downgrade(ctl),
        rt: rt.clone(),
    };
    let _ = slint::invoke_from_event_loop(move || {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        // `MoveToActiveSpace` from the start, if Slint has made the `NSWindow` by now (it makes it
        // when the event loop starts); `show_window` sets it too.
        window::follow_active_space();
        let open = {
            let link = link.clone();
            // `display`: the display of the click, read at the click.
            move |display: Option<Display>| {
                let link = link.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let (Some(app), Some(ctl)) = (link.app.upgrade(), link.ctl.upgrade()) {
                        request_show(&app, &ctl, display);
                    }
                });
            }
        };
        let lock = move || {
            let link = link.clone();
            let _ = slint::invoke_from_event_loop(move || link.call(|ctl, _| menu_lock(ctl)));
        };
        // As the close button with the option off: `main` runs the quit sequence.
        let quit = || {
            let _ = slint::quit_event_loop();
        };
        let item: &'static StatusItem = Box::leak(Box::new(StatusItem::new(mtm, open, lock, quit)));
        item.set_lock_item(LOCK_ITEM.get().map_or(LockItem::None, lock_item));
        STATUS_ITEM.set(Some(item));
    });
}

/// An explicit show of the window: the idle check first (`check_idle_then`: a due lock runs at
/// once), then a render and [`show_window`]. `display`: the display of a click on the icon (the
/// window moves there); `None` for the other shows (it keeps its place).
fn request_show<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    display: Option<Display>,
) {
    let idle_secs = crate::platform::idle::system_idle_secs();
    AppController::check_idle_then(ctl, idle_secs, || {
        render(app, &AppController::guard(ctl));
        show_window(app, display);
    });
}

/// The show of the connected-app server (browser extension design 2026-11-19 §8: `ShowApp`,
/// "Open in p2pass" and the pairing dialog): [`request_show`] as "Open main window" of the icon
/// does, with no display, so the window keeps its place and comes to the active Space. Call it
/// without the controller's guard.
pub(crate) fn show_and_activate<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
) {
    request_show(app, ctl, None);
}

/// Opens the window and brings it to the front: the Dock icon, the app unhidden, the window on the
/// active Space, for a show from the icon on the display of the click (`display`, module docs),
/// also out of the Dock when it was minimized ([`place_steps`]: the move comes first), then the
/// activation.
fn show_window(app: &AppWindow, display: Option<Display>) {
    with_hide(HideState::show);
    dock::enter_dock();
    dock::unhide();
    window::follow_active_space();
    let slint_window = app.window();
    for step in place_steps(slint_window.is_minimized(), display) {
        match step {
            PlaceStep::Move(display) => window::move_to_display(display),
            PlaceStep::Restore => slint_window.set_minimized(false),
        }
    }
    // No order to the front for a window that Slint could not show.
    match slint_window.show() {
        Ok(()) => window::order_front(),
        Err(e) => eprintln!("p2pass-desktop: could not show the window: {e}"),
    }
    dock::activate();
}

/// A step of [`show_window`] before Slint's show.
#[derive(Clone, Copy, PartialEq, Debug)]
enum PlaceStep {
    /// The window moves to the display of the click (`window::move_to_display`: only when it is on
    /// another display).
    Move(Display),
    /// A minimized window comes back from the Dock (`deminiaturize:`, animated).
    Restore,
}

/// The steps before the show, in their order: `minimized`, the window is in the Dock; `display`,
/// the display of a click on the icon (`None`: the window keeps its place).
///
/// A minimized window moves first, while it is in the Dock: AppKit keeps its normal frame there, so
/// the move sets where it comes back, and the restore animation does not compete with a move.
fn place_steps(minimized: bool, display: Option<Display>) -> Vec<PlaceStep> {
    let mut steps = Vec::new();
    if let Some(display) = display {
        steps.push(PlaceStep::Move(display));
    }
    if minimized {
        steps.push(PlaceStep::Restore);
    }
    steps
}

/// The did-become-active notification came (its observer, on the posting thread): the ticket of
/// this activation. `None` off the main thread (the hide state lives there).
pub(super) fn activation_ticket() -> Option<u64> {
    MainThreadMarker::new().map(|_| HIDE.get().ticket())
}

/// The posted half of an activation (on the event loop): the window opens ([`request_show`], with
/// its idle check) when the close button hid it and has not hidden it again since the activation
/// (`ticket`). True when it did.
pub(super) fn show_if_hidden<T: Transport + 'static>(
    app: &AppWindow,
    ctl: &Arc<Mutex<AppController<T>>>,
    ticket: Option<u64>,
) -> bool {
    let show = ticket.is_some_and(|ticket| HIDE.get().still_hidden(ticket));
    if show {
        // Not from the icon: the window keeps its place.
        request_show(app, ctl, None);
    }
    show
}

/// The app is about to become active (AppKit's will-become-active, on the main thread): while the
/// close button has the window hidden, the Dock icon comes back first.
pub(super) fn will_become_active() {
    if MainThreadMarker::new().is_some() && HIDE.get().hidden() {
        dock::enter_dock();
    }
}

/// From `render` (the guard held): the Lock/Unlock item to the icon's menu and the App Nap
/// activity, only when the item changed. Only AppKit and Foundation change here; nothing calls
/// back into the controller.
pub(super) fn push_lock_item(item: TrayLockItem) {
    if !lock_item_changed(item) || !INSTALLED.get() {
        return;
    }
    set_activity(holds_activity(item));
    if let Some(status) = STATUS_ITEM.get() {
        status.set_lock_item(lock_item(item));
    }
}

/// The quit sequence (`quit_first_steps`): the App Nap activity ends.
pub(super) fn end_activity() {
    set_activity(false);
}

/// Begins the activity when `hold` and none runs; ends it when not `hold`.
fn set_activity(hold: bool) {
    ACTIVITY.with_borrow_mut(|activity| match (hold, activity.is_some()) {
        (true, false) => *activity = Some(Activity::begin(ACTIVITY_REASON)),
        (false, true) => *activity = None,
        _ => {}
    });
}

/// The App Nap activity runs while p2pass is unlocked: the icon's menu has "Lock".
fn holds_activity(item: TrayLockItem) -> bool {
    item == TrayLockItem::Lock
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
    use super::{HideState, PlaceStep, holds_activity, lock_item, lock_item_changed, place_steps};
    use crate::controller::TrayLockItem;
    use crate::platform::status_item::LockItem;
    use crate::platform::window::{Display, Rect};

    fn display() -> Display {
        let frame = Rect {
            x: 1440.0,
            y: 0.0,
            width: 1920.0,
            height: 1080.0,
        };
        Display {
            frame,
            visible: frame,
        }
    }

    /// A minimized window that a click on the icon moves goes to the clicked display while it is
    /// still in the Dock (AppKit keeps its normal frame there), and then comes back: the restore
    /// animation ends at the new place, with no move after it.
    #[test]
    fn a_minimized_window_moves_before_it_restores() {
        assert_eq!(
            place_steps(true, Some(display())),
            [PlaceStep::Move(display()), PlaceStep::Restore]
        );
    }

    /// The other cases: only the steps that apply.
    #[test]
    fn the_place_steps_without_a_move_or_a_restore() {
        assert_eq!(
            place_steps(true, None),
            [PlaceStep::Restore],
            "not from the icon"
        );
        assert_eq!(
            place_steps(false, Some(display())),
            [PlaceStep::Move(display())],
            "not minimized"
        );
        assert_eq!(place_steps(false, None), []);
    }

    /// The close button hides the window; an activation after it shows the window once.
    #[test]
    fn an_activation_after_the_close_shows_the_window_once() {
        let mut state = HideState::default();
        assert!(!state.hidden());
        state.hide();
        assert!(state.hidden());
        let ticket = state.ticket();
        assert!(state.still_hidden(ticket));
        state.show();
        assert!(!state.still_hidden(ticket), "once");
    }

    /// An activation whose posted half runs after a later close (its ticket is from before the
    /// close) does not reopen the window.
    #[test]
    fn a_stale_activation_does_not_show_the_window() {
        let mut state = HideState::default();
        let before = state.ticket();
        state.hide();
        assert!(!state.still_hidden(before));

        let first = state.ticket();
        state.show();
        state.hide();
        assert!(!state.still_hidden(first), "a ticket of an earlier hide");
        assert!(state.still_hidden(state.ticket()));
    }

    /// An explicit show (the icon, "Open main window") clears the hidden state.
    #[test]
    fn an_explicit_show_clears_the_hidden_state() {
        let mut state = HideState::default();
        state.hide();
        state.show();
        assert!(!state.hidden());
        assert!(!state.still_hidden(state.ticket()));
    }

    /// The App Nap activity is held while p2pass is unlocked (the icon's menu has "Lock").
    #[test]
    fn the_activity_is_held_only_while_unlocked() {
        assert!(holds_activity(TrayLockItem::Lock));
        assert!(!holds_activity(TrayLockItem::Unlock));
        assert!(!holds_activity(TrayLockItem::None));
    }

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
