//! The Dock icon and the activation of the app while the window that the close button hid is
//! hidden ("Keep running in the menu bar when the window closes"; the menu bar icon stays, and
//! `bridge/tray.rs` decides when). Main thread only (AppKit); elsewhere each function does nothing.
//!
//! macOS 13 is the minimum (`Info.plist`), so `activateIgnoringOtherApps:` (deprecated since macOS
//! 14 for `activate`, which macOS 13 does not have) as in `attention.rs`.

use objc2::MainThreadMarker;
use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};

/// The window has hidden: no Dock icon (an accessory app, as a menu bar app), and the app gives up
/// the focus (`hide:`), so the next start of p2pass (Finder, Spotlight, `open`, a second process)
/// is a new activation, which opens the window again.
pub fn leave_dock() {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    app.hide(None);
}

/// The window opens: the Dock icon (a regular app, with its menu bar) again.
pub fn enter_dock() {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    NSApplication::sharedApplication(mtm)
        .setActivationPolicy(NSApplicationActivationPolicy::Regular);
}

/// The window opens: the app is no longer hidden (`unhide:`, when `leave_dock` hid it). Before the
/// window shows: a window of a hidden app stays off the screen.
pub fn unhide() {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(mtm);
    if app.isHidden() {
        app.unhide(None);
    }
}

/// The window opens: the app comes to the front.
pub fn activate() {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    #[allow(deprecated)]
    NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
}
