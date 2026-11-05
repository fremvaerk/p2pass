//! Brings the app forward for a join request (Task 9, R91; spec §8: the join-confirm dialog "can
//! appear while app is in background → system notification brings it forward"). SQ24: the dock
//! asks for attention, not a `UNUserNotification` (a notification needs a signed bundle).

use objc2::MainThreadMarker;
use objc2_app_kit::{NSApplication, NSRequestUserAttentionType};

/// When the app is not active: activates it and asks for critical attention (the dock icon
/// bounces until the user comes). Main thread only; elsewhere, and while the app is active, it
/// does nothing.
pub fn bring_forward() {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(mtm);
    if app.isActive() {
        return;
    }
    // Deprecated since macOS 14 for `activate`; the plan names this call (R91), and on macOS 14
    // it may not take the focus from the active app, which the attention request covers.
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);
    app.requestUserAttention(NSRequestUserAttentionType::CriticalRequest);
}
