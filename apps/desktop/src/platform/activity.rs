//! An App Nap opt-out (`NSProcessInfo` activity): while p2pass is unlocked, macOS must not nap the
//! process, or the 15 s idle check (a timer of the main run loop) runs late, and the auto-lock with
//! it (R121). With the window hidden ("Keep running in the menu bar…") the app has no visible
//! window, which is when App Nap starts. `NSActivityUserInitiatedAllowingIdleSystemSleep` keeps the
//! timers on time but lets the Mac sleep, so the sleep lock (R122) still comes.
//!
//! As the rest of `platform`, it knows nothing about the controller: the bridge holds an
//! [`Activity`] while the vault is unlocked and drops it on a lock and at quit.

use objc2::rc::Retained;
use objc2::runtime::{NSObjectProtocol, ProtocolObject};
use objc2_foundation::{NSActivityOptions, NSProcessInfo, NSString};

/// A running activity; its drop ends it (`endActivity:`).
pub struct Activity(Retained<ProtocolObject<dyn NSObjectProtocol>>);

impl Activity {
    /// `beginActivityWithOptions:reason:` with `UserInitiatedAllowingIdleSystemSleep`. Any thread.
    pub fn begin(reason: &str) -> Activity {
        Activity(
            NSProcessInfo::processInfo().beginActivityWithOptions_reason(
                NSActivityOptions::UserInitiatedAllowingIdleSystemSleep,
                &NSString::from_str(reason),
            ),
        )
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        // SAFETY: the token that `beginActivityWithOptions:reason:` returned, ended once.
        unsafe { NSProcessInfo::processInfo().endActivity(&self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::Activity;

    /// An activity begins and ends (its drop) in the test process.
    #[test]
    fn an_activity_begins_and_ends() {
        let activity = Activity::begin("p2pass test");
        drop(activity);
        let again = Activity::begin("p2pass test");
        drop(again);
    }
}
