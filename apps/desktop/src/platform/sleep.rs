//! The Mac goes to sleep: the auto-lock's sleep lock (spec §7, Task 11, R122).

use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};

use block2::RcBlock;
use objc2_app_kit::{NSWorkspace, NSWorkspaceWillSleepNotification};
use objc2_foundation::NSNotification;

/// Set by the one registration of the process.
static REGISTERED: AtomicBool = AtomicBool::new(false);

/// Runs `f` each time macOS posts `NSWorkspaceWillSleepNotification` (on the notification center
/// of `NSWorkspace.sharedWorkspace`). `f` runs on the thread that posts it, synchronously: AppKit
/// posts it on the main thread, where the bridge's `f` locks at once (R128).
///
/// One observer for the life of the process: the first call registers it and returns true; a
/// later call registers nothing and returns false. The observer is never removed, so its token is
/// kept (leaked once), not dropped.
pub fn on_will_sleep(f: impl Fn() + Send + Sync + 'static) -> bool {
    if REGISTERED.swap(true, Ordering::SeqCst) {
        return false;
    }
    let block = RcBlock::new(move |_: NonNull<NSNotification>| f());
    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    // SAFETY: the name is AppKit's constant, there is no object filter, and with no queue the
    // block runs on the posting thread. Two threads that post at once call `f` through a shared
    // reference at the same time: `f` is `Sync` (and `Send`: the center keeps the block).
    let observer = unsafe {
        center.addObserverForName_object_queue_usingBlock(
            Some(NSWorkspaceWillSleepNotification),
            None,
            None,
            &block,
        )
    };
    // Registered until the process ends.
    std::mem::forget(observer);
    true
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use objc2_app_kit::{NSWorkspace, NSWorkspaceWillSleepNotification};

    use super::on_will_sleep;

    /// The observer sees the notification (posted here, in this process only: the workspace
    /// notification center is per process), once per post; a second registration is refused.
    #[test]
    fn the_will_sleep_observer_runs_once_per_notification() {
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let counter = |n: &Arc<AtomicUsize>| {
            let n = Arc::clone(n);
            move || {
                n.fetch_add(1, Ordering::SeqCst);
            }
        };
        assert!(on_will_sleep(counter(&first)), "the first registration");
        assert!(!on_will_sleep(counter(&second)), "one observer per process");
        let center = NSWorkspace::sharedWorkspace().notificationCenter();
        for _ in 0..2 {
            // SAFETY: AppKit's constant name, no object.
            unsafe { center.postNotificationName_object(NSWorkspaceWillSleepNotification, None) };
        }
        assert_eq!(first.load(Ordering::SeqCst), 2);
        assert_eq!(second.load(Ordering::SeqCst), 0);
    }
}
