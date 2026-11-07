//! The app becomes active: the lock screen's automatic Touch ID attempt, once per lock (plan 1D
//! Task 12, R145), and the window that the close button hid opens again (the menu bar icon,
//! `bridge/tray.rs`).

use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};

use block2::RcBlock;
use objc2_app_kit::{
    NSApplicationDidBecomeActiveNotification, NSApplicationWillBecomeActiveNotification,
};
use objc2_foundation::{NSNotification, NSNotificationCenter, NSNotificationName};

/// Set by the one registration of the process (did become active).
static REGISTERED: AtomicBool = AtomicBool::new(false);
/// Set by the one registration of the process (will become active).
static WILL_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Runs `f` each time AppKit posts `NSApplicationDidBecomeActiveNotification` (on the default
/// notification center): at the launch, and each time the app comes to the front again, also when
/// the Touch ID prompt closes. `f` runs on the posting thread (AppKit posts it on the main thread);
/// the bridge's `f` posts its work to the event loop.
///
/// One observer for the life of the process: the first call registers it and returns true; a later
/// call registers nothing and returns false. The observer is never removed, so its token is kept
/// (leaked once), not dropped.
pub fn on_did_become_active(f: impl Fn() + Send + Sync + 'static) -> bool {
    // SAFETY: AppKit's constant.
    observe(
        &REGISTERED,
        unsafe { NSApplicationDidBecomeActiveNotification },
        f,
    )
}

/// Runs `f` each time AppKit posts `NSApplicationWillBecomeActiveNotification` (on the default
/// notification center): before the app becomes active, synchronously on the posting thread
/// (AppKit posts it on the main thread). The bridge's `f` puts the Dock icon back there when the
/// close button hid the window, so the activation that follows is one of a regular app (with its
/// menu bar), not of an accessory app.
///
/// One observer for the life of the process, as `on_did_become_active`.
pub fn on_will_become_active(f: impl Fn() + Send + Sync + 'static) -> bool {
    // SAFETY: AppKit's constant.
    observe(
        &WILL_REGISTERED,
        unsafe { NSApplicationWillBecomeActiveNotification },
        f,
    )
}

/// Registers `f` for `name` once per process (`registered`); false when it was registered.
fn observe(
    registered: &AtomicBool,
    name: &'static NSNotificationName,
    f: impl Fn() + Send + Sync + 'static,
) -> bool {
    if registered.swap(true, Ordering::SeqCst) {
        return false;
    }
    let block = RcBlock::new(move |_: NonNull<NSNotification>| f());
    // SAFETY: the name is AppKit's constant, there is no object filter, and with no queue the
    // block runs on the posting thread. Two threads that post at once call `f` through a shared
    // reference at the same time: `f` is `Sync` (and `Send`: the center keeps the block).
    let observer = unsafe {
        NSNotificationCenter::defaultCenter().addObserverForName_object_queue_usingBlock(
            Some(name),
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

    use objc2_app_kit::{
        NSApplicationDidBecomeActiveNotification, NSApplicationWillBecomeActiveNotification,
    };
    use objc2_foundation::NSNotificationCenter;

    use super::{on_did_become_active, on_will_become_active};

    /// The observer sees the notification (posted here, in this process only), once per post; a
    /// second registration is refused.
    #[test]
    fn the_activation_observer_runs_once_per_notification() {
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let counter = |n: &Arc<AtomicUsize>| {
            let n = Arc::clone(n);
            move || {
                n.fetch_add(1, Ordering::SeqCst);
            }
        };
        assert!(
            on_did_become_active(counter(&first)),
            "the first registration"
        );
        assert!(
            !on_did_become_active(counter(&second)),
            "one observer per process"
        );
        let center = NSNotificationCenter::defaultCenter();
        for _ in 0..2 {
            // SAFETY: AppKit's constant name, no object.
            unsafe {
                center.postNotificationName_object(NSApplicationDidBecomeActiveNotification, None);
            }
        }
        assert_eq!(first.load(Ordering::SeqCst), 2);
        assert_eq!(second.load(Ordering::SeqCst), 0);
    }

    /// The will-become-active observer sees its notification (posted here, in this process
    /// only), once per post; a second registration is refused. (No did-become-active post here:
    /// the test above counts those, and the tests run at the same time.)
    #[test]
    fn the_will_become_active_observer_runs_once_per_notification() {
        let first = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(AtomicUsize::new(0));
        let counter = |n: &Arc<AtomicUsize>| {
            let n = Arc::clone(n);
            move || {
                n.fetch_add(1, Ordering::SeqCst);
            }
        };
        assert!(
            on_will_become_active(counter(&first)),
            "the first registration"
        );
        assert!(
            !on_will_become_active(counter(&second)),
            "one observer per process"
        );
        let center = NSNotificationCenter::defaultCenter();
        for _ in 0..2 {
            // SAFETY: AppKit's constant name, no object.
            unsafe {
                center.postNotificationName_object(NSApplicationWillBecomeActiveNotification, None);
            }
        }
        assert_eq!(first.load(Ordering::SeqCst), 2);
        assert_eq!(second.load(Ordering::SeqCst), 0);
    }
}
