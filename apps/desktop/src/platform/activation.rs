//! The app becomes active: the lock screen's automatic Touch ID attempt, once per lock (plan 1D
//! Task 12, R145).

use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};

use block2::RcBlock;
use objc2_app_kit::NSApplicationDidBecomeActiveNotification;
use objc2_foundation::{NSNotification, NSNotificationCenter};

/// Set by the one registration of the process.
static REGISTERED: AtomicBool = AtomicBool::new(false);

/// Runs `f` each time AppKit posts `NSApplicationDidBecomeActiveNotification` (on the default
/// notification center): at the launch, and each time the app comes to the front again, also when
/// the Touch ID prompt closes. `f` runs on the posting thread (AppKit posts it on the main thread);
/// the bridge's `f` posts its work to the event loop.
///
/// One observer for the life of the process: the first call registers it and returns true; a later
/// call registers nothing and returns false. The observer is never removed, so its token is kept
/// (leaked once), not dropped.
pub fn on_did_become_active(f: impl Fn() + Send + Sync + 'static) -> bool {
    if REGISTERED.swap(true, Ordering::SeqCst) {
        return false;
    }
    let block = RcBlock::new(move |_: NonNull<NSNotification>| f());
    // SAFETY: the name is AppKit's constant, there is no object filter, and with no queue the
    // block runs on the posting thread. Two threads that post at once call `f` through a shared
    // reference at the same time: `f` is `Sync` (and `Send`: the center keeps the block).
    let observer = unsafe {
        NSNotificationCenter::defaultCenter().addObserverForName_object_queue_usingBlock(
            Some(NSApplicationDidBecomeActiveNotification),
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

    use objc2_app_kit::NSApplicationDidBecomeActiveNotification;
    use objc2_foundation::NSNotificationCenter;

    use super::on_did_become_active;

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
}
