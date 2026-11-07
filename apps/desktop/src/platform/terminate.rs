//! The quit path of ⌘Q and of Quit in the app menu. Slint builds the macOS app menu with a
//! predefined Quit item (`NSApp terminate:`), and AppKit calls `exit()` after
//! `applicationWillTerminate`, so code after the event loop never runs on that path. (The menu bar
//! icon's Quit ends the event loop instead, `bridge/tray.rs`.)

use std::cell::Cell;
use std::ptr::NonNull;

use block2::RcBlock;
use objc2::MainThreadMarker;
use objc2_app_kit::NSApplicationWillTerminateNotification;
use objc2_foundation::{NSNotification, NSNotificationCenter};

/// Runs `f` once when AppKit posts `NSApplicationWillTerminateNotification`. Main thread only:
/// `NSApp terminate:` posts the notification on the main thread, and the block runs on the
/// posting thread (no queue).
pub fn on_will_terminate(f: impl FnOnce() + 'static) {
    assert!(
        MainThreadMarker::new().is_some(),
        "on_will_terminate runs on the main thread"
    );
    let f = Cell::new(Some(f));
    let block = RcBlock::new(move |_: NonNull<NSNotification>| {
        // `f` is not `Send`: it runs only on the thread that registered it.
        if MainThreadMarker::new().is_some()
            && let Some(f) = f.take()
        {
            f();
        }
    });
    // SAFETY: the name is AppKit's constant, there is no object filter, and with no queue the
    // block runs synchronously on the posting thread; it checks for the main thread before it
    // touches `f`, which is not `Send`.
    let observer = unsafe {
        NSNotificationCenter::defaultCenter().addObserverForName_object_queue_usingBlock(
            Some(NSApplicationWillTerminateNotification),
            None,
            None,
            &block,
        )
    };
    // Registered until the process ends.
    std::mem::forget(observer);
}
