//! Calls into macOS (Foundation, AppKit, AVFoundation, CoreGraphics). Each function wraps one OS
//! call; nothing here knows about the controller. Only `camera` names Slint types: its frames are
//! Slint pixel buffers (Task 10).

pub mod activation;
pub mod activity;
pub mod attention;
pub mod camera;
pub mod clipboard;
mod device_name;
pub mod dock;
pub mod idle;
pub mod sleep;
pub mod status_item;
pub mod terminate;

pub use device_name::device_name;

use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication, NSWorkspace};
use objc2_foundation::{NSString, NSURL};

/// What [`activate_other_instance`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Activation {
    /// Another app with the bundle id runs and was asked to come to the front.
    Activated,
    /// Another app with the bundle id runs, but macOS refused to activate it.
    Refused,
    /// No other app with the bundle id runs (for example an unbundled dev build holds the lock).
    NotFound,
}

/// Brings the first other running app with `bundle_id` (not this process) to the front.
pub fn activate_other_instance(bundle_id: &str) -> Activation {
    let own_pid = std::process::id() as i32;
    let apps = NSRunningApplication::runningApplicationsWithBundleIdentifier(&NSString::from_str(
        bundle_id,
    ));
    match apps.iter().find(|app| app.processIdentifier() != own_pid) {
        Some(app)
            if app.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows) =>
        {
            Activation::Activated
        }
        Some(_) => Activation::Refused,
        None => Activation::NotFound,
    }
}

/// Opens `url` with the app that handles it (`NSWorkspace openURL:`): a System Settings pane
/// for an `x-apple.systempreferences:` URL. False when macOS could not open it.
pub fn open_url(url: &str) -> bool {
    NSURL::URLWithString(&NSString::from_str(url))
        .is_some_and(|url| NSWorkspace::sharedWorkspace().openURL(&url))
}
