//! Calls into macOS (Foundation, AppKit). Each function wraps one OS call; nothing here knows
//! about the controller or Slint.

mod device_name;

pub use device_name::device_name;

use objc2_app_kit::{NSApplicationActivationOptions, NSRunningApplication};

/// Brings the app of process `pid` to the front (the instance that holds `app.lock`).
/// False when no such app runs or macOS refuses.
pub fn activate_process(pid: i32) -> bool {
    match NSRunningApplication::runningApplicationWithProcessIdentifier(pid) {
        Some(app) => app.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows),
        None => false,
    }
}
