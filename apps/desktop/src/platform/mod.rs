//! Calls into macOS (Foundation, AppKit, AVFoundation, CoreGraphics, libc). Each function wraps
//! one OS call; nothing here knows about the controller. Only `camera` names Slint types: its
//! frames are Slint pixel buffers (Task 10).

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
pub mod window;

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

/// The offset of local time from UTC, in seconds east, at wall time `at_ms` (sync details
/// design §5: each time of the sheet uses its own offset, so a summer time change between two
/// times is right). From `localtime_r`'s `tm_gmtoff`; 0 when the time does not convert. The
/// non-macOS fallback is 0 (UTC).
pub fn local_offset_secs(at_ms: u64) -> i32 {
    #[cfg(target_os = "macos")]
    {
        let Ok(secs) = libc::time_t::try_from(at_ms / 1000) else {
            return 0;
        };
        // SAFETY: `tm` is plain data, and all zero is a valid value of it.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers are to live values of the right types; `localtime_r` writes only
        // `tm` and keeps neither pointer.
        if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
            return 0;
        }
        i32::try_from(tm.tm_gmtoff).unwrap_or(0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = at_ms;
        0
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::local_offset_secs;

    /// The offset now agrees with `date +%z` (`+hhmm` east of UTC): the sign and the units.
    #[test]
    fn local_offset_agrees_with_date() {
        let out = std::process::Command::new("date")
            .arg("+%z")
            .output()
            .expect("date runs");
        let text = String::from_utf8(out.stdout).expect("utf-8");
        let text = text.trim();
        let sign = if text.starts_with('-') { -1 } else { 1 };
        let hours: i32 = text[1..3].parse().expect("hours");
        let minutes: i32 = text[3..5].parse().expect("minutes");
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_millis() as u64;
        assert_eq!(
            local_offset_secs(now_ms),
            sign * (hours * 3600 + minutes * 60)
        );
    }
}
