//! The first-frame measurement of Task 13 (R169), behind the opt-in feature `measure-first-frame`.
//!
//! One rendering notifier on the main window prints once to stderr
//! `p2pass-desktop: first frame after <n> ms`: the time since the start of `main()`, the method of
//! the ADR 0025 prototype, so the number compares with the ADR's. The default build, and the build
//! of `make-app.sh`, does not compile this module.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use slint::{ComponentHandle, RenderingState};

use crate::AppWindow;

/// The start of `main()`, set by `start()`.
static STARTED: OnceLock<Instant> = OnceLock::new();

/// The line the notifier prints: whole milliseconds, rounded down.
pub fn message(elapsed: Duration) -> String {
    format!(
        "p2pass-desktop: first frame after {} ms",
        elapsed.as_millis()
    )
}

/// Records the start of `main()`. The first call counts; later calls change nothing.
pub fn start() {
    let _ = STARTED.set(Instant::now());
}

/// Prints `message` once, after the window's first rendered frame. Call it after `start()`.
pub fn install(app: &AppWindow) {
    let mut done = false;
    let result = app.window().set_rendering_notifier(move |state, _api| {
        if done || !matches!(state, RenderingState::AfterRendering) {
            return;
        }
        done = true;
        if let Some(started) = STARTED.get() {
            eprintln!("{}", message(started.elapsed()));
        }
    });
    if let Err(e) = result {
        eprintln!("p2pass-desktop: the first-frame notifier was not installed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_names_whole_milliseconds() {
        assert_eq!(
            message(Duration::from_micros(212_900)),
            "p2pass-desktop: first frame after 212 ms"
        );
        assert_eq!(
            message(Duration::ZERO),
            "p2pass-desktop: first frame after 0 ms"
        );
    }
}
