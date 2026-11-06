//! How long the user has not touched the Mac (SQ17): the auto-lock's idle time (Task 11, R121).

/// `kCGEventSourceStateCombinedSessionState`: the input of every source of the login session.
const COMBINED_SESSION_STATE: i32 = 0;
/// `kCGAnyInputEventType`.
const ANY_INPUT_EVENT: u32 = !0;

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    /// Seconds since the last event of `event_type` from `state_id` (`CFTimeInterval`). It reads
    /// the event state of the session; it takes no pointer.
    safe fn CGEventSourceSecondsSinceLastEventType(state_id: i32, event_type: u32) -> f64;
}

/// Whole seconds since the last keyboard, mouse or trackpad input in this login session
/// (`CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateCombinedSessionState,
/// kCGAnyInputEventType)`).
pub fn system_idle_secs() -> u64 {
    whole_secs(CGEventSourceSecondsSinceLastEventType(
        COMBINED_SESSION_STATE,
        ANY_INPUT_EVENT,
    ))
}

/// `secs` rounded down; a value that is not a number or below 0 is 0 (no idle time, so no lock).
fn whole_secs(secs: f64) -> u64 {
    if secs.is_nan() || secs <= 0.0 {
        0
    } else {
        // `as` saturates: an infinite idle time is `u64::MAX`.
        secs as u64
    }
}

#[cfg(test)]
mod tests {
    use super::{system_idle_secs, whole_secs};

    #[test]
    fn idle_time_rounds_down_and_never_goes_below_zero() {
        assert_eq!(whole_secs(899.99), 899);
        assert_eq!(whole_secs(900.0), 900);
        assert_eq!(whole_secs(0.3), 0);
        assert_eq!(whole_secs(-1.0), 0);
        assert_eq!(whole_secs(f64::NAN), 0);
        assert_eq!(whole_secs(f64::INFINITY), u64::MAX);
    }

    /// The call works in a test process (no window server session needed for an answer); its
    /// value depends on the machine, so only a bound is checked: less than 10 years.
    #[test]
    fn system_idle_secs_answers() {
        assert!(system_idle_secs() < 10 * 365 * 24 * 3600);
    }
}
