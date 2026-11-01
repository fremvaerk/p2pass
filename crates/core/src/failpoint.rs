//! Test-only crash injection. A test arms a named point; the next `hit` of that name on the
//! same thread fails once. Without `test` or the `testutil` feature `hit` is a no-op.
//!
//! The armed set is per thread, so tests that run in parallel do not see each other's points.
//! Core calls run on the caller's thread; a point hit on another thread is not armed there.

#[cfg(any(test, feature = "testutil"))]
use std::cell::RefCell;
#[cfg(any(test, feature = "testutil"))]
use std::collections::HashSet;

#[cfg(any(test, feature = "testutil"))]
use crate::Error;
use crate::Result;

#[cfg(any(test, feature = "testutil"))]
thread_local! {
    static ARMED: RefCell<HashSet<&'static str>> = RefCell::new(HashSet::new());
}

/// Makes the next `hit(name)` on this thread return an error.
#[cfg(any(test, feature = "testutil"))]
pub fn arm(name: &'static str) {
    ARMED.with(|armed| armed.borrow_mut().insert(name));
}

/// `Err(Error::Storage("failpoint"))` once if `name` is armed on this thread, else `Ok`.
// First callers: Tasks 15, 16 and 17.
#[allow(dead_code)]
pub(crate) fn hit(name: &str) -> Result<()> {
    #[cfg(any(test, feature = "testutil"))]
    if ARMED.with(|armed| armed.borrow_mut().remove(name)) {
        return Err(Error::Storage("failpoint".into()));
    }
    let _ = name;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn armed_point_fails_once() {
        assert!(hit("failpoint-test-a").is_ok());
        arm("failpoint-test-a");
        assert!(hit("failpoint-test-b").is_ok());
        assert!(matches!(hit("failpoint-test-a"), Err(Error::Storage(m)) if m == "failpoint"));
        assert!(hit("failpoint-test-a").is_ok());
    }

    #[test]
    fn armed_point_is_per_thread() {
        arm("failpoint-test-c");
        std::thread::spawn(|| assert!(hit("failpoint-test-c").is_ok()))
            .join()
            .unwrap();
        assert!(hit("failpoint-test-c").is_err());
    }
}
