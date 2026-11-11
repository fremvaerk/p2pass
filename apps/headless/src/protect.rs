//! Process protection (design §4.4): no core dump, no ptrace or memory read by the same user,
//! and no file, directory or socket that others can read for even a moment.

use anyhow::Context;
use rustix::fs::Mode;
use rustix::process::{Resource, Rlimit, setrlimit, umask};

/// Sets the umask to 0o077 (every file, directory and socket this process creates is private to
/// its user from the first moment; the explicit `chmod`s stay), the core dump limit to 0, and, on
/// Linux, marks the process not dumpable. Call it first, before any thread starts.
pub fn protect_process() -> anyhow::Result<()> {
    umask(Mode::from_raw_mode(0o077));
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .context("set the core dump limit")?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .context("mark the process not dumpable")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_process_sets_core_limit_to_zero() {
        protect_process().unwrap();
        let limit = rustix::process::getrlimit(Resource::Core);
        assert_eq!(limit.current, Some(0));
        assert_eq!(limit.maximum, Some(0));
    }

    // F6: nothing else checks `PR_SET_DUMPABLE` (the macOS build of `check.sh` never compiles
    // it); this runs on a Linux build.
    #[cfg(target_os = "linux")]
    #[test]
    fn protect_process_marks_the_process_not_dumpable() {
        use rustix::process::{DumpableBehavior, dumpable_behavior};

        protect_process().unwrap();
        assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
    }

    #[test]
    fn protect_process_sets_a_private_umask() {
        use rustix::fs::Mode;
        use rustix::process::umask;

        protect_process().unwrap();
        // umask can only be read by setting it: set the expected value and put back what was read.
        let seen = umask(Mode::from_raw_mode(0o077));
        umask(seen);
        assert_eq!(seen.as_raw_mode() & 0o777, 0o077);
    }
}
