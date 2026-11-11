//! Process protection (design §4.4): no core dump, no ptrace or memory read by the same user.

use anyhow::Context;
use rustix::process::{Resource, Rlimit, setrlimit};

/// Sets the core dump limit to 0 and, on Linux, marks the process not dumpable. Call it first.
pub fn protect_process() -> anyhow::Result<()> {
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
}
