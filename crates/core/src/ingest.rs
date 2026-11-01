//! Record ingest and unlock processing (Task 16).

use crate::Result;
use crate::core::Core;

/// Rebuilds stale index rows and processes quarantine candidates after an unlock (§7).
/// A no-op until Task 16, apart from the `process_on_unlock` failpoint.
pub(crate) fn process_on_unlock(_: &Core) -> Result<()> {
    crate::failpoint::hit("process_on_unlock")
}
