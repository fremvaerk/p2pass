//! Device settings (plaintext, in the `settings` table): they work while locked.

use crate::core::Core;
use crate::store::Store;
use crate::{Error, Result};

const AUTO_LOCK_KEY: &str = "auto_lock_minutes";
const AUTO_LOCK_DEFAULT: u32 = 15;
/// One day.
const AUTO_LOCK_MAX: u32 = 1440;

/// Device settings; `Core::settings()`.
pub struct SettingsApi<'a> {
    core: &'a Core,
}

impl Core {
    pub fn settings(&self) -> SettingsApi<'_> {
        SettingsApi { core: self }
    }
}

impl SettingsApi<'_> {
    /// Minutes of inactivity before the core locks; 0 turns auto-lock off. Default 15.
    pub fn auto_lock_minutes(&self) -> Result<u32> {
        match self.core.store().setting(AUTO_LOCK_KEY)? {
            None => Ok(AUTO_LOCK_DEFAULT),
            Some(v) => v
                .parse::<u32>()
                .ok()
                .filter(|m| *m <= AUTO_LOCK_MAX)
                .ok_or_else(|| Error::Storage("stored value is malformed".into())),
        }
    }

    /// Accepts 0 to 1,440 minutes; anything else is `Error::Schema`.
    pub fn set_auto_lock_minutes(&self, minutes: u32) -> Result<()> {
        if minutes > AUTO_LOCK_MAX {
            return Err(Error::Schema(format!(
                "auto-lock is {minutes} minutes, limit is {AUTO_LOCK_MAX}"
            )));
        }
        self.core
            .store()
            .tx(|tx| Store::set_setting(tx, AUTO_LOCK_KEY, &minutes.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use crate::Error;
    use crate::testutil::{core_in, reopen};

    #[test]
    fn auto_lock_default_15() {
        let dir = tempfile::tempdir().unwrap();
        let (c, _, _) = core_in(dir.path());
        assert_eq!(c.settings().auto_lock_minutes().unwrap(), 15);
    }

    #[test]
    fn auto_lock_bounds_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        c.setup("pw").unwrap();
        c.lock();
        // Plaintext setting: works while locked.
        c.settings().set_auto_lock_minutes(0).unwrap();
        assert_eq!(c.settings().auto_lock_minutes().unwrap(), 0);
        c.settings().set_auto_lock_minutes(1440).unwrap();
        assert!(matches!(
            c.settings().set_auto_lock_minutes(1441),
            Err(Error::Schema(_))
        ));
        assert_eq!(c.settings().auto_lock_minutes().unwrap(), 1440);
        drop(c);
        let c = reopen(dir.path(), &ks);
        assert_eq!(c.settings().auto_lock_minutes().unwrap(), 1440);
    }
}
