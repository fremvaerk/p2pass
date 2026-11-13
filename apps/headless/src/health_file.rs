//! The file I/O of the health floors (plan call P1): the floors live in `DIR/health.json` so that
//! a restart does not forget when the backup last synced. The logic and the JSON form are in
//! core (`HealthFloors`). The file holds ids and times only (mode 0600, written to a temp file
//! and renamed).

use std::path::Path;

use anyhow::Context;
use p2pass_core::{HealthFloors, VaultHealth};

use crate::paths::{read_private, write_private};

/// The largest `health.json` that is read.
const FILE_LIMIT: u64 = 1 << 20;

/// Reads `path`; a missing file is no floors. A file that does not parse is an error. A time
/// later than `now` plus `AHEAD_LIMIT_MS` is left out.
pub fn load(path: &Path, now: u64) -> anyhow::Result<HealthFloors> {
    let Some(bytes) = read_private(path, FILE_LIMIT)? else {
        return Ok(HealthFloors::default());
    };
    HealthFloors::from_json(&bytes, now).with_context(|| format!("read {}", path.display()))
}

/// Writes the floors to `path` (mode 0600) through a temp file in the same directory and a
/// rename, so a crash leaves the old file or the new one. A failed save leaves the floors
/// unsaved, so the next [`merge_and_save`] tries again.
pub fn save(floors: &mut HealthFloors, path: &Path) -> anyhow::Result<()> {
    write_private(path, &floors.to_json())?;
    floors.mark_saved();
    Ok(())
}

/// Merges `health` into the floors, then saves them when a floor is unsaved (changed now or by
/// an earlier merge whose save failed) or `always`. True when it saved.
pub fn merge_and_save(
    floors: &mut HealthFloors,
    health: &[VaultHealth],
    now: u64,
    path: &Path,
    always: bool,
) -> anyhow::Result<bool> {
    floors.merge(health, now);
    if floors.is_unsaved() || always {
        save(floors, path)?;
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use p2pass_core::{MemberHealth, PeerId, SyncStatus, VaultId};

    use super::*;

    fn health(vault: VaultId, times: &[(PeerId, Option<u64>, Option<u64>)]) -> VaultHealth {
        VaultHealth {
            vault,
            status: SyncStatus::NoPeers,
            forked: vec![],
            members: times
                .iter()
                .map(|(peer, at, had)| MemberHealth {
                    peer: *peer,
                    name: None,
                    received_all_at: *at,
                    peer_had_all_at: *had,
                    last_vector: None,
                })
                .collect(),
        }
    }

    /// A wall time far from the small test times.
    const NOW: u64 = 1_000_000_000_000;

    #[test]
    fn floors_survive_a_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        let (v, a) = (VaultId([1; 32]), PeerId([3; 32]));
        let mut floors = HealthFloors::default();
        assert!(floors.merge(&[health(v, &[(a, Some(100), Some(90))])], NOW));
        save(&mut floors, &path).unwrap();
        assert!(!floors.is_unsaved());
        let loaded = load(&path, NOW).unwrap();
        assert_eq!(loaded, floors);
        assert_eq!(loaded.get(v, a).peer_had_all_at, Some(90));
        // A second save replaces the file.
        let b = PeerId([4; 32]);
        let mut more = loaded;
        assert!(more.merge(
            &[health(v, &[(a, Some(200), None), (b, Some(300), None)])],
            NOW
        ));
        save(&mut more, &path).unwrap();
        let again = load(&path, NOW).unwrap();
        assert_eq!(again, more);
        assert_eq!(again.get(v, a).received_all_at, Some(200));
        assert_eq!(again.get(v, a).peer_had_all_at, Some(90));
        assert_eq!(again.get(v, b).received_all_at, Some(300));
    }

    #[test]
    fn a_failed_save_is_retried_without_a_new_time() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("health.json");
        let h = [health(
            VaultId([1; 32]),
            &[(PeerId([3; 32]), Some(5), None)],
        )];
        let mut floors = HealthFloors::default();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(merge_and_save(&mut floors, &h, NOW, &path, false).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // The same health, no new time: the floor is still unsaved, so this tick writes it.
        assert!(merge_and_save(&mut floors, &h, NOW, &path, false).unwrap());
        let loaded = load(&path, NOW).unwrap();
        assert_eq!(
            loaded
                .get(VaultId([1; 32]), PeerId([3; 32]))
                .received_all_at,
            Some(5)
        );
        // Saved and unchanged: nothing to write.
        assert!(!merge_and_save(&mut floors, &h, NOW, &path, false).unwrap());
        assert!(merge_and_save(&mut floors, &h, NOW, &path, true).unwrap());
    }

    #[test]
    fn missing_file_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let floors = load(&tmp.path().join("health.json"), NOW).unwrap();
        assert_eq!(floors, HealthFloors::default());
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(load(&path, NOW).is_err());
    }

    #[test]
    fn file_mode_is_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        let mut floors = HealthFloors::default();
        floors.merge(
            &[health(
                VaultId([1; 32]),
                &[(PeerId([3; 32]), Some(1), None)],
            )],
            NOW,
        );
        save(&mut floors, &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No temp file is left behind.
        let names: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["health.json"]);
    }
}
