//! The health floors (plan call P1): the last `received_all_at` of each (vault, member) that the
//! service saw, kept in `DIR/health.json` so that a restart does not forget when the backup last
//! synced. The core keeps these times in memory only. The file holds ids and times only (mode
//! 0600, written to a temp file and renamed).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::path::Path;

use anyhow::{Context, anyhow};
use p2pass_core::{PeerId, VaultHealth, VaultId};
use serde::{Deserialize, Serialize};

use crate::paths::{read_private, write_private};

/// The largest `health.json` that is read.
const FILE_LIMIT: u64 = 1 << 20;

/// Every health time comes from this node's own clock. A time more than this after `now` means
/// that the clock stepped back since, and it proves nothing about the last sync.
pub const AHEAD_LIMIT_MS: u64 = 5 * 60 * 1000;

/// `at` is not later than `now` plus [`AHEAD_LIMIT_MS`].
pub fn not_ahead(at: u64, now: u64) -> bool {
    at <= now.saturating_add(AHEAD_LIMIT_MS)
}

/// The highest `received_all_at` (wall ms) per (vault, member) seen so far.
#[derive(Default, Debug)]
pub struct HealthFloors {
    floors: BTreeMap<(VaultId, PeerId), u64>,
    /// A floor changed since the last successful save.
    unsaved: bool,
}

/// Equal floors (the save state is not compared).
impl PartialEq for HealthFloors {
    fn eq(&self, other: &HealthFloors) -> bool {
        self.floors == other.floors
    }
}

impl Eq for HealthFloors {}

/// `health.json`.
#[derive(Serialize, Deserialize)]
struct FileFormat {
    floors: Vec<Floor>,
}

#[derive(Serialize, Deserialize)]
struct Floor {
    vault: String,
    peer: String,
    received_all_at: u64,
}

impl HealthFloors {
    /// Reads `path`; a missing file is no floors. A file that does not parse is an error. A floor
    /// later than `now` plus [`AHEAD_LIMIT_MS`] is left out.
    pub fn load(path: &Path, now: u64) -> anyhow::Result<HealthFloors> {
        let Some(bytes) = read_private(path, FILE_LIMIT)? else {
            return Ok(HealthFloors::default());
        };
        let file: FileFormat =
            serde_json::from_slice(&bytes).with_context(|| format!("read {}", path.display()))?;
        let mut floors = BTreeMap::new();
        for f in file.floors {
            let vault = VaultId::from_hex(&f.vault)
                .map_err(|_| anyhow!("{}: not a vault id: {:?}", path.display(), f.vault))?;
            let peer = PeerId::from_hex(&f.peer)
                .map_err(|_| anyhow!("{}: not a device id: {:?}", path.display(), f.peer))?;
            if !not_ahead(f.received_all_at, now) {
                continue;
            }
            let at = floors.entry((vault, peer)).or_insert(f.received_all_at);
            *at = (*at).max(f.received_all_at);
        }
        Ok(HealthFloors {
            floors,
            unsaved: false,
        })
    }

    /// Takes the `received_all_at` of every member in `health` where it is above the floor and
    /// not later than `now` plus [`AHEAD_LIMIT_MS`]. True if a floor changed.
    pub fn merge(&mut self, health: &[VaultHealth], now: u64) -> bool {
        let mut changed = false;
        for v in health {
            for m in &v.members {
                let Some(at) = m.received_all_at.filter(|at| not_ahead(*at, now)) else {
                    continue;
                };
                match self.floors.entry((v.vault, m.peer)) {
                    Entry::Vacant(e) => {
                        e.insert(at);
                        changed = true;
                    }
                    Entry::Occupied(mut e) if *e.get() < at => {
                        e.insert(at);
                        changed = true;
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }
        self.unsaved |= changed;
        changed
    }

    /// The floor of `peer` in `vault`.
    pub fn get(&self, vault: VaultId, peer: PeerId) -> Option<u64> {
        self.floors.get(&(vault, peer)).copied()
    }

    /// Writes the floors to `path` (mode 0600) through a temp file in the same directory and a
    /// rename, so a crash leaves the old file or the new one. A failed save leaves the floors
    /// unsaved, so the next [`HealthFloors::merge_and_save`] tries again.
    pub fn save(&mut self, path: &Path) -> anyhow::Result<()> {
        let file = FileFormat {
            floors: self
                .floors
                .iter()
                .map(|((vault, peer), at)| Floor {
                    vault: vault.to_hex(),
                    peer: peer.to_hex(),
                    received_all_at: *at,
                })
                .collect(),
        };
        write_private(path, &serde_json::to_vec(&file)?)?;
        self.unsaved = false;
        Ok(())
    }

    /// [`HealthFloors::merge`], then [`HealthFloors::save`] when a floor is unsaved (changed now
    /// or by an earlier merge whose save failed) or `always`. True when it saved.
    pub fn merge_and_save(
        &mut self,
        health: &[VaultHealth],
        now: u64,
        path: &Path,
        always: bool,
    ) -> anyhow::Result<bool> {
        self.merge(health, now);
        if self.unsaved || always {
            self.save(path)?;
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use p2pass_core::{MemberHealth, SyncStatus};

    use super::*;

    fn health(vault: VaultId, times: &[(PeerId, Option<u64>)]) -> VaultHealth {
        VaultHealth {
            vault,
            status: SyncStatus::NoPeers,
            forked: vec![],
            members: times
                .iter()
                .map(|(peer, at)| MemberHealth {
                    peer: *peer,
                    name: None,
                    received_all_at: *at,
                    peer_had_all_at: None,
                    last_vector: None,
                })
                .collect(),
        }
    }

    /// A wall time far from the small test times.
    const NOW: u64 = 1_000_000_000_000;

    #[test]
    fn floors_keep_the_maximum_and_survive_a_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        let (v, w) = (VaultId([1; 32]), VaultId([2; 32]));
        let (a, b) = (PeerId([3; 32]), PeerId([4; 32]));
        let mut floors = HealthFloors::default();
        assert!(floors.merge(&[health(v, &[(a, Some(100)), (b, None)])], NOW));
        assert_eq!(floors.get(v, a), Some(100));
        assert_eq!(floors.get(v, b), None);
        // A lower or a missing time keeps the floor.
        assert!(!floors.merge(&[health(v, &[(a, Some(50))])], NOW));
        assert!(!floors.merge(&[health(v, &[(a, None)])], NOW));
        assert_eq!(floors.get(v, a), Some(100));
        assert!(floors.merge(
            &[
                health(v, &[(a, Some(200))]),
                health(w, &[(a, Some(7)), (b, Some(8))]),
            ],
            NOW
        ));
        floors.save(&path).unwrap();
        let loaded = HealthFloors::load(&path, NOW).unwrap();
        assert_eq!(loaded, floors);
        assert_eq!(loaded.get(v, a), Some(200));
        assert_eq!(loaded.get(w, a), Some(7));
        assert_eq!(loaded.get(w, b), Some(8));
        // A second save replaces the file.
        let mut more = loaded;
        assert!(more.merge(&[health(v, &[(b, Some(300))])], NOW));
        more.save(&path).unwrap();
        assert_eq!(HealthFloors::load(&path, NOW).unwrap().get(v, b), Some(300));
    }

    #[test]
    fn floors_ignore_a_time_far_after_now() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        let v = VaultId([1; 32]);
        let (a, b) = (PeerId([3; 32]), PeerId([4; 32]));
        let mut floors = HealthFloors::default();
        // The clock stepped back: a time more than 5 minutes ahead is not taken.
        assert!(!floors.merge(&[health(v, &[(a, Some(NOW + AHEAD_LIMIT_MS + 1))])], NOW));
        assert_eq!(floors.get(v, a), None);
        assert!(floors.merge(&[health(v, &[(a, Some(NOW + AHEAD_LIMIT_MS))])], NOW));
        assert_eq!(floors.get(v, a), Some(NOW + AHEAD_LIMIT_MS));
        // A file from before the step keeps only the floors that are not ahead of now.
        std::fs::write(
            &path,
            format!(
                r#"{{"floors":[{{"vault":"{v}","peer":"{a}","received_all_at":{ahead}}},{{"vault":"{v}","peer":"{b}","received_all_at":{past}}}]}}"#,
                v = v.to_hex(),
                a = a.to_hex(),
                b = b.to_hex(),
                ahead = NOW + 60 * 60_000,
                past = NOW - 1,
            ),
        )
        .unwrap();
        let loaded = HealthFloors::load(&path, NOW).unwrap();
        assert_eq!(loaded.get(v, a), None);
        assert_eq!(loaded.get(v, b), Some(NOW - 1));
    }

    #[test]
    fn a_failed_save_is_retried_without_a_new_time() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("health.json");
        let h = [health(VaultId([1; 32]), &[(PeerId([3; 32]), Some(5))])];
        let mut floors = HealthFloors::default();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert!(floors.merge_and_save(&h, NOW, &path, false).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // The same health, no new time: the floor is still unsaved, so this tick writes it.
        assert!(floors.merge_and_save(&h, NOW, &path, false).unwrap());
        let loaded = HealthFloors::load(&path, NOW).unwrap();
        assert_eq!(loaded.get(VaultId([1; 32]), PeerId([3; 32])), Some(5));
        // Saved and unchanged: nothing to write.
        assert!(!floors.merge_and_save(&h, NOW, &path, false).unwrap());
        assert!(floors.merge_and_save(&h, NOW, &path, true).unwrap());
    }

    #[test]
    fn missing_file_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let floors = HealthFloors::load(&tmp.path().join("health.json"), NOW).unwrap();
        assert_eq!(floors, HealthFloors::default());
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        std::fs::write(&path, b"{not json").unwrap();
        assert!(HealthFloors::load(&path, NOW).is_err());
    }

    #[test]
    fn file_mode_is_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("health.json");
        let mut floors = HealthFloors::default();
        floors.merge(
            &[health(VaultId([1; 32]), &[(PeerId([3; 32]), Some(1))])],
            NOW,
        );
        floors.save(&path).unwrap();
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
