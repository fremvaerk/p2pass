//! The health floors (plan call P1): the last `received_all_at` and `peer_had_all_at` of each
//! (vault, member) that a device saw, kept so that a restart does not forget when the last sync
//! was. This module holds the logic and the JSON form of `health.json`. The file I/O stays in
//! each app. The file holds ids and times only.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::sync::health::VaultHealth;
use crate::{Error, PeerId, Result, VaultId};

/// Every health time comes from this device's own clock. A time more than this after `now`
/// means that the clock stepped back since, and it proves nothing about the last sync.
pub const AHEAD_LIMIT_MS: u64 = 5 * 60 * 1000;

/// `at` is not later than `now` plus [`AHEAD_LIMIT_MS`].
pub fn not_ahead(at: u64, now: u64) -> bool {
    at <= now.saturating_add(AHEAD_LIMIT_MS)
}

/// The two saved times (wall ms) of one member in one vault.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Floor {
    /// The last time this device had all records of the member.
    pub received_all_at: Option<u64>,
    /// The last time the member had all records of this device.
    pub peer_had_all_at: Option<u64>,
}

/// The highest times per (vault, member) seen so far.
#[derive(Default, Debug)]
pub struct HealthFloors {
    floors: BTreeMap<(VaultId, PeerId), Floor>,
    /// A floor changed since the last [`HealthFloors::mark_saved`].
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
    floors: Vec<FileFloor>,
}

/// One row of `health.json`. A file of the old format has only `received_all_at`.
#[derive(Serialize, Deserialize)]
struct FileFloor {
    vault: String,
    peer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    received_all_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_had_all_at: Option<u64>,
}

/// Raises `saved` to `live` when `live` is set, not ahead of `now` and above `saved`.
fn raise(saved: &mut Option<u64>, live: Option<u64>, now: u64) -> bool {
    match live.filter(|at| not_ahead(*at, now)) {
        Some(at) if saved.is_none_or(|s| s < at) => {
            *saved = Some(at);
            true
        }
        _ => false,
    }
}

/// Drops `saved` when it is ahead of `now`.
fn drop_ahead(saved: &mut Option<u64>, now: u64) -> bool {
    if saved.is_some_and(|at| !not_ahead(at, now)) {
        *saved = None;
        return true;
    }
    false
}

impl HealthFloors {
    /// Reads the bytes of `health.json` (the old format or the new one). A time later than `now`
    /// plus [`AHEAD_LIMIT_MS`] is left out. A bad id or bad JSON is `Error::Schema`.
    pub fn from_json(bytes: &[u8], now: u64) -> Result<HealthFloors> {
        let file: FileFormat = serde_json::from_slice(bytes)
            .map_err(|e| Error::Schema(format!("health file: {e}")))?;
        let mut floors: BTreeMap<(VaultId, PeerId), Floor> = BTreeMap::new();
        let mut dropped = false;
        for f in file.floors {
            let vault = VaultId::from_hex(&f.vault)
                .map_err(|_| Error::Schema(format!("not a vault id: {:?}", f.vault)))?;
            let peer = PeerId::from_hex(&f.peer)
                .map_err(|_| Error::Schema(format!("not a device id: {:?}", f.peer)))?;
            let floor = floors.entry((vault, peer)).or_default();
            dropped |= f.received_all_at.is_some_and(|at| !not_ahead(at, now));
            dropped |= f.peer_had_all_at.is_some_and(|at| !not_ahead(at, now));
            raise(&mut floor.received_all_at, f.received_all_at, now);
            raise(&mut floor.peer_had_all_at, f.peer_had_all_at, now);
        }
        floors.retain(|_, f| *f != Floor::default());
        // A dropped time is still in the file: the next save writes the drop (design §6).
        Ok(HealthFloors {
            floors,
            unsaved: dropped,
        })
    }

    /// The bytes of `health.json`.
    pub fn to_json(&self) -> Vec<u8> {
        let file = FileFormat {
            floors: self
                .floors
                .iter()
                .map(|((vault, peer), f)| FileFloor {
                    vault: vault.to_hex(),
                    peer: peer.to_hex(),
                    received_all_at: f.received_all_at,
                    peer_had_all_at: f.peer_had_all_at,
                })
                .collect(),
        };
        // Strings and integers only: this cannot fail.
        serde_json::to_vec(&file).unwrap_or_default()
    }

    /// First drops each saved time that is ahead of `now` (a clock step back), then takes each
    /// live time that is not ahead of `now` and above the saved one. The two times are handled
    /// on their own. True if anything changed.
    pub fn merge(&mut self, health: &[VaultHealth], now: u64) -> bool {
        let mut changed = false;
        self.floors.retain(|_, f| {
            changed |= drop_ahead(&mut f.received_all_at, now);
            changed |= drop_ahead(&mut f.peer_had_all_at, now);
            *f != Floor::default()
        });
        for v in health {
            for m in &v.members {
                let live = (m.received_all_at, m.peer_had_all_at);
                if live == (None, None) {
                    continue;
                }
                let f = self.floors.entry((v.vault, m.peer)).or_default();
                changed |= raise(&mut f.received_all_at, live.0, now);
                changed |= raise(&mut f.peer_had_all_at, live.1, now);
                if *f == Floor::default() {
                    self.floors.remove(&(v.vault, m.peer));
                }
            }
        }
        self.unsaved |= changed;
        changed
    }

    /// The floor of `peer` in `vault` (both times `None` when there is none).
    pub fn get(&self, vault: VaultId, peer: PeerId) -> Floor {
        self.floors.get(&(vault, peer)).copied().unwrap_or_default()
    }

    /// Drops every floor of `vault` (a left vault). True if it dropped something.
    pub fn forget(&mut self, vault: VaultId) -> bool {
        let before = self.floors.len();
        self.floors.retain(|(v, _), _| *v != vault);
        let dropped = self.floors.len() != before;
        self.unsaved |= dropped;
        dropped
    }

    /// Keeps only the floors of `vaults` (the vaults this device holds now): a vault left while
    /// its [`HealthFloors::forget`] could not run goes at the next merge or load. True if it
    /// dropped something.
    pub fn retain_vaults(&mut self, vaults: &[VaultId]) -> bool {
        let before = self.floors.len();
        self.floors.retain(|(v, _), _| vaults.contains(v));
        let dropped = self.floors.len() != before;
        self.unsaved |= dropped;
        dropped
    }

    /// A floor changed since the last [`HealthFloors::mark_saved`].
    pub fn is_unsaved(&self) -> bool {
        self.unsaved
    }

    /// Call after the bytes of [`HealthFloors::to_json`] are written.
    pub fn mark_saved(&mut self) {
        self.unsaved = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemberHealth, SyncStatus};

    const NOW: u64 = 1_000_000_000_000;
    const MIN: u64 = 60_000;

    fn health(vault: VaultId, times: &[(PeerId, Option<u64>, Option<u64>)]) -> VaultHealth {
        VaultHealth {
            vault,
            status: SyncStatus::NoPeers,
            forked: vec![],
            members: times
                .iter()
                .map(|(peer, r, p)| MemberHealth {
                    peer: *peer,
                    name: None,
                    received_all_at: *r,
                    peer_had_all_at: *p,
                    last_vector: None,
                })
                .collect(),
        }
    }

    const V: VaultId = VaultId([1; 32]);
    const A: PeerId = PeerId([3; 32]);
    const B: PeerId = PeerId([4; 32]);

    #[test]
    fn old_format_loads() {
        let json = format!(
            r#"{{"floors":[{{"vault":"{}","peer":"{}","received_all_at":5}}]}}"#,
            V.to_hex(),
            A.to_hex()
        );
        let f = HealthFloors::from_json(json.as_bytes(), NOW).unwrap();
        assert_eq!(
            f.get(V, A),
            Floor {
                received_all_at: Some(5),
                peer_had_all_at: None
            }
        );
        assert!(!f.is_unsaved());
    }

    #[test]
    fn both_times_round_trip() {
        let mut f = HealthFloors::default();
        assert!(f.merge(
            &[health(V, &[(A, Some(100), Some(90)), (B, None, Some(7))])],
            NOW
        ));
        assert_eq!(f.get(V, B).received_all_at, None);
        let loaded = HealthFloors::from_json(&f.to_json(), NOW).unwrap();
        assert_eq!(loaded, f);
        assert_eq!(loaded.get(V, A).peer_had_all_at, Some(90));
    }

    #[test]
    fn a_lower_or_missing_time_keeps_the_floor_and_a_higher_one_raises_it() {
        let w = VaultId([2; 32]);
        let mut f = HealthFloors::default();
        assert!(f.merge(&[health(V, &[(A, Some(100), Some(90))])], NOW));
        let both = |r, p| Floor {
            received_all_at: Some(r),
            peer_had_all_at: Some(p),
        };
        assert!(!f.merge(&[health(V, &[(A, Some(50), Some(40))])], NOW));
        assert!(!f.merge(&[health(V, &[(A, None, None)])], NOW));
        assert_eq!(f.get(V, A), both(100, 90));
        // Each time on its own: only the higher one moves.
        assert!(f.merge(&[health(V, &[(A, Some(50), Some(95))])], NOW));
        assert_eq!(f.get(V, A), both(100, 95));
        assert!(f.merge(
            &[
                health(V, &[(A, Some(200), None)]),
                health(w, &[(A, Some(7), None), (B, Some(8), None)]),
            ],
            NOW
        ));
        assert_eq!(f.get(V, A), both(200, 95));
        let loaded = HealthFloors::from_json(&f.to_json(), NOW).unwrap();
        assert_eq!(loaded, f);
        assert_eq!(loaded.get(w, A).received_all_at, Some(7));
        assert_eq!(loaded.get(w, B).received_all_at, Some(8));
    }

    #[test]
    fn a_load_that_drops_a_time_ahead_marks_the_floors_unsaved() {
        let ahead = NOW + 60 * MIN;
        let json = |at: u64| {
            format!(
                r#"{{"floors":[{{"vault":"{}","peer":"{}","received_all_at":{}}}]}}"#,
                V.to_hex(),
                A.to_hex(),
                at
            )
        };
        let f = HealthFloors::from_json(json(ahead).as_bytes(), NOW).unwrap();
        assert_eq!(f.get(V, A), Floor::default());
        assert!(f.is_unsaved(), "the file still holds the dropped time");
        let f = HealthFloors::from_json(json(NOW).as_bytes(), NOW).unwrap();
        assert!(!f.is_unsaved(), "a clean load is saved");
    }

    #[test]
    fn a_merge_that_only_drops_a_time_ahead_marks_the_floors_unsaved() {
        let ahead = NOW + 60 * MIN;
        let json = format!(
            r#"{{"floors":[{{"vault":"{}","peer":"{}","received_all_at":{}}}]}}"#,
            V.to_hex(),
            A.to_hex(),
            ahead
        );
        // Saved while the clock was ahead, loaded with that clock.
        let mut f = HealthFloors::from_json(json.as_bytes(), ahead).unwrap();
        assert_eq!(f.get(V, A).received_all_at, Some(ahead));
        f.mark_saved();
        // The clock stepped back; nothing live to take.
        assert!(f.merge(&[], NOW));
        assert_eq!(f.get(V, A), Floor::default());
        assert!(f.is_unsaved());
        let loaded = HealthFloors::from_json(&f.to_json(), NOW).unwrap();
        assert_eq!(loaded.get(V, A), Floor::default());
    }

    #[test]
    fn bad_input_is_a_schema_error() {
        assert!(matches!(
            HealthFloors::from_json(b"{not json", NOW),
            Err(Error::Schema(_))
        ));
        let json = format!(r#"{{"floors":[{{"vault":"zz","peer":"{}"}}]}}"#, A.to_hex());
        assert!(matches!(
            HealthFloors::from_json(json.as_bytes(), NOW),
            Err(Error::Schema(_))
        ));
    }

    #[test]
    fn a_time_ahead_of_the_clock_is_left_out_at_load() {
        let json = format!(
            r#"{{"floors":[{{"vault":"{v}","peer":"{a}","received_all_at":{ahead},"peer_had_all_at":{ahead}}},{{"vault":"{v}","peer":"{b}","received_all_at":{past},"peer_had_all_at":{ahead}}}]}}"#,
            v = V.to_hex(),
            a = A.to_hex(),
            b = B.to_hex(),
            ahead = NOW + 60 * MIN,
            past = NOW - 1,
        );
        let f = HealthFloors::from_json(json.as_bytes(), NOW).unwrap();
        assert_eq!(f.get(V, A), Floor::default());
        assert_eq!(
            f.get(V, B),
            Floor {
                received_all_at: Some(NOW - 1),
                peer_had_all_at: None
            }
        );
    }

    #[test]
    fn a_live_time_far_after_now_is_not_taken() {
        let mut f = HealthFloors::default();
        let far = NOW + AHEAD_LIMIT_MS + 1;
        assert!(!f.merge(&[health(V, &[(A, Some(far), Some(far))])], NOW));
        assert_eq!(f.get(V, A), Floor::default());
        assert!(f.merge(&[health(V, &[(A, Some(NOW + AHEAD_LIMIT_MS), None)])], NOW));
    }

    #[test]
    fn a_step_back_lets_a_fresh_lower_time_replace_the_saved_one() {
        let t14 = 14 * 60 * MIN;
        let t12 = 12 * 60 * MIN + MIN;
        for which in 0..2 {
            let pick = |t| {
                if which == 0 {
                    (Some(t), None)
                } else {
                    (None, Some(t))
                }
            };
            let get = |f: &HealthFloors| {
                let x = f.get(V, A);
                if which == 0 {
                    x.received_all_at
                } else {
                    x.peer_had_all_at
                }
            };
            let mut f = HealthFloors::default();
            let (r, p) = pick(t14);
            assert!(f.merge(&[health(V, &[(A, r, p)])], t14));
            f.mark_saved();
            let (r, p) = pick(t12);
            assert!(f.merge(&[health(V, &[(A, r, p)])], t12));
            assert_eq!(get(&f), Some(t12));
            assert!(f.is_unsaved());
            let loaded = HealthFloors::from_json(&f.to_json(), t12 + MIN).unwrap();
            assert_eq!(get(&loaded), Some(t12));
        }
    }

    #[test]
    fn forget_drops_a_vault() {
        let w = VaultId([2; 32]);
        let mut f = HealthFloors::default();
        f.merge(
            &[
                health(V, &[(A, Some(1), None)]),
                health(w, &[(A, None, Some(2))]),
            ],
            NOW,
        );
        f.mark_saved();
        assert!(f.forget(V));
        assert!(f.is_unsaved());
        assert_eq!(f.get(V, A), Floor::default());
        assert_eq!(f.get(w, A).peer_had_all_at, Some(2));
        f.mark_saved();
        assert!(!f.forget(V));
        assert!(!f.is_unsaved());
    }

    /// A device keeps the floors only of the vaults it holds: a vault left while the app could
    /// not run its forget (it quit) goes at the next merge or load.
    #[test]
    fn retain_vaults_drops_the_floors_of_other_vaults() {
        let (w, x) = (VaultId([2; 32]), VaultId([5; 32]));
        let mut f = HealthFloors::default();
        f.merge(
            &[
                health(V, &[(A, Some(1), None), (B, Some(3), None)]),
                health(w, &[(A, None, Some(2))]),
            ],
            NOW,
        );
        f.mark_saved();
        // `x` has no floor: listing it changes nothing.
        assert!(f.retain_vaults(&[w, x]));
        assert!(f.is_unsaved());
        assert_eq!(f.get(V, A), Floor::default());
        assert_eq!(f.get(V, B), Floor::default());
        assert_eq!(f.get(w, A).peer_had_all_at, Some(2));
        f.mark_saved();
        assert!(!f.retain_vaults(&[w]));
        assert!(!f.is_unsaved());
        assert!(f.retain_vaults(&[]));
        assert_eq!(f, HealthFloors::default());
    }
}
