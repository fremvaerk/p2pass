//! Sync health (backup node design §4.4 "Sync health API"): for each vault the sync status and
//! the forked authors, and for each other member three facts that a session proves:
//!
//! - `received_all_at`: the last time this device held every record the member had offered. A
//!   session reports it (`Observation::ReceivedAll`) when its `Done` exchange completes, and on
//!   a re-check vector of the member that names no record this device lacks.
//! - `peer_had_all_at`: the last time a vector of the member, received at that time, covered
//!   this device's own copy, which was complete and had no forked author
//!   (`Observation::PeerHadAll`, sync details design §3.2): its first vector of a session, a
//!   re-check vector, or its `Done` when the exchange completes (unlike `last_vector`; the
//!   `Done` holds once the backfill this device sent before its own `Done` reached the
//!   member). The session reads the clock before
//!   its own snapshot, and the time is that clock value. Coverage by sequence marks only: an
//!   undetected fork (two different records under one (author, seq)) still covers; the
//!   fingerprint is the identity check.
//! - `last_vector`: the last `VersionVector` of the member and when this device received it:
//!   its first vector of a session, or a re-check vector (`Observation::PeerVector`). Never a
//!   `Done` vector: a `Done` names what the sender expects to hold once the exchange is
//!   complete, not what it holds. The member holds every record of this device when
//!   `covers(&last_vector.marks, &own_vector.marks)` and the own vector is `complete`.
//!
//! Each recorded vector gets a number from a counter of the node (`PeerVector::seq`), so a
//! caller can tell which vectors came after a moment (`Node::observation_mark`) whatever the
//! wall clock did in between.
//!
//! The manager keeps the times in memory only (`HealthMap`); a restart starts with none.

use std::collections::{BTreeMap, HashMap};

use crate::core::SyncStatus;
use crate::sync::session::Observation;
use crate::{PeerId, VaultId};

/// The sync health of one vault (`Node::sync_health`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VaultHealth {
    pub vault: VaultId,
    /// As `Node::sync_status`.
    pub status: SyncStatus,
    /// The authors this device marked as forked in the vault, in peer id order.
    pub forked: Vec<PeerId>,
    /// Every valid member of the vault but this device.
    pub members: Vec<MemberHealth>,
}

/// One other member of a vault. Times are wall ms of the core clock; `None` when no session
/// since the node started reported it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MemberHealth {
    pub peer: PeerId,
    /// The device name this device knows for the member (`MemberInfo::name`).
    pub name: Option<String>,
    /// The last time this device held every record the member had offered.
    pub received_all_at: Option<u64>,
    /// The last time a vector of the member, received at that time, covered this device's own
    /// copy, which was complete and had no forked author (the member had every record of this
    /// device). Coverage by sequence marks only (see the module doc).
    pub peer_had_all_at: Option<u64>,
    /// The last `VersionVector` of the member (never a `Done` vector).
    pub last_vector: Option<PeerVector>,
}

/// A `VersionVector` of a member and when this device received it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeerVector {
    /// When this device received the vector (wall ms of the core clock), also when the session
    /// answers it later (a re-check vector waits for an empty outbound queue). For display: a
    /// step of the clock can make a later vector look older.
    pub at: u64,
    /// The number of this observation on this node: above every `seq` that the node gave
    /// before and above every `Node::observation_mark` taken before it was recorded. It starts
    /// at 1 when the node starts and lives in memory only.
    pub seq: u64,
    /// The highest contiguous `seq` per author, forked authors capped as the session caps
    /// them (`Node::own_vector`).
    pub marks: BTreeMap<PeerId, u64>,
}

/// Whether `have` holds every record that `target` names: each author with a mark above 0 in
/// `target` has at least that mark in `have`. A zero mark and no mark are the same.
pub fn covers(have: &BTreeMap<PeerId, u64>, target: &BTreeMap<PeerId, u64>) -> bool {
    target
        .iter()
        .all(|(author, mark)| *mark == 0 || have.get(author).is_some_and(|h| h >= mark))
}

/// What the sessions reported of one (vault, peer) (`HealthMap::times`).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub(crate) struct Times {
    pub(crate) received_all_at: Option<u64>,
    pub(crate) peer_had_all_at: Option<u64>,
    pub(crate) last_vector: Option<PeerVector>,
}

/// The health times of every (vault, peer), in memory only (plan call P1). The manager holds it
/// in its state.
#[derive(Default)]
pub(crate) struct HealthMap {
    seen: HashMap<(VaultId, PeerId), Times>,
    /// The `seq` of the last recorded vector; 0 before any. It only grows (also over `forget`).
    last_seq: u64,
}

impl HealthMap {
    /// Records what a session with `key.1` in `key.0` reported at `now` (wall ms). A vector
    /// gets the next `seq`. `PeerHadAll` keeps its own time (read before the session's own
    /// snapshot), not `now`, and takes no `seq`. The latest report wins.
    pub(crate) fn record(&mut self, key: (VaultId, PeerId), observation: Observation, now: u64) {
        let seen = self.seen.entry(key).or_default();
        match observation {
            Observation::PeerVector(marks) => {
                self.last_seq += 1;
                seen.last_vector = Some(PeerVector {
                    at: now,
                    seq: self.last_seq,
                    marks,
                });
            }
            Observation::ReceivedAll => seen.received_all_at = Some(now),
            Observation::PeerHadAll { at } => seen.peer_had_all_at = Some(at),
        }
    }

    /// The `seq` of the last recorded vector (0 before any): every vector recorded after this
    /// call has a higher `seq`.
    pub(crate) fn mark(&self) -> u64 {
        self.last_seq
    }

    /// The times of `peer` in `vault`; all `None` before any report.
    pub(crate) fn times(&self, vault: VaultId, peer: PeerId) -> Times {
        self.seen.get(&(vault, peer)).cloned().unwrap_or_default()
    }

    /// Drops every time of `vault` (the vault was left).
    pub(crate) fn forget(&mut self, vault: VaultId) {
        self.seen.retain(|(v, _), _| *v != vault);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_needs_every_target_mark() {
        let [a, b, c] = [1, 2, 3].map(|n| PeerId([n; 32]));
        let have = BTreeMap::from([(a, 3), (b, 1)]);
        assert!(covers(&have, &BTreeMap::from([(a, 3)])));
        assert!(covers(&have, &BTreeMap::from([(a, 2), (b, 1)])));
        assert!(!covers(&have, &BTreeMap::from([(a, 4)])));
        assert!(!covers(&have, &BTreeMap::from([(c, 1)])));
        // A zero mark and no mark are the same: anything covers them.
        for have in [have, BTreeMap::new()] {
            assert!(covers(&have, &BTreeMap::new()));
            assert!(covers(&have, &BTreeMap::from([(a, 0)])));
        }
    }

    #[test]
    fn health_map_keeps_the_last_times_and_forgets_a_vault() {
        let (v, w) = (VaultId([1; 32]), VaultId([2; 32]));
        let peer = PeerId([3; 32]);
        let marks = BTreeMap::from([(peer, 4)]);
        let mut map = HealthMap::default();
        assert_eq!(map.times(v, peer), Times::default());
        map.record((v, peer), Observation::PeerVector(marks.clone()), 10);
        map.record((v, peer), Observation::ReceivedAll, 20);
        map.record((w, peer), Observation::ReceivedAll, 30);
        map.record((v, peer), Observation::ReceivedAll, 40);
        map.record((v, peer), Observation::PeerHadAll { at: 45 }, 50);
        let vector = PeerVector {
            at: 10,
            seq: 1,
            marks,
        };
        assert_eq!(
            map.times(v, peer),
            Times {
                received_all_at: Some(40),
                peer_had_all_at: Some(45),
                last_vector: Some(vector),
            }
        );
        map.forget(v);
        assert_eq!(map.times(v, peer), Times::default());
        assert_eq!(
            map.times(w, peer),
            Times {
                received_all_at: Some(30),
                ..Times::default()
            }
        );
    }

    #[test]
    fn peer_had_all_is_kept_with_its_own_time() {
        let v = VaultId([1; 32]);
        let peer = PeerId([3; 32]);
        let mut map = HealthMap::default();
        // The time the session read before its own snapshot, not the time of the record.
        map.record((v, peer), Observation::PeerHadAll { at: 7 }, 99);
        assert_eq!(
            map.times(v, peer),
            Times {
                peer_had_all_at: Some(7),
                ..Times::default()
            }
        );
        // No number of the observation counter: the restore proof counts vectors only.
        assert_eq!(map.mark(), 0);
        // The other two times stay as they are, and the latest time wins (also a lower one,
        // after a step back of the clock).
        let marks = BTreeMap::from([(peer, 4)]);
        map.record((v, peer), Observation::PeerVector(marks.clone()), 10);
        map.record((v, peer), Observation::ReceivedAll, 20);
        map.record((v, peer), Observation::PeerHadAll { at: 5 }, 30);
        assert_eq!(map.mark(), 1);
        assert_eq!(
            map.times(v, peer),
            Times {
                received_all_at: Some(20),
                peer_had_all_at: Some(5),
                last_vector: Some(PeerVector {
                    at: 10,
                    seq: 1,
                    marks,
                }),
            }
        );
    }

    // F2: the order of the vectors is the order of their records, whatever the wall time.
    #[test]
    fn each_vector_gets_a_number_above_every_earlier_mark() {
        let (v, w) = (VaultId([1; 32]), VaultId([2; 32]));
        let (p, q) = (PeerId([3; 32]), PeerId([4; 32]));
        let marks = BTreeMap::from([(p, 1)]);
        let mut map = HealthMap::default();
        assert_eq!(map.mark(), 0);
        map.record((v, p), Observation::PeerVector(marks.clone()), 500);
        map.record((v, p), Observation::ReceivedAll, 500);
        map.record((v, p), Observation::PeerHadAll { at: 500 }, 500);
        // No vector: the mark stays.
        assert_eq!(map.mark(), 1);
        let mark = map.mark();
        // A later vector with an earlier wall time (the clock stepped back).
        map.record((w, q), Observation::PeerVector(marks.clone()), 100);
        let later = map.times(w, q).last_vector.unwrap();
        assert!(later.seq > mark && later.at < 500, "{later:?}");
        // A leave drops the times, not the count.
        map.forget(v);
        map.forget(w);
        map.record((v, p), Observation::PeerVector(marks), 100);
        assert_eq!(map.times(v, p).last_vector.unwrap().seq, 3);
        assert_eq!(map.mark(), 3);
    }
}
