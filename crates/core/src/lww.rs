//! Per-entry last-writer-wins selection and header-only history checks (§4.4, ADR 0004).
//!
//! Nothing here decrypts. Whether a record is usable (it decrypts and parses, and is not
//! quarantined) is a predicate the caller supplies.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::record::Record;
use crate::{EntryId, PeerId, VaultId};

/// Newest known version per entry, as `(wall_ms, counter, author)`.
pub type HeadMap = BTreeMap<(VaultId, EntryId), (u64, u32, PeerId)>;

/// What the lost-version check found for one entry.
#[derive(Debug, PartialEq, Eq)]
pub enum LostVersions {
    /// No usable record is off the current record's `base` chain.
    None,
    /// The chain names a record that is not here (yet), or loops. Show no warning until backfill
    /// completes.
    Incomplete,
    /// Usable records that are neither current nor on the chain, sorted by `(author, seq)`.
    Lost(Vec<(PeerId, u64)>),
}

/// The identity of a record: `(author, seq)`. A `base` value refers to it.
fn id_of(r: &Record) -> (PeerId, u64) {
    (r.header.author, r.header.seq)
}

/// True if all records share one `(vault_id, entry_id)`.
fn one_entry(records: &[Record]) -> bool {
    records.windows(2).all(|w| {
        w[0].header.vault_id == w[1].header.vault_id && w[0].header.entry_id == w[1].header.entry_id
    })
}

/// The current record of one entry: the usable record with the highest `version()` (§4.4).
/// `seq` breaks a tie between equal versions, so the choice does not depend on input order.
/// `records` must all belong to one entry.
pub fn current(records: &[Record], usable: impl Fn(&Record) -> bool) -> Option<&Record> {
    debug_assert!(one_entry(records), "current takes records of one entry");
    records
        .iter()
        .filter(|r| usable(r))
        .max_by_key(|r| (r.version(), r.header.seq))
}

/// Per entry, the newest version in `a` or `b`. Commutative, associative and idempotent.
pub fn merge_heads(a: &HeadMap, b: &HeadMap) -> HeadMap {
    let mut out = a.clone();
    for (key, version) in b {
        out.entry(*key)
            .and_modify(|v| *v = (*v).max(*version))
            .or_insert(*version);
    }
    out
}

/// Groups of two or more records of one entry that name the same `base` (a parallel edit).
/// Records of several entries may be mixed. Records with `base == None` of one entry form a
/// group too (two concurrent first writes). Each group is sorted by `(author, seq)`; groups
/// are ordered by `(vault_id, entry_id, base)`.
pub fn parallel_edits(records: &[Record]) -> Vec<Vec<(PeerId, u64)>> {
    let mut groups: BTreeMap<_, BTreeSet<(PeerId, u64)>> = BTreeMap::new();
    for r in records {
        let h = &r.header;
        groups
            .entry((h.vault_id, h.entry_id, h.base))
            .or_default()
            .insert(id_of(r));
    }
    groups
        .into_values()
        .filter(|ids| ids.len() >= 2)
        .map(|ids| ids.into_iter().collect())
        .collect()
}

/// Finds usable versions that LWW silently discarded. `records` must all belong to one entry.
///
/// Walks `base` from the current record. Each step looks the base up by `(author, seq)` among
/// all `records`, usable or not. A missing record, or a record seen twice (a loop made by a
/// malicious author), gives `Incomplete`.
pub fn lost_versions(records: &[Record], usable: impl Fn(&Record) -> bool) -> LostVersions {
    debug_assert!(
        one_entry(records),
        "lost_versions takes records of one entry"
    );
    let Some(current) = current(records, &usable) else {
        return LostVersions::None;
    };
    let mut by_id: HashMap<(PeerId, u64), &Record> = HashMap::new();
    for r in records {
        by_id.entry(id_of(r)).or_insert(r);
    }
    let mut chain = BTreeSet::from([id_of(current)]);
    let mut base = current.header.base;
    while let Some(next) = base {
        // A repeated record means a loop; a missing one means the history is not here yet.
        let Some(record) = by_id.get(&next).filter(|_| chain.insert(next)) else {
            return LostVersions::Incomplete;
        };
        base = record.header.base;
    }
    let lost: BTreeSet<(PeerId, u64)> = records
        .iter()
        .filter(|r| usable(r))
        .map(id_of)
        .filter(|id| !chain.contains(id))
        .collect();
    if lost.is_empty() {
        LostVersions::None
    } else {
        LostVersions::Lost(lost.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::Hlc;
    use crate::identity::DeviceIdentity;
    use crate::testutil::{identity_n, padded_entry, record_with, test_entry_id};
    use proptest::prelude::*;

    fn hlc(wall_ms: u64, counter: u32) -> Hlc {
        Hlc { wall_ms, counter }
    }

    fn rec(who: &DeviceIdentity, seq: u64, wall_ms: u64, base: Option<(PeerId, u64)>) -> Record {
        record_with(
            who,
            &padded_entry(test_entry_id(), 0),
            seq,
            hlc(wall_ms, 0),
            base,
        )
    }

    fn rid(r: &Record) -> (PeerId, u64) {
        id_of(r)
    }

    fn peer_strategy() -> impl Strategy<Value = PeerId> {
        (0u8..3).prop_map(|b| PeerId([b; 32]))
    }

    fn heads() -> impl Strategy<Value = HeadMap> {
        prop::collection::btree_map(
            (0u8..3, 0u8..3).prop_map(|(v, e)| (VaultId([v; 32]), EntryId([e; 16]))),
            (0u64..4, 0u32..3, peer_strategy()),
            0..5,
        )
    }

    /// Descriptions `(author index, wall_ms, counter)` of records of one entry, plus a sort key
    /// per record that gives a delivery order.
    fn records_and_order() -> impl Strategy<Value = (Vec<(u8, u64, u32)>, Vec<u32>)> {
        prop::collection::vec((0u8..3, 0u64..5, 0u32..3), 1..8).prop_flat_map(|desc| {
            let n = desc.len();
            (Just(desc), prop::collection::vec(any::<u32>(), n))
        })
    }

    proptest! {
        #[test]
        fn merge_commutative(a in heads(), b in heads()) {
            prop_assert_eq!(merge_heads(&a, &b), merge_heads(&b, &a));
        }

        #[test]
        fn merge_associative(a in heads(), b in heads(), c in heads()) {
            prop_assert_eq!(
                merge_heads(&merge_heads(&a, &b), &c),
                merge_heads(&a, &merge_heads(&b, &c))
            );
        }

        #[test]
        fn merge_idempotent(a in heads()) {
            prop_assert_eq!(merge_heads(&a, &a), a);
        }

        #[test]
        fn merge_keeps_max_version_per_key(a in heads(), b in heads()) {
            let m = merge_heads(&a, &b);
            for (k, v) in &m {
                let best = [a.get(k), b.get(k)].into_iter().flatten().max().unwrap();
                prop_assert_eq!(v, best);
            }
            prop_assert_eq!(m.len(), a.keys().chain(b.keys()).collect::<BTreeSet<_>>().len());
        }

        #[test]
        fn any_delivery_order_same_current((desc, keys) in records_and_order()) {
            let ids: Vec<DeviceIdentity> = (1..=3).map(identity_n).collect();
            // `seq` is the position, so it is unique on (author, seq).
            let recs: Vec<Record> = desc
                .iter()
                .enumerate()
                .map(|(i, (a, w, c))| {
                    record_with(
                        &ids[*a as usize],
                        &padded_entry(test_entry_id(), 0),
                        i as u64 + 1,
                        hlc(*w, *c),
                        None,
                    )
                })
                .collect();
            let mut order: Vec<usize> = (0..recs.len()).collect();
            order.sort_by_key(|i| keys[*i]);
            let shuffled: Vec<Record> = order.iter().map(|i| recs[*i].clone()).collect();
            // Some records are unusable; the same ones in both orders.
            let usable = |r: &Record| !r.header.hlc.wall_ms.is_multiple_of(5);
            prop_assert_eq!(
                current(&recs, usable).map(rid),
                current(&shuffled, usable).map(rid)
            );
            prop_assert_eq!(
                lost_versions(&recs, usable),
                lost_versions(&shuffled, usable)
            );
        }
    }

    #[test]
    fn tombstone_wins_unless_concurrent_higher_edit() {
        // The tombstone flag is inside the ciphertext; this tests version selection only.
        let a = identity_n(1);
        let b = identity_n(2);
        let delete = rec(&a, 1, 100, None);
        let older_edit = rec(&b, 1, 90, None);
        let newer_edit = rec(&b, 2, 101, None);
        let recs = [delete.clone(), older_edit];
        assert_eq!(current(&recs, |_| true).map(rid), Some(rid(&delete)));
        let recs = [delete, newer_edit.clone()];
        assert_eq!(current(&recs, |_| true).map(rid), Some(rid(&newer_edit)));
    }

    #[test]
    fn unusable_highest_falls_back_to_next() {
        let a = identity_n(1);
        let low = rec(&a, 1, 10, None);
        let mid = rec(&a, 2, 20, None);
        let high = rec(&a, 3, 30, None);
        let recs = [low, mid.clone(), high.clone()];
        let usable = |r: &Record| r.header.hlc.wall_ms != 30;
        assert_eq!(current(&recs, usable).map(rid), Some(rid(&mid)));
        assert_eq!(current(&recs, |_| false), None);
        assert_eq!(current(&[], |_| true), None);
        assert_eq!(current(&recs, |_| true).map(rid), Some(rid(&high)));
    }

    #[test]
    fn author_breaks_a_tie_on_time() {
        let a = identity_n(1);
        let b = identity_n(2);
        let ra = rec(&a, 1, 50, None);
        let rb = rec(&b, 1, 50, None);
        let higher = if ra.header.author > rb.header.author {
            &ra
        } else {
            &rb
        };
        let recs = [ra.clone(), rb.clone()];
        assert_eq!(current(&recs, |_| true).map(rid), Some(rid(higher)));
    }

    #[test]
    fn same_base_is_parallel_edit() {
        let a = identity_n(1);
        let b = identity_n(2);
        let c = identity_n(3);
        let v0 = rec(&c, 1, 10, None);
        let v1 = rec(&a, 1, 20, Some(rid(&v0)));
        let v2 = rec(&b, 1, 21, Some(rid(&v0)));
        let groups = parallel_edits(&[v0.clone(), v2.clone(), v1.clone()]);
        let mut expected = vec![rid(&v1), rid(&v2)];
        expected.sort();
        assert_eq!(groups, vec![expected]);
    }

    #[test]
    fn linear_history_has_no_parallel_edit() {
        let a = identity_n(1);
        let v0 = rec(&a, 1, 10, None);
        let v1 = rec(&a, 2, 20, Some(rid(&v0)));
        let v2 = rec(&a, 3, 30, Some(rid(&v1)));
        assert!(parallel_edits(&[v0, v1, v2]).is_empty());
    }

    #[test]
    fn two_first_writes_are_a_parallel_group() {
        let a = identity_n(1);
        let b = identity_n(2);
        let groups = parallel_edits(&[rec(&a, 1, 10, None), rec(&b, 1, 11, None)]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 2);
    }

    #[test]
    fn parallel_edits_group_per_entry_and_base() {
        let a = identity_n(1);
        let b = identity_n(2);
        let other_entry = EntryId([0x55; 16]);
        let e1 = padded_entry(test_entry_id(), 0);
        let e2 = padded_entry(other_entry, 0);
        let base = Some((a.peer_id(), 1));
        let recs = [
            record_with(&a, &e1, 2, hlc(10, 0), base),
            record_with(&b, &e1, 1, hlc(11, 0), base),
            // Same base value, other entry: its own group, here only one record.
            record_with(&a, &e2, 3, hlc(12, 0), base),
            // Same entry, different base.
            record_with(&b, &e1, 2, hlc(13, 0), Some((b.peer_id(), 1))),
        ];
        let groups = parallel_edits(&recs);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].len(), 2);
    }

    #[test]
    fn parallel_edits_output_is_order_independent() {
        let a = identity_n(1);
        let b = identity_n(2);
        let c = identity_n(3);
        let recs = [
            rec(&a, 1, 10, None),
            rec(&b, 1, 11, None),
            rec(&c, 1, 12, Some((a.peer_id(), 1))),
            rec(&a, 2, 13, Some((a.peer_id(), 1))),
        ];
        let mut rev = recs.clone();
        rev.reverse();
        assert_eq!(parallel_edits(&recs), parallel_edits(&rev));
        assert_eq!(parallel_edits(&recs).len(), 2);
    }

    #[test]
    fn lost_version_found_off_the_chain() {
        let a = identity_n(1);
        let b = identity_n(2);
        let c = identity_n(3);
        let v0 = rec(&c, 1, 10, None);
        let v1 = rec(&a, 1, 20, Some(rid(&v0)));
        let v2 = rec(&b, 1, 21, Some(rid(&v0)));
        let v3 = rec(&b, 2, 30, Some(rid(&v2)));
        let recs = [v0, v1.clone(), v2, v3];
        assert_eq!(
            lost_versions(&recs, |_| true),
            LostVersions::Lost(vec![rid(&v1)])
        );
    }

    #[test]
    fn linear_history_has_no_lost_version() {
        let a = identity_n(1);
        let v0 = rec(&a, 1, 10, None);
        let v1 = rec(&a, 2, 20, Some(rid(&v0)));
        let v2 = rec(&a, 3, 30, Some(rid(&v1)));
        assert_eq!(lost_versions(&[v0, v1, v2], |_| true), LostVersions::None);
        assert_eq!(lost_versions(&[], |_| true), LostVersions::None);
    }

    #[test]
    fn missing_base_record_is_incomplete() {
        let a = identity_n(1);
        let b = identity_n(2);
        let v0 = rec(&a, 1, 10, None);
        let v1 = rec(&a, 2, 20, Some(rid(&v0)));
        let v2 = rec(&b, 1, 30, Some(rid(&v1)));
        // v0 has not arrived yet; a stray record exists too.
        let stray = rec(&b, 2, 5, None);
        assert_eq!(
            lost_versions(&[v1, v2, stray], |_| true),
            LostVersions::Incomplete
        );
    }

    #[test]
    fn unusable_record_is_never_reported_lost() {
        let a = identity_n(1);
        let b = identity_n(2);
        let v0 = rec(&a, 1, 10, None);
        let v1 = rec(&a, 2, 20, Some(rid(&v0)));
        let v2 = rec(&b, 1, 21, Some(rid(&v0)));
        let v3 = rec(&b, 2, 30, Some(rid(&v2)));
        let recs = [v0, v1.clone(), v2, v3];
        let usable = |r: &Record| rid(r) != rid(&v1);
        assert_eq!(lost_versions(&recs, usable), LostVersions::None);
    }

    #[test]
    fn unusable_base_on_the_chain_still_walks() {
        let a = identity_n(1);
        let b = identity_n(2);
        let v0 = rec(&a, 1, 10, None);
        let v1 = rec(&b, 1, 20, Some(rid(&v0)));
        let recs = [v0.clone(), v1];
        let usable = |r: &Record| rid(r) != rid(&v0);
        assert_eq!(lost_versions(&recs, usable), LostVersions::None);
    }

    #[test]
    fn unusable_current_walks_from_the_next_usable() {
        let a = identity_n(1);
        let b = identity_n(2);
        let v0 = rec(&a, 1, 10, None);
        let v1 = rec(&a, 2, 20, Some(rid(&v0)));
        let v2 = rec(&b, 1, 30, Some(rid(&v0)));
        let recs = [v0, v1, v2.clone()];
        // v2 is unusable, so v1 is current and v0 is on its chain.
        let usable = |r: &Record| rid(r) != rid(&v2);
        assert_eq!(lost_versions(&recs, usable), LostVersions::None);
    }

    #[test]
    fn no_usable_record_is_none() {
        let a = identity_n(1);
        assert_eq!(
            lost_versions(&[rec(&a, 1, 10, None)], |_| false),
            LostVersions::None
        );
    }

    #[test]
    fn base_cycle_terminates_as_incomplete() {
        let a = identity_n(1);
        let b = identity_n(2);
        // x bases on y and y bases on x; the ids are known up front.
        let x = rec(&a, 1, 10, Some((b.peer_id(), 1)));
        let y = rec(&b, 1, 20, Some((a.peer_id(), 1)));
        assert_eq!(
            lost_versions(&[x.clone(), y.clone()], |_| true),
            LostVersions::Incomplete
        );
        // A record that names itself.
        let z = rec(&a, 2, 30, Some((a.peer_id(), 2)));
        assert_eq!(lost_versions(&[z], |_| true), LostVersions::Incomplete);
    }

    #[test]
    fn several_lost_versions_are_sorted() {
        let a = identity_n(1);
        let b = identity_n(2);
        let c = identity_n(3);
        let d = identity_n(4);
        let v0 = rec(&d, 1, 10, None);
        let l1 = rec(&a, 1, 20, Some(rid(&v0)));
        let l2 = rec(&b, 1, 21, Some(rid(&v0)));
        let cur = rec(&c, 1, 30, Some(rid(&v0)));
        let mut expected = vec![rid(&l1), rid(&l2)];
        expected.sort();
        let recs = [cur, l2, v0, l1];
        assert_eq!(lost_versions(&recs, |_| true), LostVersions::Lost(expected));
    }
}
