use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, params};

use super::{InsertOutcome, PeerRow, SCHEMA_V1, Store};
use crate::hlc::Hlc;
use crate::identity::DeviceIdentity;
use crate::model::{Entry, EntryBody, Secret};
use crate::record::{HeaderFields, Record, seal};
use crate::testutil::{identity_n, test_entry_id, test_identity, test_vault_id, test_vault_key};
use crate::{ClientId, ClientKind, EntryId, Error, PeerId, VaultId};

fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("p2pass.db")).unwrap();
    (dir, store)
}

fn entry(id: EntryId) -> Entry {
    Entry {
        entry_id: id,
        folder: None,
        created_at: 1,
        updated_at: 1,
        deleted: false,
        body: EntryBody::Secret(Secret {
            title: "t".into(),
            fields: vec![],
            notes: String::new(),
            confirm_on_use: false,
        }),
    }
}

fn rec_by(
    vault: VaultId,
    entry_id: EntryId,
    id: &DeviceIdentity,
    seq: u64,
    wall_ms: u64,
    counter: u32,
) -> Record {
    rec_with(vault, entry_id, id, seq, Hlc { wall_ms, counter }, 0, None)
}

fn rec_with(
    vault: VaultId,
    entry_id: EntryId,
    id: &DeviceIdentity,
    seq: u64,
    hlc: Hlc,
    vault_key_gen: u32,
    base: Option<(PeerId, u64)>,
) -> Record {
    seal(
        HeaderFields {
            vault_id: vault,
            entry_id,
            seq,
            hlc,
            vault_key_gen,
            base,
        },
        &entry(entry_id),
        &test_vault_key(),
        id,
    )
    .unwrap()
}

fn rec(seq: u64) -> Record {
    rec_by(
        test_vault_id(),
        test_entry_id(),
        &test_identity(),
        seq,
        1000,
        0,
    )
}

fn add(store: &mut Store, r: &Record) -> InsertOutcome {
    store.tx(|tx| Store::insert_record(tx, r)).unwrap()
}

fn quarantine(store: &mut Store, r: &Record) -> InsertOutcome {
    store
        .tx(|tx| Store::insert_quarantine(tx, r, "bad signature"))
        .unwrap()
}

fn seqs(records: &[Record]) -> Vec<u64> {
    records.iter().map(|r| r.header.seq).collect()
}

fn author() -> PeerId {
    test_identity().peer_id()
}

#[test]
fn duplicate_author_seq_is_dropped() {
    let (_d, mut s) = open();
    let r = rec(1);
    assert_eq!(add(&mut s, &r), InsertOutcome::Inserted);
    assert_eq!(add(&mut s, &r), InsertOutcome::Duplicate);
    assert_eq!(
        s.records_for_entry(r.header.vault_id, r.header.entry_id)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn duplicate_of_a_quarantined_record_is_dropped() {
    let (_d, mut s) = open();
    let r = rec(1);
    assert_eq!(quarantine(&mut s, &r), InsertOutcome::Inserted);
    assert_eq!(add(&mut s, &r), InsertOutcome::Duplicate);
    assert_eq!(quarantine(&mut s, &r), InsertOutcome::Duplicate);
    assert!(
        s.records_for_entry(r.header.vault_id, r.header.entry_id)
            .unwrap()
            .is_empty()
    );
}

/// A record with the same `(vault, author, seq)` as `rec(seq)` and different bytes.
fn rival(seq: u64) -> Record {
    rec_by(
        test_vault_id(),
        test_entry_id(),
        &test_identity(),
        seq,
        2000,
        0,
    )
}

#[test]
fn insert_outcomes() {
    let (_d, mut s) = open();
    let r = rec(1);
    let other = rival(1);
    assert_ne!(r.to_wire(), other.to_wire());
    assert_eq!(add(&mut s, &r), InsertOutcome::Inserted);
    assert_eq!(add(&mut s, &r), InsertOutcome::Duplicate);
    assert_eq!(
        add(&mut s, &other),
        InsertOutcome::Conflict {
            existing_hash: r.record_hash()
        }
    );
    // The conflicting record is not stored, in either table, and the first one is intact.
    assert_eq!(
        s.records_from(test_vault_id(), author(), 1).unwrap().0,
        std::slice::from_ref(&r)
    );
    // The same outcome on a repeat, and a quarantine insert of the same bytes is a duplicate.
    assert_eq!(
        add(&mut s, &other),
        InsertOutcome::Conflict {
            existing_hash: r.record_hash()
        }
    );
    assert_eq!(quarantine(&mut s, &r), InsertOutcome::Duplicate);
}

#[test]
fn conflict_does_not_abort_the_transaction() {
    let (_d, mut s) = open();
    let (r, other, next) = (rec(1), rival(1), rec(2));
    s.tx(|tx| {
        assert_eq!(Store::insert_record(tx, &r)?, InsertOutcome::Inserted);
        assert!(matches!(
            Store::insert_record(tx, &other)?,
            InsertOutcome::Conflict { .. }
        ));
        assert_eq!(Store::insert_record(tx, &next)?, InsertOutcome::Inserted);
        Ok(())
    })
    .unwrap();
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 2);
}

#[test]
fn conflict_detected_against_quarantine_too() {
    let (_d, mut s) = open();
    let r = rec(1);
    let other = rival(1);
    assert_eq!(quarantine(&mut s, &r), InsertOutcome::Inserted);
    let conflict = InsertOutcome::Conflict {
        existing_hash: r.record_hash(),
    };
    // Different bytes conflict with a quarantined record, from either insert function.
    assert_eq!(add(&mut s, &other), conflict);
    assert_eq!(quarantine(&mut s, &other), conflict);
    // And a quarantine insert conflicts with a record in the log.
    let second = rec(2);
    assert_eq!(add(&mut s, &second), InsertOutcome::Inserted);
    assert_eq!(
        quarantine(&mut s, &rival(2)),
        InsertOutcome::Conflict {
            existing_hash: second.record_hash()
        }
    );
    assert_eq!(
        s.records_from(test_vault_id(), author(), 1)
            .unwrap()
            .0
            .len(),
        2
    );
}

#[test]
fn mark_forked_keeps_lowest_seq() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    assert!(s.forked_authors(v).unwrap().is_empty());
    s.tx(|tx| Store::mark_forked(tx, v, author(), 5)).unwrap();
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 5)])
    );
    s.tx(|tx| Store::mark_forked(tx, v, author(), 3)).unwrap();
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 3)])
    );
    s.tx(|tx| Store::mark_forked(tx, v, author(), 9)).unwrap();
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 3)])
    );
    // Per vault, and per author.
    let other = PeerId([9; 32]);
    s.tx(|tx| Store::mark_forked(tx, v, other, 2)).unwrap();
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 3), (other, 2)])
    );
    assert!(s.forked_authors(VaultId([8; 32])).unwrap().is_empty());
}

#[test]
fn mark_forked_keeps_other_peer_columns() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    s.tx(|tx| {
        tx.execute(
            "INSERT INTO peers (vault_id, peer_id, name) VALUES (?1, ?2, 'laptop')",
            rusqlite::params![v.0, author().0],
        )?;
        Store::mark_forked(tx, v, author(), 4)
    })
    .unwrap();
    let name: String = s
        .conn
        .query_row("SELECT name FROM peers", [], |r| r.get(0))
        .unwrap();
    assert_eq!(name, "laptop");
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 4)])
    );
}

#[test]
fn upsert_peer_seen_never_clears_fork_mark_backoff_or_stored_name() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    s.tx(|tx| {
        Store::mark_forked(tx, v, author(), 3)?;
        Store::set_peer_backoff(tx, v, author(), 4_000, 123)?;
        Store::upsert_peer_seen(tx, v, author(), Some("laptop"), Some(&[1, 2]), 10)
    })
    .unwrap();
    // `None` keeps the stored name and hint; `last_seen` moves.
    s.tx(|tx| Store::upsert_peer_seen(tx, v, author(), None, None, 20))
        .unwrap();
    assert_eq!(
        s.peer_rows(v).unwrap(),
        [PeerRow {
            peer: author(),
            name: Some("laptop".into()),
            addr_hint: Some(vec![1, 2]),
            last_seen: Some(20),
            backoff_ms: 4_000,
            next_attempt_ms: 123,
        }]
    );
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 3)])
    );
    // A new name and hint replace the stored ones; still nothing else changes.
    s.tx(|tx| Store::upsert_peer_seen(tx, v, author(), Some("desk"), Some(&[3]), 30))
        .unwrap();
    let row = s.peer_rows(v).unwrap().remove(0);
    assert_eq!(
        (row.name.as_deref(), row.addr_hint.as_deref(), row.last_seen),
        (Some("desk"), Some(&[3u8][..]), Some(30))
    );
    assert_eq!((row.backoff_ms, row.next_attempt_ms), (4_000, 123));
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 3)])
    );
    // A first sighting creates the row with no fork mark and no backoff.
    let other = PeerId([9; 32]);
    s.tx(|tx| Store::upsert_peer_seen(tx, v, other, None, None, 40))
        .unwrap();
    assert_eq!(
        s.peer_rows(v)
            .unwrap()
            .into_iter()
            .find(|r| r.peer == other)
            .unwrap(),
        PeerRow {
            peer: other,
            name: None,
            addr_hint: None,
            last_seen: Some(40),
            backoff_ms: 0,
            next_attempt_ms: 0,
        }
    );
    assert_eq!(s.forked_authors(v).unwrap().len(), 1);
}

#[test]
fn set_peer_backoff_roundtrips_through_peer_rows_and_keeps_fork_mark() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    // A row with only a fork mark: NULL backoff columns read as 0.
    s.tx(|tx| Store::mark_forked(tx, v, author(), 7)).unwrap();
    let row = s.peer_rows(v).unwrap().remove(0);
    assert_eq!(
        (row.backoff_ms, row.next_attempt_ms, row.last_seen),
        (0, 0, None)
    );
    s.tx(|tx| Store::upsert_peer_seen(tx, v, author(), Some("laptop"), None, 5))
        .unwrap();
    s.tx(|tx| Store::set_peer_backoff(tx, v, author(), 8_000, 1_700_000_005_000))
        .unwrap();
    s.tx(|tx| Store::set_peer_backoff(tx, v, author(), 16_000, 1_700_000_013_000))
        .unwrap();
    assert_eq!(
        s.peer_rows(v).unwrap(),
        [PeerRow {
            peer: author(),
            name: Some("laptop".into()),
            addr_hint: None,
            last_seen: Some(5),
            backoff_ms: 16_000,
            next_attempt_ms: 1_700_000_013_000,
        }]
    );
    assert_eq!(
        s.forked_authors(v).unwrap(),
        BTreeMap::from([(author(), 7)])
    );
    // A success stores 0; a peer with only backoff has no name. Rows are per vault.
    let other = PeerId([2; 32]);
    s.tx(|tx| {
        Store::set_peer_backoff(tx, v, author(), 0, 1_700_000_020_000)?;
        Store::set_peer_backoff(tx, v, other, 1_000, 1)
    })
    .unwrap();
    let rows = s.peer_rows(v).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].peer, other, "peer id order");
    assert_eq!((rows[0].name.clone(), rows[0].backoff_ms), (None, 1_000));
    assert_eq!(rows[1].backoff_ms, 0);
    assert!(s.peer_rows(VaultId([8; 32])).unwrap().is_empty());
}

#[test]
fn header_columns_stored() {
    let (_d, mut s) = open();
    let (v, e, a) = (test_vault_id(), test_entry_id(), test_identity());
    let base = (PeerId([6; 32]), 41);
    let hlc = Hlc {
        wall_ms: 1000,
        counter: 0,
    };
    let with_base = rec_with(v, e, &a, 1, hlc, 3, Some(base));
    let without = rec_with(
        v,
        e,
        &a,
        2,
        Hlc {
            wall_ms: 900,
            ..hlc
        },
        0,
        None,
    );
    add(&mut s, &with_base);
    add(&mut s, &without);
    let quarantined = rec_with(v, e, &a, 3, hlc, 7, Some(base));
    quarantine(&mut s, &quarantined);
    let got = s.records_for_entry(v, e).unwrap();
    assert_eq!(got, [with_base.clone(), without.clone()]);
    assert_eq!(got[0].header.vault_key_gen, 3);
    assert_eq!(got[0].header.base, Some(base));
    assert_eq!(got[1].header.base, None);
    // The columns mirror the header, and `record_hash` is the hash of the wire bytes.
    type Row = (Vec<u8>, i64, Option<Vec<u8>>, Option<i64>);
    let row = |table: &str, seq: i64| -> Row {
        s.conn
            .query_row(
                &format!(
                    "SELECT record_hash, vault_key_gen, base_author, base_seq FROM {table}
                     WHERE seq = ?1"
                ),
                [seq],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
    };
    assert_eq!(
        row("records", 1),
        (
            with_base.record_hash().to_vec(),
            3,
            Some(base.0.0.to_vec()),
            Some(41)
        )
    );
    assert_eq!(
        row("records", 2),
        (without.record_hash().to_vec(), 0, None, None)
    );
    assert_eq!(
        row("quarantine", 3),
        (
            quarantined.record_hash().to_vec(),
            7,
            Some(base.0.0.to_vec()),
            Some(41)
        )
    );
}

#[test]
fn contiguous_mark_with_gaps() {
    let (_d, mut s) = open();
    for seq in [1, 2, 4] {
        add(&mut s, &rec(seq));
    }
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 2);
    add(&mut s, &rec(3));
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 4);
}

#[test]
fn contiguous_mark_is_zero_without_seq_one() {
    let (_d, mut s) = open();
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 0);
    for seq in [2, 3] {
        add(&mut s, &rec(seq));
    }
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 0);
}

#[test]
fn contiguous_mark_counts_quarantine() {
    let (_d, mut s) = open();
    add(&mut s, &rec(1));
    quarantine(&mut s, &rec(2));
    add(&mut s, &rec(3));
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 3);
}

// F1: a record above its author's contiguous mark is a gap; the quarantine fills it too.
#[test]
fn has_gaps_finds_records_above_the_contiguous_mark() {
    let (_d, mut s) = open();
    let vault = test_vault_id();
    assert!(!s.has_gaps(vault).unwrap(), "an empty vault");
    add(&mut s, &rec(1));
    add(&mut s, &rec(2));
    assert!(!s.has_gaps(vault).unwrap());
    add(&mut s, &rec(4));
    assert!(s.has_gaps(vault).unwrap(), "seq 3 is missing");
    quarantine(&mut s, &rec(3));
    assert!(!s.has_gaps(vault).unwrap(), "the quarantine holds seq 3");
    // Another author without its seq 1.
    let other = identity_n(7);
    add(&mut s, &rec_by(vault, test_entry_id(), &other, 2, 1000, 0));
    assert!(s.has_gaps(vault).unwrap(), "the other author lacks seq 1");
    // Another vault's records do not count.
    assert!(!s.has_gaps(VaultId([0xee; 32])).unwrap());
}

#[test]
fn records_from_includes_quarantined() {
    let (_d, mut s) = open();
    add(&mut s, &rec(1));
    quarantine(&mut s, &rec(2));
    add(&mut s, &rec(3));
    let (all, _) = s.records_from(test_vault_id(), author(), 1).unwrap();
    assert_eq!(seqs(&all), [1, 2, 3]);
    let (tail, _) = s.records_from(test_vault_id(), author(), 3).unwrap();
    assert_eq!(seqs(&tail), [3]);
}

#[test]
fn records_from_skips_and_counts_undecodable_rows() {
    let (_d, mut s) = open();
    add(&mut s, &rec(1));
    add(&mut s, &rec(2));
    quarantine(&mut s, &rec(3));
    s.conn
        .execute("UPDATE records SET wire = x'00' WHERE seq = 2", [])
        .unwrap();
    s.conn
        .execute("UPDATE quarantine SET wire = x'ff' WHERE seq = 3", [])
        .unwrap();
    add(&mut s, &rec(4));
    let (records, undecodable) = s.records_from(test_vault_id(), author(), 1).unwrap();
    assert_eq!(seqs(&records), [1, 4]);
    assert_eq!(undecodable, 2);
}

/// `(entry, author, seq)` of each checkpoint record, in output order.
fn picked(s: &Store, vault: VaultId) -> Vec<(EntryId, PeerId, u64)> {
    let (records, _) = s.checkpoint_records(vault).unwrap();
    records
        .iter()
        .map(|r| (r.header.entry_id, r.header.author, r.header.seq))
        .collect()
}

#[test]
fn checkpoint_records_pick_highest_version_per_entry_over_records_and_quarantine() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    let (one, two) = (identity_n(1), identity_n(2));
    let (p1, p2) = (one.peer_id(), two.peer_id());
    let ids: Vec<EntryId> = (1..=5).map(|n| EntryId([n; 16])).collect();
    let at = |entry: usize, id: &DeviceIdentity, seq, wall, counter| {
        rec_by(v, ids[entry], id, seq, wall, counter)
    };
    // Entry 0: the newest version is in the log, an older one in quarantine.
    add(&mut s, &at(0, &one, 1, 1000, 0));
    add(&mut s, &at(0, &one, 2, 2000, 0));
    quarantine(&mut s, &at(0, &two, 1, 1500, 0));
    // Entry 1: the newest version is in quarantine.
    add(&mut s, &at(1, &one, 3, 500, 0));
    let newest_quarantined = at(1, &two, 2, 600, 0);
    quarantine(&mut s, &newest_quarantined);
    // Entry 2: same wall time, the higher counter wins.
    add(&mut s, &at(2, &one, 4, 3000, 0));
    add(&mut s, &at(2, &two, 3, 3000, 1));
    // Entry 3: same wall time and counter, the higher author wins.
    add(&mut s, &at(3, &one, 5, 4000, 7));
    add(&mut s, &at(3, &two, 4, 4000, 7));
    // Entry 4: a single record.
    add(&mut s, &at(4, &two, 5, 10, 0));
    // Another vault's records never show.
    let other = VaultId([9; 32]);
    add(&mut s, &rec_by(other, ids[0], &one, 1, 9999, 0));

    let top3 = if p1 > p2 { (p1, 5) } else { (p2, 4) };
    assert_eq!(
        picked(&s, v),
        [
            (ids[0], p1, 2),
            (ids[1], p2, 2),
            (ids[2], p2, 3),
            (ids[3], top3.0, top3.1),
            (ids[4], p2, 5),
        ]
    );
    let (records, undecodable) = s.checkpoint_records(v).unwrap();
    assert_eq!(undecodable, 0);
    // The wire form: each record is the stored one, quarantined or not.
    assert_eq!(records[1], newest_quarantined);
    assert_eq!(picked(&s, other), [(ids[0], p1, 1)]);
    assert!(picked(&s, VaultId([8; 32])).is_empty());
}

#[test]
fn checkpoint_records_count_undecodable_rows() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    let id = test_identity();
    let ids: Vec<EntryId> = (1..=4).map(|n| EntryId([n; 16])).collect();
    // Entry 0: damaged newest version in the log. Entry 1: damaged newest version in
    // quarantine. Entry 2: damaged older version, which is never read. Entry 3: intact.
    add(&mut s, &rec_by(v, ids[0], &id, 1, 100, 0));
    add(&mut s, &rec_by(v, ids[1], &id, 2, 200, 0));
    quarantine(&mut s, &rec_by(v, ids[1], &id, 3, 300, 0));
    add(&mut s, &rec_by(v, ids[2], &id, 4, 400, 0));
    add(&mut s, &rec_by(v, ids[2], &id, 5, 500, 0));
    add(&mut s, &rec_by(v, ids[3], &id, 6, 600, 0));
    s.conn
        .execute("UPDATE records SET wire = x'00' WHERE seq IN (1, 4)", [])
        .unwrap();
    s.conn
        .execute("UPDATE quarantine SET wire = x'ff' WHERE seq = 3", [])
        .unwrap();
    let (records, undecodable) = s.checkpoint_records(v).unwrap();
    assert_eq!(undecodable, 2);
    let got: Vec<(EntryId, u64)> = records
        .iter()
        .map(|r| (r.header.entry_id, r.header.seq))
        .collect();
    assert_eq!(got, [(ids[2], 5), (ids[3], 6)]);
}

#[test]
fn checkpoint_picks_the_highest_record_the_receiver_accepts() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    let (a, c) = (identity_n(1), identity_n(2));
    let (pa, pc) = (a.peer_id(), c.peer_id());
    let (e, f, g) = (EntryId([1; 16]), EntryId([2; 16]), EntryId([3; 16]));
    // Entry E: C seq 1 (older) and C seq 3 (newer).
    add(&mut s, &rec_by(v, e, &c, 1, 1000, 0));
    add(&mut s, &rec_by(v, e, &c, 3, 3000, 0));
    // Entry F: only C seq 4.
    add(&mut s, &rec_by(v, f, &c, 4, 4000, 0));
    // Entry G: A seq 1, and a quarantined C seq 5 with a higher version.
    add(&mut s, &rec_by(v, g, &a, 1, 1000, 0));
    quarantine(&mut s, &rec_by(v, g, &c, 5, 5000, 0));
    // Without a fork mark the newest version of each entry wins.
    assert_eq!(picked(&s, v), [(e, pc, 3), (f, pc, 4), (g, pc, 5)]);
    // C forked at 3: its records at seq 3 and above are left out before the pick.
    s.tx(|tx| Store::mark_forked(tx, v, pc, 3)).unwrap();
    assert_eq!(picked(&s, v), [(e, pc, 1), (g, pa, 1)]);
    let (_, undecodable) = s.checkpoint_records(v).unwrap();
    assert_eq!(undecodable, 0);
    // The fork mark of another vault changes nothing here.
    let other = VaultId([9; 32]);
    add(&mut s, &rec_by(other, e, &c, 3, 3000, 0));
    assert_eq!(picked(&s, other), [(e, pc, 3)]);
}

#[test]
fn seq_is_per_vault() {
    let (_d, mut s) = open();
    let id = test_identity();
    let (a, b) = (VaultId([1; 32]), VaultId([2; 32]));
    for seq in 1..=3 {
        add(&mut s, &rec_by(a, test_entry_id(), &id, seq, 1000, 0));
    }
    add(&mut s, &rec_by(b, test_entry_id(), &id, 1, 1000, 0));
    assert_eq!(s.contiguous_mark(a, id.peer_id()).unwrap(), 3);
    assert_eq!(s.contiguous_mark(b, id.peer_id()).unwrap(), 1);
    assert_eq!(s.tx(|tx| Store::next_seq(tx, a, id.peer_id())).unwrap(), 4);
}

#[test]
fn next_seq_starts_at_one_and_counts_quarantine() {
    let (_d, mut s) = open();
    let n = |s: &mut Store| {
        s.tx(|tx| Store::next_seq(tx, test_vault_id(), author()))
            .unwrap()
    };
    assert_eq!(n(&mut s), 1);
    add(&mut s, &rec(1));
    quarantine(&mut s, &rec(2));
    assert_eq!(n(&mut s), 3);
    assert_eq!(s.peek_next_seq(test_vault_id(), author()).unwrap(), 3);
}

#[test]
fn dismissed_lost_is_per_entry_and_idempotent() {
    let (_d, mut s) = open();
    let (v, e1, e2) = (test_vault_id(), test_entry_id(), EntryId([5; 16]));
    let (a, b) = (PeerId([1; 32]), PeerId([2; 32]));
    assert!(s.dismissed_lost(v, e1).unwrap().is_empty());
    s.tx(|tx| Store::dismiss_lost(tx, v, e1, &[(a, 3), (b, 1)]))
        .unwrap();
    s.tx(|tx| Store::dismiss_lost(tx, v, e1, &[(a, 3), (a, 4)]))
        .unwrap();
    s.tx(|tx| Store::dismiss_lost(tx, v, e2, &[(b, 9)]))
        .unwrap();
    assert_eq!(
        s.dismissed_lost(v, e1).unwrap(),
        [(a, 3), (a, 4), (b, 1)].into_iter().collect()
    );
    assert_eq!(s.dismissed_lost(v, e2).unwrap().len(), 1);
    assert!(s.dismissed_lost(VaultId([9; 32]), e1).unwrap().is_empty());
}

#[test]
fn version_vector_has_one_mark_per_author() {
    let (_d, mut s) = open();
    let other = DeviceIdentity::from_bytes(&[0x55; 64]).unwrap();
    add(&mut s, &rec(1));
    quarantine(&mut s, &rec(2));
    add(
        &mut s,
        &rec_by(test_vault_id(), test_entry_id(), &other, 2, 1000, 0),
    );
    let (vv, skipped) = s.version_vector(test_vault_id()).unwrap();
    assert_eq!(vv, BTreeMap::from([(author(), 2), (other.peer_id(), 0)]));
    assert_eq!(skipped, 0);
    assert!(s.version_vector(VaultId([9; 32])).unwrap().0.is_empty());
}

#[test]
fn version_vector_skips_and_counts_a_malformed_author() {
    let (_d, mut s) = open();
    let other = DeviceIdentity::from_bytes(&[0x55; 64]).unwrap();
    add(&mut s, &rec(1));
    add(&mut s, &rec(2));
    add(
        &mut s,
        &rec_by(test_vault_id(), test_entry_id(), &other, 1, 1000, 0),
    );
    s.conn
        .execute(
            "UPDATE records SET author = x'00' WHERE author = ?1",
            [other.peer_id().0],
        )
        .unwrap();
    assert_eq!(
        s.version_vector(test_vault_id()).unwrap(),
        (BTreeMap::from([(author(), 2)]), 1)
    );
}

#[test]
fn records_for_entry_newest_first_and_excludes_quarantine() {
    let (_d, mut s) = open();
    let a = test_identity();
    let b = DeviceIdentity::from_bytes(&[0x55; 64]).unwrap();
    let (v, e) = (test_vault_id(), test_entry_id());
    add(&mut s, &rec_by(v, e, &a, 1, 1000, 0));
    add(&mut s, &rec_by(v, e, &a, 2, 2000, 0));
    add(&mut s, &rec_by(v, e, &b, 1, 2000, 1));
    add(&mut s, &rec_by(v, EntryId([7; 16]), &a, 3, 3000, 0));
    quarantine(&mut s, &rec_by(v, e, &a, 4, 9000, 0));
    let got = s.records_for_entry(v, e).unwrap();
    let key: Vec<_> = got
        .iter()
        .map(|r| (r.header.hlc.wall_ms, r.header.hlc.counter))
        .collect();
    assert_eq!(key, [(2000, 1), (2000, 0), (1000, 0)]);
}

#[test]
fn clock_persists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p2pass.db");
    let mut s = Store::open(&path).unwrap();
    assert_eq!(s.load_clock().unwrap(), Hlc::default());
    let h = Hlc {
        wall_ms: 1_700_000_000_123,
        counter: 7,
    };
    s.tx(|tx| Store::save_clock(tx, h)).unwrap();
    let h2 = Hlc {
        wall_ms: 1_700_000_000_123,
        counter: 8,
    };
    s.tx(|tx| Store::save_clock(tx, h2)).unwrap();
    drop(s);
    assert_eq!(Store::open(&path).unwrap().load_clock().unwrap(), h2);
}

#[test]
fn vaults_and_genesis_roundtrip() {
    let (_d, mut s) = open();
    let (a, b) = (VaultId([1; 32]), VaultId([2; 32]));
    assert_eq!(s.vault_genesis(a).unwrap(), None);
    s.tx(|tx| Store::insert_vault(tx, a, author())).unwrap();
    s.tx(|tx| Store::insert_vault(tx, b, PeerId([9; 32])))
        .unwrap();
    assert_eq!(s.vault_genesis(a).unwrap(), Some(author()));
    assert_eq!(s.vault_ids().unwrap(), [a, b]);
}

/// One row in every table that holds rows of `vault`.
fn seed_vault(s: &mut Store, vault: VaultId) {
    use crate::members::{MemberRecord, Role};
    let a = test_identity();
    let b = identity_n(0x55);
    let hlc = Hlc {
        wall_ms: 10,
        counter: 0,
    };
    let entry_id = EntryId([7; 16]);
    s.tx(|tx| {
        Store::insert_vault(tx, vault, a.peer_id())?;
        Store::put_wrapped_key(tx, vault, 0, &[1, 2, 3])?;
        Store::insert_record(tx, &rec_by(vault, entry_id, &a, 1, 10, 0))?;
        Store::insert_quarantine(tx, &rec_by(vault, entry_id, &a, 2, 11, 0), "reason")?;
        Store::put_index_row(tx, vault, entry_id, (0, 0), (10, 0, a.peer_id()), &[9])?;
        let member = MemberRecord::sign(vault, b.peer_id(), b.enc_public(), Role::Full, hlc, &a);
        Store::insert_member(tx, &member)?;
        Store::upsert_peer_seen(tx, vault, b.peer_id(), Some("b"), None, 1)?;
        Store::set_allow_relay(tx, vault, true)?;
        Store::dismiss_lost(tx, vault, entry_id, &[(a.peer_id(), 5)])?;
        // A connected app that may use the vault (one client per vault, so ids differ).
        let client = ClientId([vault.0[0]; 16]);
        Store::insert_client(
            tx,
            client,
            ClientKind::Browser,
            "Chrome",
            &[vault.0[0]; 32],
            1,
            &BTreeSet::from([vault]),
        )?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn delete_vault_clears_every_table_of_that_vault_only() {
    let (_d, mut s) = open();
    let (x, y) = (VaultId([1; 32]), VaultId([2; 32]));
    seed_vault(&mut s, x);
    seed_vault(&mut s, y);
    s.tx(|tx| Store::set_setting(tx, "keep", "me")).unwrap();
    // The seed fills each of the ten tables, and no other table has a `vault_id` column.
    let before = s.vault_row_counts(y).unwrap();
    assert_eq!(
        before.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "client_vaults",
            "dismissed_lost",
            "entry_index",
            "members",
            "peers",
            "quarantine",
            "records",
            "vault_settings",
            "vaults",
            "wrapped_keys"
        ]
    );
    assert!(before.values().all(|n| *n > 0), "{before:?}");
    assert_eq!(s.vault_row_counts(x).unwrap(), before);

    s.tx(|tx| Store::delete_vault(tx, x)).unwrap();
    assert!(
        s.vault_row_counts(x).unwrap().values().all(|n| *n == 0),
        "{:?}",
        s.vault_row_counts(x)
    );
    assert_eq!(s.vault_row_counts(y).unwrap(), before, "the other vault");
    assert_eq!(s.vault_genesis(x).unwrap(), None);
    assert_eq!(s.vault_ids().unwrap(), [y]);
    assert_eq!(s.setting("keep").unwrap().as_deref(), Some("me"));
    // The vault is new again: a join inserts its row.
    assert!(
        s.tx(|tx| Store::insert_vault(tx, x, PeerId([9; 32])))
            .unwrap()
    );
    // A vault the store does not hold is not an error.
    s.tx(|tx| Store::delete_vault(tx, VaultId([8; 32])))
        .unwrap();
}

#[test]
fn members_dedupe_by_member_and_adder() {
    use crate::members::{MemberRecord, Role};
    let (_d, mut s) = open();
    let a = test_identity();
    let b = DeviceIdentity::from_bytes(&[0x55; 64]).unwrap();
    let m = MemberRecord::sign(
        test_vault_id(),
        b.peer_id(),
        b.enc_public(),
        Role::Full,
        Hlc {
            wall_ms: 5,
            counter: 0,
        },
        &a,
    );
    assert!(s.tx(|tx| Store::insert_member(tx, &m)).unwrap());
    assert!(!s.tx(|tx| Store::insert_member(tx, &m)).unwrap());
    assert_eq!(s.members(test_vault_id()).unwrap(), (vec![m], 0));
    assert!(s.members(VaultId([9; 32])).unwrap().0.is_empty());
}

#[test]
fn members_skips_and_counts_an_undecodable_wire() {
    use crate::members::{MemberRecord, Role};
    let (_d, mut s) = open();
    let a = test_identity();
    let b = DeviceIdentity::from_bytes(&[0x55; 64]).unwrap();
    let hlc = Hlc {
        wall_ms: 5,
        counter: 0,
    };
    let m_a = MemberRecord::sign(
        test_vault_id(),
        a.peer_id(),
        a.enc_public(),
        Role::Full,
        hlc,
        &a,
    );
    let m_b = MemberRecord::sign(
        test_vault_id(),
        b.peer_id(),
        b.enc_public(),
        Role::Full,
        hlc,
        &a,
    );
    s.tx(|tx| {
        Store::insert_member(tx, &m_a)?;
        Store::insert_member(tx, &m_b)
    })
    .unwrap();
    s.conn
        .execute(
            "UPDATE members SET wire = x'00' WHERE member = ?1",
            [b.peer_id().0],
        )
        .unwrap();
    assert_eq!(s.members(test_vault_id()).unwrap(), (vec![m_a], 1));
}

#[test]
fn failed_transaction_rolls_back() {
    let (_d, mut s) = open();
    let r: Result<(), Error> = s.tx(|tx| {
        Store::insert_record(tx, &rec(1))?;
        Err(Error::NotFound)
    });
    assert!(matches!(r, Err(Error::NotFound)));
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 0);
}

#[test]
fn open_sets_pragmas_and_version() {
    let (_d, s) = open();
    let pragma = |name: &str| -> i64 {
        s.conn
            .query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(pragma("user_version"), 2);
    assert_eq!(pragma("foreign_keys"), 1);
    assert_eq!(pragma("secure_delete"), 1);
    let mode: String = s
        .conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

#[test]
fn reopen_keeps_data_and_newer_database_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p2pass.db");
    let mut s = Store::open(&path).unwrap();
    add(&mut s, &rec(1));
    drop(s);
    let s = Store::open(&path).unwrap();
    assert_eq!(s.contiguous_mark(test_vault_id(), author()).unwrap(), 1);
    s.conn.pragma_update(None, "user_version", 3).unwrap();
    drop(s);
    match Store::open(&path) {
        Err(Error::Storage(m)) => assert_eq!(m, "database is newer than this app"),
        other => panic!("expected Storage error, got {:?}", other.map(|_| ())),
    }
}

#[cfg(unix)]
#[test]
fn database_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p2pass.db");
    let mut s = Store::open(&path).unwrap();
    add(&mut s, &rec(1));
    for suffix in ["", "-wal", "-shm"] {
        let p = format!("{}{suffix}", path.display());
        if let Ok(meta) = std::fs::metadata(&p) {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{p}");
        }
    }
}

fn device_setup(salt: u8) -> super::DeviceSetup {
    super::DeviceSetup {
        salt: [salt; 16],
        kdf: crate::KdfParams::TEST,
        password_check: vec![0xcc; 72],
        key_generation: 0,
        index_generation: 0,
    }
}

#[test]
fn device_setup_written_once_and_kept_with_clock_and_peer_id() {
    let (_d, mut s) = open();
    assert_eq!(s.device_setup().unwrap(), None);
    assert_eq!(s.device_peer_id().unwrap(), None);
    s.tx(|tx| Store::set_peer_id(tx, author())).unwrap();
    assert_eq!(s.device_peer_id().unwrap(), Some(author()));
    assert_eq!(s.device_setup().unwrap(), None);
    assert!(
        s.tx(|tx| Store::insert_device_setup(tx, &device_setup(1)))
            .unwrap()
    );
    assert!(
        !s.tx(|tx| Store::insert_device_setup(tx, &device_setup(2)))
            .unwrap()
    );
    let h = Hlc {
        wall_ms: 9,
        counter: 1,
    };
    s.tx(|tx| Store::save_clock(tx, h)).unwrap();
    assert_eq!(s.device_setup().unwrap(), Some(device_setup(1)));
    assert_eq!(s.load_clock().unwrap(), h);
    let peer: Vec<u8> = s
        .conn
        .query_row("SELECT peer_id FROM devices WHERE id = 1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(peer, author().0);
}

#[test]
fn device_setup_with_bad_salt_length_is_storage_error() {
    let (_d, mut s) = open();
    s.tx(|tx| Store::insert_device_setup(tx, &device_setup(1)))
        .unwrap();
    s.conn
        .execute("UPDATE devices SET salt = x'0102'", [])
        .unwrap();
    assert!(matches!(s.device_setup(), Err(Error::Storage(_))));
}

#[test]
fn wrapped_keys_by_generation() {
    let (_d, mut s) = open();
    let (a, b) = (VaultId([1; 32]), VaultId([2; 32]));
    s.tx(|tx| {
        Store::put_wrapped_key(tx, b, 0, b"wb")?;
        Store::put_wrapped_key(tx, a, 0, b"old")?;
        Store::put_wrapped_key(tx, a, 0, b"wa")?;
        Store::put_wrapped_key(tx, a, 1, b"next")
    })
    .unwrap();
    assert_eq!(
        s.wrapped_keys(0).unwrap(),
        [(a, b"wa".to_vec()), (b, b"wb".to_vec())]
    );
    assert_eq!(s.wrapped_keys(1).unwrap(), [(a, b"next".to_vec())]);
    assert!(s.wrapped_keys(2).unwrap().is_empty());
}

#[test]
fn index_rows_by_generations() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    let (e1, e2) = (EntryId([1; 16]), EntryId([2; 16]));
    let ver = (5, 0, author());
    s.tx(|tx| {
        Store::put_index_row(tx, v, e2, (0, 0), ver, b"r2")?;
        Store::put_index_row(tx, v, e1, (0, 0), ver, b"old")?;
        Store::put_index_row(tx, v, e1, (0, 0), ver, b"r1")?;
        Store::put_index_row(tx, v, e1, (0, 1), ver, b"next index")?;
        Store::put_index_row(tx, v, e1, (1, 0), ver, b"next key")
    })
    .unwrap();
    assert_eq!(
        s.index_rows(0, 0).unwrap(),
        (vec![(v, e1, b"r1".to_vec()), (v, e2, b"r2".to_vec())], 0)
    );
    assert_eq!(
        s.index_rows(0, 1).unwrap(),
        (vec![(v, e1, b"next index".to_vec())], 0)
    );
    assert_eq!(
        s.index_rows(1, 0).unwrap(),
        (vec![(v, e1, b"next key".to_vec())], 0)
    );
    let (wall, counter, a): (i64, i64, Vec<u8>) = s
        .conn
        .query_row(
            "SELECT wall_ms, counter, author FROM entry_index WHERE entry_id = ?1",
            [e2.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!((wall, counter, a), (5, 0, author().0.to_vec()));
}

#[test]
fn index_rows_skips_and_counts_a_malformed_vault_id() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    let (e1, e2) = (EntryId([1; 16]), EntryId([2; 16]));
    let ver = (5, 0, author());
    s.tx(|tx| {
        Store::put_index_row(tx, v, e1, (0, 0), ver, b"r1")?;
        Store::put_index_row(tx, v, e2, (0, 0), ver, b"r2")
    })
    .unwrap();
    s.conn
        .execute(
            "UPDATE entry_index SET vault_id = x'00' WHERE entry_id = ?1",
            [e2.0],
        )
        .unwrap();
    let (rows, skipped) = s.index_rows(0, 0).unwrap();
    assert_eq!((rows, skipped), (vec![(v, e1, b"r1".to_vec())], 1));
}

#[test]
fn index_rows_skips_and_counts_a_malformed_entry_id() {
    let (_d, mut s) = open();
    let v = test_vault_id();
    let (e1, e2) = (EntryId([1; 16]), EntryId([2; 16]));
    let ver = (5, 0, author());
    s.tx(|tx| {
        Store::put_index_row(tx, v, e1, (0, 0), ver, b"r1")?;
        Store::put_index_row(tx, v, e2, (0, 0), ver, b"r2")
    })
    .unwrap();
    s.conn
        .execute(
            "UPDATE entry_index SET entry_id = x'00' WHERE blob = x'7232'",
            [],
        )
        .unwrap();
    assert_eq!(
        s.index_rows(0, 0).unwrap(),
        (vec![(v, e1, b"r1".to_vec())], 1)
    );
}

#[test]
fn password_setup_replaced_keeps_index_generation() {
    let (_d, mut s) = open();
    let missing =
        s.tx(|tx| Store::set_password_setup(tx, &[2; 16], &crate::KdfParams::TEST, b"c", 1));
    assert!(matches!(missing, Err(Error::NeedsSetup)));
    assert_eq!(s.device_setup().unwrap(), None);
    let mut first = device_setup(1);
    first.index_generation = 4;
    s.tx(|tx| Store::insert_device_setup(tx, &first)).unwrap();
    let kdf = crate::KdfParams {
        m_kib: 16,
        t: 2,
        p: 1,
    };
    s.tx(|tx| Store::set_password_setup(tx, &[2; 16], &kdf, b"new check", 1))
        .unwrap();
    let got = s.device_setup().unwrap().unwrap();
    assert_eq!(
        got,
        super::DeviceSetup {
            salt: [2; 16],
            kdf,
            password_check: b"new check".to_vec(),
            key_generation: 1,
            index_generation: 4,
        }
    );
}

#[test]
fn password_change_deletes_wrapped_keys_of_other_generations() {
    let (_d, mut s) = open();
    let (v1, v2) = (VaultId([1; 32]), VaultId([2; 32]));
    s.tx(|tx| {
        Store::put_wrapped_key(tx, v1, 0, b"old 1")?;
        Store::put_wrapped_key(tx, v2, 0, b"old 2")?;
        Store::put_wrapped_key(tx, v1, 1, b"new 1")?;
        Store::put_wrapped_key(tx, v2, 2, b"later 2")?;
        Store::delete_wrapped_keys_except(tx, 1)
    })
    .unwrap();
    assert!(s.wrapped_keys(0).unwrap().is_empty());
    assert_eq!(s.wrapped_keys(1).unwrap(), [(v1, b"new 1".to_vec())]);
    assert!(s.wrapped_keys(2).unwrap().is_empty());
}

// Sync details §4: the fingerprint of the records a device keeps.
fn fp(s: &Store) -> crate::Fingerprint {
    s.fingerprint(test_vault_id()).unwrap()
}

fn store_with(seqs: &[u64]) -> (tempfile::TempDir, Store) {
    let (d, mut s) = open();
    for &n in seqs {
        add(&mut s, &rec(n));
    }
    (d, s)
}

#[test]
fn quarantine_rows_are_in_the_fingerprint() {
    let (_d, mut s) = store_with(&[1, 2]);
    let before = fp(&s);
    assert_eq!(before.records, 2);
    quarantine(&mut s, &rec(3));
    let after = fp(&s);
    assert_eq!(after.records, 3);
    assert_ne!(after.hash, before.hash);
    // Another vault's rows do not count.
    assert_eq!(s.fingerprint(VaultId([0xee; 32])).unwrap().records, 0);
}

#[test]
fn a_row_moved_to_quarantine_keeps_the_fingerprint() {
    let (_d, s) = store_with(&[1, 2, 3]);
    let before = fp(&s);
    s.conn
        .execute_batch(
            "INSERT INTO quarantine (vault_id, entry_id, author, seq, wall_ms, counter, wire,
                                     record_hash, vault_key_gen, reason)
                 SELECT vault_id, entry_id, author, seq, wall_ms, counter, wire, record_hash,
                        vault_key_gen, 'test' FROM records WHERE seq = 2;",
        )
        .unwrap();
    assert_eq!(fp(&s), before, "a row in both tables counts once");
    s.conn
        .execute_batch("DELETE FROM records WHERE seq = 2;")
        .unwrap();
    assert_eq!(fp(&s), before, "a moved row keeps its identity");
}

#[test]
fn damaged_wire_with_intact_columns_changes_the_fingerprint() {
    let (_d, s) = store_with(&[1, 2]);
    let before = fp(&s);
    let wire = |s: &Store| -> Vec<u8> {
        s.conn
            .query_row("SELECT wire FROM records WHERE seq = 2", [], |r| r.get(0))
            .unwrap()
    };
    let wire_before = wire(&s);
    // The last byte of `wire` changes for certain (a fixed byte can equal the old one, and the
    // signature's top byte is often 0x00); `record_hash` and every other column stay.
    s.conn
        .execute_batch(
            "UPDATE records SET wire = CAST(substr(wire, 1, length(wire) - 1) ||
                 CASE WHEN substr(wire, -1) = x'00' THEN x'01' ELSE x'00' END AS BLOB)
             WHERE seq = 2;",
        )
        .unwrap();
    assert_ne!(wire(&s), wire_before, "the stored wire really differs");
    let after = fp(&s);
    assert_eq!(after.records, before.records);
    assert_ne!(after.hash, before.hash);
}

#[test]
fn malformed_rows_go_in_with_a_marker() {
    // One store: the records are sealed with random nonces, so two stores never match.
    let (_d, s) = store_with(&[1, 2]);
    let clean = fp(&s);
    for (what, sql) in [
        (
            "a NULL wire",
            "UPDATE records SET wire = NULL WHERE seq = 2",
        ),
        (
            "a 3-byte author",
            "UPDATE records SET author = x'010203' WHERE seq = 2",
        ),
        ("a seq of 0", "UPDATE records SET seq = 0 WHERE seq = 2"),
        (
            "a TEXT wire that is not UTF-8",
            "UPDATE records SET wire = CAST(x'ff00' AS TEXT) WHERE seq = 2",
        ),
        ("a NULL seq", "UPDATE records SET seq = NULL WHERE seq = 2"),
        (
            "a NULL author",
            "UPDATE records SET author = NULL WHERE seq = 2",
        ),
    ] {
        s.conn.execute_batch("SAVEPOINT damage").unwrap();
        s.conn.execute_batch(sql).unwrap();
        let damaged = fp(&s);
        s.conn
            .execute_batch("ROLLBACK TO damage; RELEASE damage")
            .unwrap();
        assert_eq!(fp(&s), clean);
        assert_ne!(damaged.hash, clean.hash, "{what}");
        assert_eq!(damaged.records, 2, "{what}");
    }
}

#[test]
fn a_forked_suffix_and_an_undecodable_row_are_in_it() {
    let (_d, mut s) = store_with(&[1, 2]);
    let before = fp(&s);
    // A fork mark at seq 2 does not take the rows at and above it out of the set.
    s.tx(|tx| Store::mark_forked(tx, test_vault_id(), author(), 2))
        .unwrap();
    assert_eq!(fp(&s), before);
    add(&mut s, &rec(3));
    let with_suffix = fp(&s);
    assert_eq!(with_suffix.records, 3);
    assert_ne!(with_suffix.hash, before.hash);
    // A row whose wire bytes do not decode.
    s.conn
        .execute_batch("UPDATE records SET wire = x'ff00ff' WHERE seq = 3;")
        .unwrap();
    let undecodable = fp(&s);
    assert_eq!(undecodable.records, 3);
    assert_ne!(undecodable.hash, with_suffix.hash);
    assert_ne!(undecodable.hash, before.hash);
}

#[test]
fn the_fingerprint_does_not_read_record_hash() {
    let (_d, s) = store_with(&[1]);
    let before = fp(&s);
    s.conn
        .execute_batch("UPDATE records SET record_hash = zeroblob(32);")
        .unwrap();
    assert_eq!(fp(&s), before);
}

// Every SQLite type keeps its full value in the identity: different malformed cells never give
// one identity (findings G1).
#[test]
fn different_malformed_cells_give_different_identities() {
    let (_d, s) = store_with(&[1, 2]);
    let clean = fp(&s);
    let set = |sql: &str| {
        s.conn.execute_batch("SAVEPOINT damage").unwrap();
        s.conn.execute_batch(sql).unwrap();
        let f = fp(&s);
        s.conn
            .execute_batch("ROLLBACK TO damage; RELEASE damage")
            .unwrap();
        f
    };
    for (a, b) in [
        ("wire = 7", "wire = 8"),
        ("author = 7", "author = 8"),
        ("seq = x'01'", "seq = x'02'"),
        ("wire = CAST(x'6162' AS TEXT)", "wire = x'6162'"),
        ("wire = 1.5", "wire = 2.5"),
        ("author = 'ab'", "author = x'6162'"),
    ] {
        let (fa, fb) = (
            set(&format!("UPDATE records SET {a} WHERE seq = 2")),
            set(&format!("UPDATE records SET {b} WHERE seq = 2")),
        );
        assert_ne!(fa.hash, fb.hash, "{a} vs {b}");
        assert_ne!(fa.hash, clean.hash, "{a}");
        assert_eq!((fa.records, fb.records), (2, 2), "{a} vs {b}");
    }
    // Two distinct malformed rows stay two identities.
    s.conn
        .execute_batch("UPDATE records SET wire = seq;")
        .unwrap();
    assert_eq!(fp(&s).records, 2);
}

fn table_exists(s: &Store, name: &str) -> bool {
    s.conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [name],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        == 1
}

fn count(s: &Store, table: &str) -> i64 {
    s.conn
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn version_1_database_migrates_to_2_with_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("p2pass.db");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(SCHEMA_V1).unwrap();
        conn.pragma_update(None, "user_version", 1).unwrap();
        conn.execute(
            "INSERT INTO vaults (vault_id, genesis) VALUES (?1, ?2)",
            params![test_vault_id().0.to_vec(), author().0.to_vec()],
        )
        .unwrap();
    }
    let s = Store::open(&path).unwrap();
    let version: i64 = s
        .conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 2);
    assert_eq!(count(&s, "vaults"), 1);
    assert_eq!(s.vault_genesis(test_vault_id()).unwrap(), Some(author()));
    assert_eq!(count(&s, "clients"), 0);
    assert_eq!(count(&s, "client_vaults"), 0);
}

#[test]
fn fresh_database_has_client_tables() {
    let (_d, s) = open();
    assert!(table_exists(&s, "clients"));
    assert!(table_exists(&s, "client_vaults"));
}
