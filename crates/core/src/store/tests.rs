use std::collections::BTreeMap;

use super::Store;
use crate::hlc::Hlc;
use crate::identity::DeviceIdentity;
use crate::model::{Entry, EntryBody, Secret};
use crate::record::{Record, seal};
use crate::testutil::{test_entry_id, test_identity, test_vault_id, test_vault_key};
use crate::{EntryId, Error, PeerId, VaultId};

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
    seal(
        vault,
        entry_id,
        seq,
        Hlc { wall_ms, counter },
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

fn add(store: &mut Store, r: &Record) -> bool {
    store.tx(|tx| Store::insert_record(tx, r)).unwrap()
}

fn quarantine(store: &mut Store, r: &Record) -> bool {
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
    assert!(add(&mut s, &r));
    assert!(!add(&mut s, &r));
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
    assert!(quarantine(&mut s, &r));
    assert!(!add(&mut s, &r));
    assert!(!quarantine(&mut s, &r));
    assert!(
        s.records_for_entry(r.header.vault_id, r.header.entry_id)
            .unwrap()
            .is_empty()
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

#[test]
fn records_from_includes_quarantined() {
    let (_d, mut s) = open();
    add(&mut s, &rec(1));
    quarantine(&mut s, &rec(2));
    add(&mut s, &rec(3));
    let all = s.records_from(test_vault_id(), author(), 1).unwrap();
    assert_eq!(seqs(&all), [1, 2, 3]);
    let tail = s.records_from(test_vault_id(), author(), 3).unwrap();
    assert_eq!(seqs(&tail), [3]);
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
    let vv = s.version_vector(test_vault_id()).unwrap();
    assert_eq!(vv, BTreeMap::from([(author(), 2), (other.peer_id(), 0)]));
    assert!(s.version_vector(VaultId([9; 32])).unwrap().is_empty());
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
    assert_eq!(s.members(test_vault_id()).unwrap(), [m]);
    assert!(s.members(VaultId([9; 32])).unwrap().is_empty());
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
    assert_eq!(pragma("user_version"), 1);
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
    s.conn.pragma_update(None, "user_version", 2).unwrap();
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
