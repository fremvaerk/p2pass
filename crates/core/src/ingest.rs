//! Record ingest (§4.4, §5), quarantine and unlock processing (§7, ADR 0009), and index
//! generations (§4.5).
//!
//! Records from other devices arrive through `ingest_records`, locked or unlocked: they are
//! checked (size, forked author, signature, membership, clock) and stored, never decrypted.
//! While unlocked, the entries they touch are processed at once; while locked, unlock does it.
//!
//! **Processing an entry** opens every record of the entry in `records`. A record whose
//! `vault_key_gen` this device does not hold moves to `quarantine` with reason
//! `UnknownVaultKey`; one that fails to decrypt or decode (`Record::open`: AEAD, strict
//! decode, `validate` with the id/kind coupling, header vs plaintext `entry_id`) moves there
//! with `DecryptOrParse`. So after processing, `records` holds only usable records of the
//! entry, and every "current" computation (`entry::open_current`: `get`, `delete`, `move`,
//! the `base` of a write) and every lost-version check sees the same usable rows. The highest
//! of them becomes the entry's index row if its version is above the in-memory row's (or there
//! is no row). Records of a vault this session has no key for are not processed.
//!
//! Index rows and the in-memory index change only under the store mutex of a live session
//! (`Core::is_live`), as in `commit_write`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use rusqlite::Transaction;

use crate::core::{Core, CoreEvent, Unlocked};
use crate::crypto::VaultKey;
use crate::index::{Index, IndexRow, seal_row};
use crate::members::{MemberRecord, valid_peers};
use crate::model::Entry;
use crate::record::{RECORD_LIMIT, Record};
use crate::store::{InsertOutcome, Store};
use crate::{EntryId, Error, PeerId, Result, VaultId, failpoint};

/// The only vault-key generation v1 holds for a vault (ADR 0008 adds rotation).
const HELD_VAULT_KEY_GEN: u32 = 0;

/// Why a record is in quarantine (§4.4). Stored as the exact variant name in
/// `quarantine.reason` (SQ35), never an error text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuarantineReason {
    /// The record does not decrypt, or its plaintext does not decode or validate.
    DecryptOrParse,
    /// The record names a vault-key generation this device does not hold.
    UnknownVaultKey,
}

impl QuarantineReason {
    /// The stored form.
    pub fn as_str(self) -> &'static str {
        match self {
            QuarantineReason::DecryptOrParse => "DecryptOrParse",
            QuarantineReason::UnknownVaultKey => "UnknownVaultKey",
        }
    }
}

/// What `ingest_records` stored.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct IngestReport {
    /// New records stored.
    pub stored: usize,
    /// Records already held with the same bytes, dropped silently.
    pub duplicates: usize,
}

/// The current record of one processed entry: its version and entry.
type Current = Option<((u64, u32, PeerId), Entry)>;

/// Processes one entry in `tx` (see the module docs): moves every record that is not usable
/// to quarantine and returns the highest usable one, with the number of records moved.
fn process_entry(
    tx: &Transaction,
    vault: VaultId,
    entry: EntryId,
    vk: &VaultKey,
) -> Result<(Current, usize)> {
    let mut history = Store::records_for_entry_tx(tx, vault, entry)?;
    // The `lww::current` order: version, then seq.
    history.sort_by_key(|r| Reverse((r.version(), r.header.seq)));
    let mut current = None;
    let mut moved = 0;
    for r in &history {
        let reason = if r.header.vault_key_gen != HELD_VAULT_KEY_GEN {
            Some(QuarantineReason::UnknownVaultKey)
        } else {
            match r.open(vk) {
                Ok(e) => {
                    if current.is_none() {
                        current = Some((r.version(), e));
                    }
                    None
                }
                Err(_) => Some(QuarantineReason::DecryptOrParse),
            }
        };
        if let Some(reason) = reason {
            quarantine(tx, r, reason)?;
            moved += 1;
        }
    }
    Ok((current, moved))
}

/// Moves `r` from `records` to `quarantine` in `tx`.
fn quarantine(tx: &Transaction, r: &Record, reason: QuarantineReason) -> Result<()> {
    let h = &r.header;
    Store::delete_record(tx, h.vault_id, h.author, h.seq)?;
    match Store::insert_quarantine(tx, r, reason.as_str())? {
        InsertOutcome::Inserted => Ok(()),
        _ => Err(Error::Storage("quarantined record conflicts".into())),
    }
}

/// What processing the entries of one vault changed.
struct Processed {
    /// The vault's quarantine count, if records moved there.
    quarantine_count: Option<usize>,
    /// The vault metadata row changed (a new vault name).
    meta_changed: bool,
}

impl Core {
    /// Stores member records of `vault` from a peer (§4.2) and re-validates the chain, which
    /// does not depend on record order: a record whose `added_by` is not a member yet is
    /// stored and becomes valid when that member's record arrives. Returns how many peers
    /// became valid members. Works while locked (member records are plaintext).
    ///
    /// `Error::NotFound` for a vault this device has not created or joined;
    /// `Error::InvalidMember` for a record of another vault and `Error::InvalidSignature` for a
    /// bad signature (nothing of the batch is stored then): a stored forgery would take the
    /// `(vault, member, added_by)` slot of the real record.
    // The 1B sync session calls it.
    #[allow(dead_code)]
    pub(crate) fn ingest_members(&self, vault: VaultId, recs: Vec<MemberRecord>) -> Result<usize> {
        let mut store = self.store();
        let genesis = store.vault_genesis(vault)?.ok_or(Error::NotFound)?;
        for r in &recs {
            if r.vault_id != vault {
                return Err(Error::InvalidMember);
            }
            r.verify_sig()?;
        }
        let before = valid_peers(vault, &genesis, &store.members(vault)?);
        store.tx(|tx| {
            for r in &recs {
                Store::insert_member(tx, r)?;
            }
            Ok(())
        })?;
        let after = valid_peers(vault, &genesis, &store.members(vault)?);
        Ok(after.difference(&before).count())
    }

    /// Stores records of `vault` from a peer (§4.4, §5). Each record, in order: wire size at
    /// most 65,536 bytes (`TooLarge`), of this vault (`Protocol`), author not forked here
    /// (`Forked` with the `seq` the author forked at), signature (`InvalidSignature`), author a
    /// valid member now (`UnknownAuthor`; `NotFound` for an unknown vault), stamp at most one
    /// hour ahead (`ClockTooFarAhead`; the shared clock observes the stamp and is stored),
    /// then stored: new bytes count as `stored`, the same bytes under a held
    /// `(author, seq)` as `duplicates`.
    ///
    /// The batch is one transaction: any error stores nothing of it. Different bytes under a
    /// held `(author, seq)` mean the author's identity runs on two computers (§5): the batch
    /// rolls back, the author is marked forked at that `seq` in its own transaction,
    /// `ForkDetected` goes out, and the call returns `Error::Forked { author, seq }`.
    ///
    /// While unlocked, the touched entries are processed at once under the same store lock
    /// (`QuarantineChanged` if records moved to quarantine, then `EntriesChanged`); while
    /// locked they are only stored and unlock processes them (ADR 0009). `checkpoint` (§5
    /// step 4) changes nothing here: checkpoint and backfill records are stored alike, and the
    /// contiguous marks come from `seq` alone.
    // The 1B sync session calls it.
    #[allow(dead_code)]
    pub(crate) fn ingest_records(
        &self,
        vault: VaultId,
        recs: Vec<Record>,
        checkpoint: bool,
    ) -> Result<IngestReport> {
        let _ = checkpoint;
        let mut store = self.store();
        let genesis = store.vault_genesis(vault)?.ok_or(Error::NotFound)?;
        let members = valid_peers(vault, &genesis, &store.members(vault)?);
        let forked = store.forked_authors(vault)?;
        let mut collision = None;
        let mut touched = BTreeSet::new();
        let stored = store.tx(|tx| {
            let mut report = IngestReport::default();
            for r in &recs {
                let h = &r.header;
                let size = r.wire_len();
                if size > RECORD_LIMIT {
                    return Err(Error::TooLarge {
                        size,
                        limit: RECORD_LIMIT,
                    });
                }
                if h.vault_id != vault {
                    return Err(Error::Protocol("record of another vault".into()));
                }
                if let Some(&seq) = forked.get(&h.author) {
                    return Err(Error::Forked {
                        author: h.author,
                        seq,
                    });
                }
                r.verify_sig()?;
                if !members.contains(&h.author) {
                    return Err(Error::UnknownAuthor);
                }
                self.observe(tx, h.hlc)?;
                match Store::insert_record(tx, r)? {
                    InsertOutcome::Inserted => {
                        report.stored += 1;
                        touched.insert(h.entry_id);
                    }
                    InsertOutcome::Duplicate => report.duplicates += 1,
                    InsertOutcome::Conflict { .. } => {
                        collision = Some((h.author, h.seq));
                        return Err(Error::Forked {
                            author: h.author,
                            seq: h.seq,
                        });
                    }
                }
            }
            Ok(report)
        });
        let report = match stored {
            Ok(report) => report,
            Err(e) => {
                if let Some((author, seq)) = collision {
                    store.tx(|tx| Store::mark_forked(tx, vault, author, seq))?;
                    drop(store);
                    self.broadcast(CoreEvent::ForkDetected { vault, author });
                }
                return Err(e);
            }
        };
        if touched.is_empty() {
            return Ok(report);
        }
        // Store, then state read: the lock order. A session read here is live.
        let Some(u) = self.current() else {
            return Ok(report);
        };
        let entries: Vec<EntryId> = touched.into_iter().collect();
        let processed = self.process_entries(&mut store, &u, vault, &entries)?;
        drop(store);
        self.announce(vault, &processed);
        self.broadcast(CoreEvent::EntriesChanged { vault });
        Ok(report)
    }

    /// Unlock processing (§7): in every vault this session can read, processes each entry
    /// whose highest record version in `records` is above its in-memory index row's version,
    /// or that has records but no in-memory row (never written, or its stored row did not
    /// decrypt). One transaction per vault, one entry's records in memory at a time.
    /// `QuarantineChanged` for each vault whose quarantine grew. `Error::Locked` if the
    /// session ended.
    pub(crate) fn process_on_unlock(&self) -> Result<()> {
        failpoint::hit("process_on_unlock")?;
        let u = self.current().ok_or(Error::Locked)?;
        let vaults: Vec<VaultId> = u.vault_keys().keys().copied().collect();
        for vault in vaults {
            let mut store = self.store();
            if !self.is_live(&u) {
                return Err(Error::Locked);
            }
            let heads = store.entry_heads(vault)?;
            let shown = row_versions(&u, vault);
            let stale: Vec<EntryId> = heads
                .into_iter()
                .filter(|(entry, head)| shown.get(entry).is_none_or(|row| head > row))
                .map(|(entry, _)| entry)
                .collect();
            if stale.is_empty() {
                continue;
            }
            let processed = self.process_entries(&mut store, &u, vault, &stale)?;
            drop(store);
            self.announce(vault, &processed);
        }
        Ok(())
    }

    /// Rewrites the whole index (§4.5): processes every entry of every vault this session can
    /// read and writes its row tagged `index_generation + 1`, then flips
    /// `devices.index_generation` and deletes every other row, all in one transaction, and
    /// replaces the in-memory index. An interrupted rebuild (`rebuild_before_flip`) leaves the
    /// old generation authoritative; calling it again redoes it. Rows of vaults without a key
    /// are not carried over: they are rebuilt once the key is readable.
    // Callers: an index repair action (UI phase). Tests use `rebuild_index_for_test`.
    #[allow(dead_code)]
    pub(crate) fn rebuild_index(&self) -> Result<()> {
        self.with_unlocked(|u| {
            let mut store = self.store();
            if !self.is_live(u) {
                return Err(Error::Locked);
            }
            let (key_generation, index_generation) = u.generations();
            let next = index_generation
                .checked_add(1)
                .ok_or_else(|| Error::Storage("index generation overflow".into()))?;
            let keys = u.vault_keys();
            let mut vaults: Vec<VaultId> = keys.keys().copied().collect();
            vaults.sort();
            let mut entries = Vec::with_capacity(vaults.len());
            for vault in vaults {
                entries.push((
                    vault,
                    store.entry_heads(vault)?.into_keys().collect::<Vec<_>>(),
                ));
            }
            let (index, moved) = store.tx(|tx| {
                let mut index = Index::default();
                let mut moved: BTreeMap<VaultId, usize> = BTreeMap::new();
                for (vault, ids) in &entries {
                    let vk = &keys[vault];
                    for &entry in ids {
                        let (current, n) = process_entry(tx, *vault, entry, vk)?;
                        if n > 0 {
                            *moved.entry(*vault).or_default() += n;
                        }
                        if let Some((version, e)) = current {
                            let row = IndexRow::from_entry(*vault, &e, version);
                            let blob = seal_row(&u.local_key, &row)?;
                            let tag = (key_generation, next);
                            Store::put_index_row(tx, *vault, entry, tag, version, &blob)?;
                            index.push(row);
                        }
                    }
                }
                failpoint::hit("rebuild_before_flip")?;
                Store::set_index_generation(tx, next)?;
                Store::delete_index_rows_except(tx, (key_generation, next))?;
                Ok((index, moved))
            })?;
            drop(keys);
            *u.index_mut() = index;
            u.set_index_generation(next);
            let counts = moved
                .into_keys()
                .map(|vault| Ok((vault, store.quarantine_count(vault)?)))
                .collect::<Result<Vec<_>>>()?;
            drop(store);
            for (vault, count) in counts {
                self.broadcast(CoreEvent::QuarantineChanged { vault, count });
            }
            for (vault, _) in entries {
                self.broadcast(CoreEvent::EntriesChanged { vault });
            }
            self.broadcast(CoreEvent::VaultsChanged);
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn rebuild_index_for_test(&self) -> Result<()> {
        self.rebuild_index()
    }

    /// Processes `entries` of `vault` in one transaction (module docs) and puts the changed
    /// rows in the in-memory index after the commit. The caller holds the store mutex and has
    /// checked that `u` is live. Nothing to do for a vault `u` has no key for.
    fn process_entries(
        &self,
        store: &mut Store,
        u: &Unlocked,
        vault: VaultId,
        entries: &[EntryId],
    ) -> Result<Processed> {
        let shown = row_versions(u, vault);
        let keys = u.vault_keys();
        let Some(vk) = keys.get(&vault) else {
            return Ok(Processed {
                quarantine_count: None,
                meta_changed: false,
            });
        };
        let (rows, moved) = store.tx(|tx| {
            let mut rows = Vec::new();
            let mut moved = 0;
            for &entry in entries {
                let (current, n) = process_entry(tx, vault, entry, vk)?;
                moved += n;
                let Some((version, e)) = current else {
                    continue;
                };
                if shown.get(&entry).is_some_and(|row| version <= *row) {
                    continue;
                }
                let row = IndexRow::from_entry(vault, &e, version);
                let blob = seal_row(&u.local_key, &row)?;
                Store::put_index_row(tx, vault, entry, u.generations(), version, &blob)?;
                rows.push(row);
            }
            Ok((rows, moved))
        })?;
        drop(keys);
        let meta_changed = rows.iter().any(|r| r.entry_id == EntryId::VAULT_META);
        let mut index = u.index_mut();
        for row in rows {
            index.upsert(row);
        }
        drop(index);
        let quarantine_count = if moved > 0 {
            Some(store.quarantine_count(vault)?)
        } else {
            None
        };
        Ok(Processed {
            quarantine_count,
            meta_changed,
        })
    }

    /// The events of a processing step, sent after the store mutex is released.
    fn announce(&self, vault: VaultId, processed: &Processed) {
        if let Some(count) = processed.quarantine_count {
            self.broadcast(CoreEvent::QuarantineChanged { vault, count });
        }
        if processed.meta_changed {
            self.broadcast(CoreEvent::VaultsChanged);
        }
    }
}

/// The version of each in-memory index row of `vault`.
fn row_versions(u: &Unlocked, vault: VaultId) -> HashMap<EntryId, (u64, u32, PeerId)> {
    u.index()
        .rows()
        .iter()
        .filter(|r| r.vault == vault)
        .map(|r| (r.entry_id, r.version))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use tokio::sync::broadcast;

    use super::*;
    use crate::core::CoreEvent;
    use crate::crypto::{VaultKey, random_nonce};
    use crate::entry::{FolderFilter, tombstone_of};
    use crate::hlc::Hlc;
    use crate::identity::DeviceIdentity;
    use crate::keystore::MemoryKeyStore;
    use crate::members::Role;
    use crate::model::{Entry, EntryBody, Folder, Login, Secret, SecretField, SecretValue};
    use crate::record::{RecordHeader, seal_raw, seal_unchecked};
    use crate::schema::encode_plaintext;
    use crate::store::Store;
    use crate::testutil::{
        TEST_NOW_MS, core_in, foreign_record, padded_entry, reopen, second_member, vault_key,
    };
    use crate::{EntryId, PeerId, failpoint};

    const PW: &str = "correct horse";

    struct Fixture {
        dir: tempfile::TempDir,
        c: crate::Core,
        ks: MemoryKeyStore,
        v: VaultId,
        other: DeviceIdentity,
        vk: VaultKey,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        let v = c.vault().create("Personal").unwrap();
        let other = second_member(&c, v);
        let vk = vault_key(&c, v);
        Fixture {
            dir,
            c,
            ks,
            v,
            other,
            vk,
        }
    }

    fn store_at(dir: &Path) -> Store {
        Store::open(&dir.join("p2pass.db")).unwrap()
    }

    fn hlc(wall_ms: u64) -> Hlc {
        Hlc {
            wall_ms,
            counter: 0,
        }
    }

    fn login(title: &str) -> Entry {
        Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: "user".into(),
            password: "pw".into(),
            urls: vec![],
            totp_secret: None,
            notes: String::new(),
        }))
    }

    fn titled(e: &Entry, title: &str) -> Entry {
        let mut e = e.clone();
        match &mut e.body {
            EntryBody::Login(b) => b.title = title.into(),
            EntryBody::Secret(b) => b.title = title.into(),
            EntryBody::Folder(b) => b.name = title.into(),
            _ => panic!("not used here"),
        }
        e
    }

    /// A record of `e` by the fixture's second member.
    fn theirs(
        f: &Fixture,
        e: &Entry,
        seq: u64,
        wall_ms: u64,
        base: Option<(PeerId, u64)>,
    ) -> Record {
        foreign_record(&f.other, f.v, e, hlc(wall_ms), seq, base, &f.vk)
    }

    /// Seals `e` without validation, with any `vault_key_gen` and key: records a peer may send
    /// that a valid device never writes.
    fn raw_record(
        f: &Fixture,
        e: &Entry,
        seq: u64,
        wall_ms: u64,
        vault_key_gen: u32,
        vk: &VaultKey,
    ) -> Record {
        let header = RecordHeader {
            format: 1,
            vault_id: f.v,
            entry_id: e.entry_id,
            author: f.other.peer_id(),
            seq,
            hlc: hlc(wall_ms),
            nonce: random_nonce(),
            vault_key_gen,
            base: None,
        };
        seal_raw(header, &encode_plaintext(e).unwrap(), vk, &f.other).unwrap()
    }

    fn secret_with_fields(title: &str, names: &[&str]) -> Entry {
        Entry::new(EntryBody::Secret(Secret {
            title: title.into(),
            fields: names
                .iter()
                .map(|n| SecretField {
                    name: (*n).into(),
                    value: SecretValue::Text("value".into()),
                    concealed: true,
                })
                .collect(),
            notes: String::new(),
            confirm_on_use: false,
        }))
    }

    fn titles(f: &Fixture, filter: FolderFilter) -> Vec<String> {
        f.c.entry()
            .list(f.v, filter)
            .unwrap()
            .into_iter()
            .map(|s| s.title)
            .collect()
    }

    /// Vault name → entry titles, over every vault.
    fn all_titles(c: &crate::Core) -> BTreeMap<String, Vec<String>> {
        c.vault()
            .list()
            .unwrap()
            .into_iter()
            .map(|v| {
                let t = c
                    .entry()
                    .list(v.id, FolderFilter::All)
                    .unwrap()
                    .into_iter()
                    .map(|s| s.title)
                    .collect();
                (v.name, t)
            })
            .collect()
    }

    fn drain(ev: &mut broadcast::Receiver<CoreEvent>) -> Vec<CoreEvent> {
        std::iter::from_fn(|| ev.try_recv().ok()).collect()
    }

    fn records_of(f: &Fixture, entry: EntryId) -> Vec<Record> {
        store_at(f.dir.path())
            .records_for_entry(f.v, entry)
            .unwrap()
    }

    #[test]
    fn unknown_author_rejected() {
        let f = fixture();
        let stranger = DeviceIdentity::generate();
        let e = login("x");
        let r = foreign_record(&stranger, f.v, &e, hlc(TEST_NOW_MS), 1, None, &f.vk);
        assert!(matches!(
            f.c.ingest_records(f.v, vec![r.clone()], false),
            Err(Error::UnknownAuthor)
        ));
        assert!(records_of(&f, e.entry_id).is_empty());
        // A vault this device does not know, and a record of another vault in the batch.
        assert!(matches!(
            f.c.ingest_records(VaultId([9; 32]), vec![r], false),
            Err(Error::NotFound)
        ));
        let other_vault = f.c.vault().create("Work").unwrap();
        let mine = theirs(&f, &e, 1, TEST_NOW_MS, None);
        assert!(matches!(
            f.c.ingest_records(other_vault, vec![mine], false),
            Err(Error::Protocol(_))
        ));
        assert!(records_of(&f, e.entry_id).is_empty());
    }

    #[test]
    fn oversize_record_rejected() {
        let f = fixture();
        let small = login("small");
        let big = padded_entry(EntryId::random(), 70_000);
        let header = RecordHeader {
            format: 1,
            vault_id: f.v,
            entry_id: big.entry_id,
            author: f.other.peer_id(),
            seq: 2,
            hlc: hlc(TEST_NOW_MS),
            nonce: random_nonce(),
            vault_key_gen: 0,
            base: None,
        };
        let oversize = seal_unchecked(header, &encode_plaintext(&big).unwrap(), &f.vk, &f.other);
        let batch = vec![theirs(&f, &small, 1, TEST_NOW_MS, None), oversize];
        assert!(matches!(
            f.c.ingest_records(f.v, batch, false),
            Err(Error::TooLarge { size, limit: 65_536 }) if size > 65_536
        ));
        assert!(records_of(&f, small.entry_id).is_empty());
        assert!(records_of(&f, big.entry_id).is_empty());
    }

    #[test]
    fn bad_signature_rejected() {
        let f = fixture();
        let (a, b) = (login("a"), login("b"));
        let good = theirs(&f, &a, 1, TEST_NOW_MS, None);
        let mut bad = theirs(&f, &b, 2, TEST_NOW_MS, None);
        bad.sig[0] ^= 1;
        assert!(matches!(
            f.c.ingest_records(f.v, vec![good, bad], false),
            Err(Error::InvalidSignature)
        ));
        // The whole batch rolled back.
        assert!(records_of(&f, a.entry_id).is_empty());
        assert!(records_of(&f, b.entry_id).is_empty());
        assert!(titles(&f, FolderFilter::All).is_empty());
    }

    #[test]
    fn too_far_ahead_rejected() {
        let f = fixture();
        let e = login("x");
        let ahead = theirs(&f, &e, 1, TEST_NOW_MS + 3_600_001, None);
        assert!(matches!(
            f.c.ingest_records(f.v, vec![ahead], false),
            Err(Error::ClockTooFarAhead)
        ));
        assert!(records_of(&f, e.entry_id).is_empty());
        // Exactly one hour ahead is accepted.
        let edge = theirs(&f, &e, 1, TEST_NOW_MS + 3_600_000, None);
        let report = f.c.ingest_records(f.v, vec![edge], false).unwrap();
        assert_eq!(
            report,
            IngestReport {
                stored: 1,
                duplicates: 0
            }
        );
    }

    #[test]
    fn ingest_while_locked_then_visible_after_unlock() {
        let f = fixture();
        let e = login("from peer");
        f.c.lock();
        let r = theirs(&f, &e, 1, TEST_NOW_MS - 1_000, None);
        let mut ev = f.c.events();
        let report = f.c.ingest_records(f.v, vec![r], false).unwrap();
        assert_eq!(
            report,
            IngestReport {
                stored: 1,
                duplicates: 0
            }
        );
        assert!(drain(&mut ev).is_empty(), "locked: stored only, no event");
        // Stored, but no index row yet (only the vault metadata row).
        let store = store_at(f.dir.path());
        assert_eq!(store.records_for_entry(f.v, e.entry_id).unwrap().len(), 1);
        assert_eq!(store.index_rows(0, 0).unwrap().len(), 1);
        f.c.unlock(PW).unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["from peer"]);
        assert_eq!(f.c.entry().get(f.v, e.entry_id).unwrap().body, e.body);
        assert_eq!(store.index_rows(0, 0).unwrap().len(), 2);
        // A restart reads the written row.
        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        c.unlock(PW).unwrap();
        c.with_unlocked(|u| {
            assert_eq!(u.index_skipped, 0);
            assert_eq!(u.index().len(), 2);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn quarantine_fallback_to_next_usable() {
        let f = fixture();
        let v1 = secret_with_fields("v1", &["a", "b"]);
        let mut v2 = secret_with_fields("v2", &["a", "a"]);
        v2.entry_id = v1.entry_id;
        let r1 = theirs(&f, &v1, 1, TEST_NOW_MS - 2_000, None);
        let r2 = raw_record(&f, &v2, 2, TEST_NOW_MS - 1_000, 0, &f.vk);
        f.c.lock();
        f.c.ingest_records(f.v, vec![r1, r2.clone()], false)
            .unwrap();
        let mut ev = f.c.events();
        f.c.unlock(PW).unwrap();
        let events = drain(&mut ev);
        assert!(
            matches!(
                events[..],
                [CoreEvent::QuarantineChanged { vault, count: 1 }, CoreEvent::Unlocked] if vault == f.v
            ),
            "{events:?}"
        );
        assert_eq!(f.c.entry().get(f.v, v1.entry_id).unwrap().body, v1.body);
        assert_eq!(f.c.vault().quarantine_count(f.v).unwrap(), 1);
        assert_eq!(f.c.vault().list().unwrap()[0].quarantined, 1);
        let store = store_at(f.dir.path());
        assert_eq!(
            store.quarantined(f.v).unwrap(),
            [(f.other.peer_id(), 2, "DecryptOrParse".to_string())]
        );
        // The log keeps only the usable record; marks still count the quarantined one.
        let left = store.records_for_entry(f.v, v1.entry_id).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].header.seq, 1);
        assert_eq!(store.contiguous_mark(f.v, f.other.peer_id()).unwrap(), 2);
        let listed = f.c.entry().list(f.v, FolderFilter::All).unwrap();
        assert_eq!(listed[0].title, "v1");
        assert!(!listed[0].lost_version);
        // The quarantined bytes again are a silent duplicate.
        let again = f.c.ingest_records(f.v, vec![r2], false).unwrap();
        assert_eq!(
            again,
            IngestReport {
                stored: 0,
                duplicates: 1
            }
        );
        assert_eq!(f.c.vault().quarantine_count(f.v).unwrap(), 1);
        // The next local save is based on the record get showed.
        f.c.entry().save(f.v, &titled(&v1, "mine")).unwrap();
        let newest = &records_of(&f, v1.entry_id)[0];
        assert_eq!(newest.header.base, Some((f.other.peer_id(), 1)));
    }

    #[test]
    fn quarantine_record_encrypted_under_wrong_key() {
        let f = fixture();
        let e = login("good");
        f.c.ingest_records(
            f.v,
            vec![theirs(&f, &e, 1, TEST_NOW_MS - 2_000, None)],
            false,
        )
        .unwrap();
        let mut ev = f.c.events();
        let wrong = VaultKey::from_bytes([7; 32]);
        let bad = raw_record(&f, &titled(&e, "bad"), 2, TEST_NOW_MS - 1_000, 0, &wrong);
        let report = f.c.ingest_records(f.v, vec![bad], false).unwrap();
        assert_eq!(
            report,
            IngestReport {
                stored: 1,
                duplicates: 0
            }
        );
        let events = drain(&mut ev);
        assert!(
            matches!(
                events[..],
                [
                    CoreEvent::QuarantineChanged { vault, count: 1 },
                    CoreEvent::EntriesChanged { vault: v2 }
                ] if vault == f.v && v2 == f.v
            ),
            "{events:?}"
        );
        assert_eq!(
            f.c.entry().get(f.v, e.entry_id).unwrap().body.title(),
            "good"
        );
        assert_eq!(titles(&f, FolderFilter::All), ["good"]);
        assert_eq!(
            store_at(f.dir.path()).quarantined(f.v).unwrap(),
            [(f.other.peer_id(), 2, "DecryptOrParse".to_string())]
        );
    }

    #[test]
    fn unknown_vault_key_gen_quarantined_with_own_reason() {
        let f = fixture();
        let e = login("gen 0");
        let r1 = theirs(&f, &e, 1, TEST_NOW_MS - 2_000, None);
        // Sealed with the right key, but the header names generation 1, which v1 never holds.
        let r2 = raw_record(&f, &titled(&e, "gen 1"), 2, TEST_NOW_MS - 1_000, 1, &f.vk);
        f.c.ingest_records(f.v, vec![r1, r2], false).unwrap();
        assert_eq!(
            store_at(f.dir.path()).quarantined(f.v).unwrap(),
            [(f.other.peer_id(), 2, "UnknownVaultKey".to_string())]
        );
        assert_eq!(
            f.c.entry().get(f.v, e.entry_id).unwrap().body.title(),
            "gen 0"
        );
        assert_eq!(f.c.vault().quarantine_count(f.v).unwrap(), 1);
    }

    fn folder(name: &str) -> Entry {
        Entry::new(EntryBody::Folder(Folder { name: name.into() }))
    }

    /// The item shows under "No folder", the folder is gone, and the item keeps its dangling id.
    fn assert_no_folder(f: &Fixture, item: EntryId, fid: EntryId) {
        assert_eq!(titles(f, FolderFilter::NoFolder), ["item"]);
        assert!(titles(f, FolderFilter::Folder(fid)).is_empty());
        assert!(f.c.entry().folders(f.v).unwrap().is_empty());
        assert_eq!(f.c.entry().get(f.v, item).unwrap().folder, Some(fid));
    }

    #[test]
    fn concurrent_folder_delete_and_item_move_converge_to_no_folder() {
        let me = |f: &Fixture, id: EntryId| (f.c.peer_id(), records_of(f, id)[0].header.seq);

        // Here the folder is deleted; the peer moved the item into it at the same time.
        let f = fixture();
        let work = folder("Work");
        let fid = f.c.entry().save(f.v, &work).unwrap();
        let item = login("item");
        f.c.entry().save(f.v, &item).unwrap();
        let item_base = me(&f, item.entry_id);
        f.c.entry().delete(f.v, fid).unwrap();
        let mut moved = item.clone();
        moved.folder = Some(fid);
        let r = theirs(&f, &moved, 1, TEST_NOW_MS + 1_000, Some(item_base));
        f.c.ingest_records(f.v, vec![r], false).unwrap();
        assert_no_folder(&f, item.entry_id, fid);

        // Here the item moves into the folder; the peer deleted the folder at the same time.
        let f = fixture();
        let fid = f.c.entry().save(f.v, &work).unwrap();
        let folder_base = me(&f, fid);
        let mut moved = item.clone();
        moved.folder = Some(fid);
        f.c.entry().save(f.v, &moved).unwrap();
        assert_eq!(titles(&f, FolderFilter::Folder(fid)), ["item"]);
        let tomb = tombstone_of(&work, TEST_NOW_MS + 1_000);
        let r = theirs(&f, &tomb, 1, TEST_NOW_MS + 1_000, Some(folder_base));
        f.c.ingest_records(f.v, vec![r], false).unwrap();
        assert_no_folder(&f, item.entry_id, fid);
    }

    #[test]
    fn higher_stamped_source_edit_after_move_leaves_live_copy() {
        let f = fixture();
        let target = f.c.vault().create("Work").unwrap();
        let e = login("original");
        f.c.entry().save(f.v, &e).unwrap();
        let base = (f.c.peer_id(), records_of(&f, e.entry_id)[0].header.seq);
        let copy = f.c.entry().move_to_vault(f.v, e.entry_id, target).unwrap();
        assert!(titles(&f, FolderFilter::All).is_empty());
        // The peer edited the source before it saw the move, with a higher stamp.
        let edit = theirs(
            &f,
            &titled(&e, "edited there"),
            1,
            TEST_NOW_MS + 5_000,
            Some(base),
        );
        f.c.ingest_records(f.v, vec![edit], false).unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["edited there"]);
        assert_eq!(
            f.c.entry().get(f.v, e.entry_id).unwrap().body.title(),
            "edited there"
        );
        // The copy in the target keeps the moved fields; the edit does not reach it.
        assert_eq!(
            f.c.entry().get(target, copy).unwrap().body.title(),
            "original"
        );
    }

    fn rows_of_generation(dir: &Path, g: u64) -> usize {
        store_at(dir).index_rows(0, g).unwrap().len()
    }

    #[test]
    fn interrupted_index_rebuild_is_redone() {
        let f = fixture();
        let c = &f.c;
        let work = c.vault().create("Work").unwrap();
        c.entry().save(f.v, &login("one")).unwrap();
        c.entry().save(f.v, &login("two")).unwrap();
        c.entry().save(work, &login("three")).unwrap();
        let expected = all_titles(c);
        let rows = rows_of_generation(f.dir.path(), 0);
        assert_eq!(rows, 5); // two vault metadata rows and three entries

        failpoint::arm("rebuild_before_flip");
        assert!(c.rebuild_index_for_test().is_err());
        assert_eq!(rows_of_generation(f.dir.path(), 0), rows);
        assert_eq!(rows_of_generation(f.dir.path(), 1), 0);
        assert_eq!(all_titles(c), expected);
        c.lock();
        c.unlock(PW).unwrap();
        assert_eq!(all_titles(c), expected, "old generation still consistent");

        c.rebuild_index_for_test().unwrap();
        assert_eq!(all_titles(c), expected);
        let setup = store_at(f.dir.path()).device_setup().unwrap().unwrap();
        assert_eq!(setup.index_generation, 1);
        assert_eq!(rows_of_generation(f.dir.path(), 0), 0);
        assert_eq!(rows_of_generation(f.dir.path(), 1), rows);

        // Writes after the flip use the new generation, and a restart reads it.
        c.entry().save(f.v, &login("four")).unwrap();
        assert_eq!(rows_of_generation(f.dir.path(), 1), rows + 1);
        let mut expected = expected;
        expected.get_mut("Personal").unwrap().push("four".into());
        expected.get_mut("Personal").unwrap().sort();
        assert_eq!(all_titles(c), expected);
        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        c.unlock(PW).unwrap();
        assert_eq!(all_titles(&c), expected);
    }

    #[test]
    fn hlc_observes_ingested_stamp() {
        let f = fixture();
        let seen = Hlc {
            wall_ms: TEST_NOW_MS + 10_000,
            counter: 3,
        };
        let e = login("x");
        let r = foreign_record(&f.other, f.v, &e, seen, 1, None, &f.vk);
        f.c.ingest_records(f.v, vec![r], false).unwrap();
        assert_eq!(store_at(f.dir.path()).load_clock().unwrap(), seen);
        f.c.entry().save(f.v, &titled(&e, "mine")).unwrap();
        let mine = &records_of(&f, e.entry_id)[0];
        assert_eq!(mine.header.author, f.c.peer_id());
        assert!(mine.header.hlc > seen, "{:?}", mine.header.hlc);
        assert_eq!(
            f.c.entry().get(f.v, e.entry_id).unwrap().body.title(),
            "mine"
        );

        // While locked too: the clock is shared and stored.
        f.c.lock();
        let later = Hlc {
            wall_ms: TEST_NOW_MS + 20_000,
            counter: 0,
        };
        let r = foreign_record(&f.other, f.v, &login("y"), later, 2, None, &f.vk);
        f.c.ingest_records(f.v, vec![r], false).unwrap();
        assert_eq!(store_at(f.dir.path()).load_clock().unwrap(), later);
    }

    #[test]
    fn identical_bytes_same_seq_is_silent_duplicate() {
        let f = fixture();
        let mut ev = f.c.events();
        let r = theirs(&f, &login("x"), 1, TEST_NOW_MS, None);
        let first = f.c.ingest_records(f.v, vec![r.clone()], false).unwrap();
        assert_eq!(
            first,
            IngestReport {
                stored: 1,
                duplicates: 0
            }
        );
        let again = f.c.ingest_records(f.v, vec![r.clone()], true).unwrap();
        assert_eq!(
            again,
            IngestReport {
                stored: 0,
                duplicates: 1
            }
        );
        let r2 = theirs(&f, &login("y"), 2, TEST_NOW_MS, None);
        let batch =
            f.c.ingest_records(f.v, vec![r2.clone(), r2], false)
                .unwrap();
        assert_eq!(
            batch,
            IngestReport {
                stored: 1,
                duplicates: 1
            }
        );
        assert!(
            store_at(f.dir.path())
                .forked_authors(f.v)
                .unwrap()
                .is_empty()
        );
        assert!(
            !drain(&mut ev)
                .iter()
                .any(|e| matches!(e, CoreEvent::ForkDetected { .. }))
        );
        assert_eq!(titles(&f, FolderFilter::All), ["x", "y"]);
    }

    #[test]
    fn different_bytes_same_seq_marks_author_forked() {
        let f = fixture();
        let author = f.other.peer_id();
        let a = theirs(&f, &login("a"), 1, TEST_NOW_MS, None);
        let b = theirs(&f, &login("b"), 1, TEST_NOW_MS, None);
        let c2 = theirs(&f, &login("c"), 2, TEST_NOW_MS, None);
        assert_ne!(a.record_hash(), b.record_hash());
        f.c.ingest_records(f.v, vec![a.clone()], false).unwrap();
        let mut ev = f.c.events();
        // The collision rolls back the whole batch, the seq-2 record included.
        assert!(matches!(
            f.c.ingest_records(f.v, vec![c2.clone(), b], false),
            Err(Error::Forked { author: x, seq: 1 }) if x == author
        ));
        let events = drain(&mut ev);
        assert!(
            matches!(events[..], [CoreEvent::ForkDetected { vault, author: x }] if vault == f.v && x == author),
            "{events:?}"
        );
        let store = store_at(f.dir.path());
        assert_eq!(
            store.forked_authors(f.v).unwrap(),
            BTreeMap::from([(author, 1)])
        );
        assert_eq!(
            store.records_for_entry(f.v, a.header.entry_id).unwrap(),
            [a]
        );
        assert!(
            store
                .records_for_entry(f.v, c2.header.entry_id)
                .unwrap()
                .is_empty()
        );
        // Every later record from the author is refused, with the seq it forked at.
        assert!(matches!(
            f.c.ingest_records(f.v, vec![c2], false),
            Err(Error::Forked { author: x, seq: 1 }) if x == author
        ));
        assert!(drain(&mut ev).is_empty(), "the fork is announced once");
        assert_eq!(f.c.vault().list().unwrap()[0].forked[0].peer, author);
    }

    #[test]
    fn ingest_members_counts_newly_valid_peers_in_any_order() {
        let f = fixture();
        f.c.lock();
        let (x, y) = (DeviceIdentity::generate(), DeviceIdentity::generate());
        let sign = |member: &DeviceIdentity, by: &DeviceIdentity| {
            MemberRecord::sign(
                f.v,
                member.peer_id(),
                member.enc_public(),
                Role::Full,
                hlc(1),
                by,
            )
        };
        // x is added by y before y is a member: stored, not valid yet.
        let x_by_y = sign(&x, &y);
        assert_eq!(f.c.ingest_members(f.v, vec![x_by_y.clone()]).unwrap(), 0);
        // y added by the second member makes both valid.
        assert_eq!(
            f.c.ingest_members(f.v, vec![sign(&y, &f.other)]).unwrap(),
            2
        );
        assert_eq!(f.c.ingest_members(f.v, vec![x_by_y]).unwrap(), 0);
        assert_eq!(f.c.vault().members(f.v).unwrap().len(), 4);
        // Records from the new members are accepted now.
        let r = foreign_record(&x, f.v, &login("x"), hlc(TEST_NOW_MS), 1, None, &f.vk);
        assert_eq!(f.c.ingest_records(f.v, vec![r], false).unwrap().stored, 1);

        let mut bad = sign(&DeviceIdentity::generate(), &f.other);
        bad.sig[0] ^= 1;
        assert!(matches!(
            f.c.ingest_members(f.v, vec![bad]),
            Err(Error::InvalidSignature)
        ));
        assert!(matches!(
            f.c.ingest_members(VaultId([9; 32]), vec![]),
            Err(Error::NotFound)
        ));
        let elsewhere = MemberRecord::sign(
            VaultId([9; 32]),
            x.peer_id(),
            x.enc_public(),
            Role::Full,
            hlc(1),
            &f.other,
        );
        assert!(matches!(
            f.c.ingest_members(f.v, vec![elsewhere]),
            Err(Error::InvalidMember)
        ));
        assert_eq!(f.c.vault().members(f.v).unwrap().len(), 4);
    }

    #[test]
    fn older_record_does_not_replace_newer_row() {
        let f = fixture();
        let e = login("mine");
        f.c.entry().save(f.v, &e).unwrap();
        let mut ev = f.c.events();
        let older = theirs(&f, &titled(&e, "older"), 1, TEST_NOW_MS - 5_000, None);
        f.c.ingest_records(f.v, vec![older], false).unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["mine"]);
        assert_eq!(
            f.c.entry().get(f.v, e.entry_id).unwrap().body.title(),
            "mine"
        );
        assert!(matches!(
            drain(&mut ev)[..],
            [CoreEvent::EntriesChanged { .. }]
        ));
    }

    #[test]
    fn index_row_that_does_not_decrypt_is_written_again_on_unlock() {
        let f = fixture();
        let e = login("kept");
        f.c.entry().save(f.v, &e).unwrap();
        let version = records_of(&f, e.entry_id)[0].version();
        f.c.lock();
        store_at(f.dir.path())
            .tx(|tx| Store::put_index_row(tx, f.v, e.entry_id, (0, 0), version, &[0; 64]))
            .unwrap();
        f.c.unlock(PW).unwrap();
        f.c.with_unlocked(|u| {
            assert_eq!(u.index_skipped, 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["kept"]);
        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        c.unlock(PW).unwrap();
        c.with_unlocked(|u| {
            assert_eq!(u.index_skipped, 0, "the row was written again");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn records_of_a_vault_without_its_key_are_left_alone() {
        let f = fixture();
        let e = login("x");
        let wrong = VaultKey::from_bytes([7; 32]);
        f.c.lock();
        f.c.ingest_records(
            f.v,
            vec![raw_record(&f, &e, 1, TEST_NOW_MS, 0, &wrong)],
            false,
        )
        .unwrap();
        // Damage the wrapped key: the vault is unreadable, so nothing of it is quarantined.
        store_at(f.dir.path())
            .tx(|tx| Store::put_wrapped_key(tx, f.v, 0, &[0; 72]))
            .unwrap();
        f.c.unlock(PW).unwrap();
        assert_eq!(f.c.vault().quarantine_count(f.v).unwrap(), 0);
        assert_eq!(records_of(&f, e.entry_id).len(), 1);
    }

    #[test]
    fn quarantine_reason_strings() {
        assert_eq!(QuarantineReason::DecryptOrParse.as_str(), "DecryptOrParse");
        assert_eq!(
            QuarantineReason::UnknownVaultKey.as_str(),
            "UnknownVaultKey"
        );
    }
}
