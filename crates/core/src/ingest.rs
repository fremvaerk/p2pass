//! Record ingest (§4.4, §5), quarantine and unlock processing (§7, ADR 0009), and index
//! generations (§4.5).
//!
//! Records from other devices arrive through `ingest_records`, locked or unlocked: they are
//! checked (size, record below the author's fork seq, signature, membership, clock) and
//! stored, never decrypted, and flagged `unprocessed`. While unlocked, the entries with
//! unprocessed records are processed at once; while locked, unlock does it. Local writes are
//! never flagged.
//!
//! **Usable** (`usable`, the one rule): the record names the vault-key generation this device
//! holds, and `Record::open` succeeds (AEAD, strict decode, `validate` with the id/kind
//! coupling, header vs plaintext `entry_id`).
//!
//! **Processing an entry** checks every record of the entry in `records`. A record that names
//! another vault-key generation moves to `quarantine` with reason `UnknownVaultKey`; one that
//! does not open moves there with `DecryptOrParse`; the unprocessed flags of the entry are
//! cleared. So after processing, `records` holds only usable records of the entry, and every
//! "current" computation (`entry::open_current`: `get`, `delete`, `move`, the `base` of a
//! write) and every lost-version check sees the same usable rows. The highest of them becomes
//! the entry's index row if its version is above the in-memory row's (or there is no row).
//! Records of a vault this session has no key for are not processed and stay flagged.
//!
//! Damage stays local: each entry is processed in its own savepoint, so an entry whose records
//! do not load is rolled back alone and stays flagged, and unlock skips a vault whose record
//! headers do not load. Both are recorded in `core::ProcessingDiagnostics`, never an unlock error.
//!
//! Index rows and the in-memory index change only under the store mutex of a live session
//! (`Core::is_live`), as in `commit_write`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

use rusqlite::Transaction;

use crate::core::{Core, CoreEvent, Unlocked};
use crate::crypto::VaultKey;
use crate::index::{Index, IndexRow, seal_row};
use crate::members::{MemberRecord, valid_peers};
use crate::model::Entry;
use crate::record::{FORMAT, RECORD_LIMIT, Record};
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

/// The one usability rule (§4.4 current state): `r` names the vault-key generation this
/// device holds and opens under `vk` (`Record::open`: decrypt, strict decode, `validate`,
/// header vs plaintext `entry_id`). `Err` is the quarantine reason of an unusable record.
/// `entry::open_current` and processing both use it.
pub(crate) fn usable(r: &Record, vk: &VaultKey) -> std::result::Result<Entry, QuarantineReason> {
    if r.header.vault_key_gen != HELD_VAULT_KEY_GEN {
        return Err(QuarantineReason::UnknownVaultKey);
    }
    r.open(vk).map_err(|_| QuarantineReason::DecryptOrParse)
}

/// What `ingest_records` did with a batch that passed every check and was stored.
#[derive(Default, Debug)]
pub struct IngestReport {
    /// New records stored.
    pub stored: usize,
    /// Records already held with the same bytes, dropped silently.
    pub duplicates: usize,
    /// `Some(e)`: the batch is stored, but processing the vault's unprocessed records after
    /// the commit failed with `e`, and no event goes out. If the processing transaction
    /// failed, the records stay flagged unprocessed and the next ingest into this vault while
    /// unlocked, or the next unlock, processes them. If only the read of the quarantine count
    /// after a committed processing step failed, the processing is done (flags cleared, index
    /// rows written) but its events are not sent.
    pub deferred: Option<Error>,
}

/// The current record of one processed entry: its version and entry.
type Current = Option<((u64, u32, PeerId), Entry)>;

/// Processes one entry in `tx` (see the module docs): moves every record that is not usable
/// to quarantine, clears the entry's unprocessed flags, and returns the highest usable record
/// with the number of records moved.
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
        match usable(r, vk) {
            Ok(e) => {
                if current.is_none() {
                    current = Some((r.version(), e));
                }
            }
            Err(reason) => {
                quarantine(tx, r, reason)?;
                moved += 1;
            }
        }
    }
    Store::mark_processed(tx, vault, entry)?;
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
    /// When that count is above 0, after the commit: `Core::members_changed` (the open sync
    /// sessions of the vault send `Members`, and `CoreEvent::VaultsChanged` goes out, on which
    /// the scheduler dials the new members).
    ///
    /// `Error::NotFound` for a vault this device has not created or joined;
    /// `Error::InvalidMember` for a record of another vault and `Error::InvalidSignature` for a
    /// bad signature (nothing of the batch is stored then): a stored forgery would take the
    /// `(vault, member, added_by)` slot of the real record.
    pub(crate) fn ingest_members(&self, vault: VaultId, recs: Vec<MemberRecord>) -> Result<usize> {
        let mut store = self.store();
        let genesis = store.vault_genesis(vault)?.ok_or(Error::NotFound)?;
        for r in &recs {
            if r.vault_id != vault {
                return Err(Error::InvalidMember);
            }
            r.verify_sig()?;
        }
        let before = valid_peers(vault, &genesis, &store.members(vault)?.0);
        store.tx(|tx| {
            for r in &recs {
                Store::insert_member(tx, r)?;
            }
            Ok(())
        })?;
        let after = valid_peers(vault, &genesis, &store.members(vault)?.0);
        drop(store);
        let added = after.difference(&before).count();
        if added > 0 {
            self.members_changed(vault);
        }
        Ok(added)
    }

    /// Stores records of `vault` from a peer (§4.4, §5). Each record, in order: wire size at
    /// most 65,536 bytes (`TooLarge`), of this vault (`Protocol`), record below the author's
    /// fork seq (`Forked` with the `seq` the author forked at; a forked author's records below
    /// it are accepted, SQ40), signature (`InvalidSignature`), author a
    /// valid member now (`UnknownAuthor`; `NotFound` for an unknown vault), stamp at most one
    /// hour ahead (`ClockTooFarAhead`; the shared clock observes the stamp and is stored),
    /// then stored and flagged unprocessed: new bytes count as `stored`, the same bytes under a
    /// held `(author, seq)` as `duplicates`.
    ///
    /// `Err` always means nothing of the batch was stored: the checks and the inserts are one
    /// transaction, and any error rolls it back. Different bytes under a held `(author, seq)`
    /// mean the author's identity runs on two computers (§5): the batch rolls back, the author
    /// is marked forked at that `seq` in its own transaction (a fork mark keeps the lowest
    /// `seq`, so a conflict below a held mark lowers it), `ForkDetected` goes out, and the
    /// call returns `Error::Forked { author, seq }`.
    ///
    /// After the commit, while unlocked, every entry of the vault with an unprocessed record
    /// (this batch's and any left from earlier) is processed under the same store lock
    /// (`QuarantineChanged` if records moved to quarantine, `VaultsChanged` if the vault
    /// metadata row changed, then `EntriesChanged`). While locked the records are only stored
    /// and unlock processes them (ADR 0009). A failure of this processing step does not undo
    /// the stored batch and is not an `Err`: it is returned in `IngestReport::deferred`, and
    /// the records stay flagged for the next processing. `checkpoint` (§5 step 4) changes
    /// nothing here: checkpoint and backfill records are stored alike, and the contiguous
    /// marks come from `seq` alone.
    pub(crate) fn ingest_records(
        &self,
        vault: VaultId,
        recs: Vec<Record>,
        checkpoint: bool,
    ) -> Result<IngestReport> {
        let _ = checkpoint;
        let mut store = self.store();
        let genesis = store.vault_genesis(vault)?.ok_or(Error::NotFound)?;
        let members = valid_peers(vault, &genesis, &store.members(vault)?.0);
        let forked = store.forked_authors(vault)?;
        let mut collision = None;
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
                // The header fields are public, so a record need not come from `from_wire`:
                // check the format and the first `seq` (1) here too.
                if h.format != FORMAT {
                    return Err(Error::Protocol("unsupported record format".into()));
                }
                if h.seq == 0 {
                    return Err(Error::Protocol("record seq 0".into()));
                }
                // A forked author's log is taken to end below its fork seq (SQ40): a record
                // below it goes on to the checks and the insert, where a conflict lowers it.
                if let Some(&fork_seq) = forked.get(&h.author)
                    && h.seq >= fork_seq
                {
                    return Err(Error::Forked {
                        author: h.author,
                        seq: fork_seq,
                    });
                }
                r.verify_sig()?;
                if !members.contains(&h.author) {
                    return Err(Error::UnknownAuthor);
                }
                self.observe(tx, h.hlc)?;
                match Store::insert_ingested(tx, r)? {
                    InsertOutcome::Inserted => report.stored += 1,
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
        let mut report = match stored {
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
        // Store, then state read: the lock order. A session read here is live.
        let Some(u) = self.current() else {
            return Ok(report);
        };
        let processed = store.unprocessed_entries(vault).and_then(|pending| {
            let entries: Vec<EntryId> = pending.into_iter().collect();
            if entries.is_empty() {
                return Ok(None);
            }
            self.process_entries(&mut store, &u, vault, &entries)
                .map(Some)
        });
        drop(store);
        match processed {
            Ok(None) => {}
            Ok(Some(processed)) => {
                self.announce(vault, &processed);
                self.broadcast(CoreEvent::EntriesChanged { vault });
            }
            Err(e) => report.deferred = Some(e),
        }
        Ok(report)
    }

    /// Unlock processing (§7): in every vault this session can read, processes each entry
    /// that has an unprocessed record, whose highest record version in `records` is above its
    /// in-memory index row's version, or that has records but no in-memory row (never written,
    /// or its stored row did not decrypt). One transaction per vault, one savepoint per entry,
    /// one entry's records in memory at a time. `QuarantineChanged` for each vault whose
    /// quarantine grew.
    ///
    /// Damage does not stop it (`ProcessingDiagnostics`): a vault whose record headers do not
    /// load is skipped (`damaged_vaults`), an entry whose processing fails is skipped
    /// (`damaged_entries`, see `process_entries`), and any other error of one vault is
    /// recorded in `unlock_errors` before the next vault. So its only error is `Error::Locked`
    /// when the session ended (and the `process_on_unlock` failpoint of tests).
    pub(crate) fn process_on_unlock(&self) -> Result<()> {
        failpoint::hit("process_on_unlock")?;
        let u = self.current().ok_or(Error::Locked)?;
        let vaults: Vec<VaultId> = u.vault_keys().keys().copied().collect();
        for vault in vaults {
            let mut store = self.store();
            if !self.is_live(&u) {
                return Err(Error::Locked);
            }
            let headers = store
                .entry_heads(vault)
                .and_then(|heads| Ok((heads, store.unprocessed_entries(vault)?)));
            let Ok((heads, mut stale)) = headers else {
                u.diagnostics().damaged_vaults.insert(vault);
                continue;
            };
            u.diagnostics().damaged_vaults.remove(&vault);
            let shown = row_versions(&u, vault);
            stale.extend(
                heads
                    .into_iter()
                    .filter(|(entry, head)| shown.get(entry).is_none_or(|row| head > row))
                    .map(|(entry, _)| entry),
            );
            let stale: Vec<EntryId> = stale.into_iter().collect();
            if stale.is_empty() {
                continue;
            }
            match self.process_entries(&mut store, &u, vault, &stale) {
                Ok(processed) => {
                    drop(store);
                    self.announce(vault, &processed);
                }
                // The vault's flags stay; the next processing step tries again.
                Err(e) => u.diagnostics().unlock_errors.push(e),
            }
        }
        Ok(())
    }

    /// Rewrites the whole index (§4.5): processes every entry of every vault this session can
    /// read and writes its row tagged `index_generation + 1`, then flips
    /// `devices.index_generation` and deletes every other row, all in one transaction, and
    /// replaces the in-memory index. An interrupted rebuild (`rebuild_before_flip`) leaves the
    /// old generation authoritative; calling it again redoes it. Rows of vaults without a key
    /// are not carried over: they are rebuilt once the key is readable.
    ///
    /// Damage does not stop it: the in-memory row of an entry whose processing fails (its
    /// savepoint rolls back), and every in-memory row of a vault whose record headers do not
    /// load, are written again under the new generation as they are, so the vault list and
    /// the entry list do not lose them. Both are recorded in `ProcessingDiagnostics`.
    // Plan 1D: the index repair action of the desktop UI calls it. Tests use
    // `rebuild_index_for_test`.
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
            // `None`: the vault's record headers do not load (damage).
            let entries: Vec<(VaultId, Option<Vec<EntryId>>)> = vaults
                .into_iter()
                .map(|v| {
                    (
                        v,
                        store.entry_heads(v).ok().map(|h| h.into_keys().collect()),
                    )
                })
                .collect();
            let tag = (key_generation, next);
            let (index, moved, failed) = store.tx(|tx| {
                let mut index = Index::default();
                let mut moved: BTreeMap<VaultId, usize> = BTreeMap::new();
                let mut failed = Vec::new();
                for (vault, ids) in &entries {
                    let vault = *vault;
                    let Some(ids) = ids else {
                        carry_rows(tx, u, tag, &mut index, |r| r.vault == vault)?;
                        continue;
                    };
                    let vk = &keys[&vault];
                    for &entry in ids {
                        let processed = Store::savepoint(tx, |tx| {
                            let (current, n) = process_entry(tx, vault, entry, vk)?;
                            let Some((version, e)) = current else {
                                return Ok((None, n));
                            };
                            let row = IndexRow::from_entry(vault, &e, version);
                            let blob = seal_row(&u.local_key(), &row)?;
                            Store::put_index_row(tx, vault, entry, tag, version, &blob)?;
                            Ok((Some(row), n))
                        })?;
                        match processed {
                            Ok((row, n)) => {
                                if n > 0 {
                                    *moved.entry(vault).or_default() += n;
                                }
                                if let Some(row) = row {
                                    index.push(row);
                                }
                            }
                            Err(_) => {
                                failed.push((vault, entry));
                                carry_rows(tx, u, tag, &mut index, |r| {
                                    r.vault == vault && r.entry_id == entry
                                })?;
                            }
                        }
                    }
                }
                failpoint::hit("rebuild_before_flip")?;
                Store::set_index_generation(tx, next)?;
                Store::delete_index_rows_except(tx, tag)?;
                Ok((index, moved, failed))
            })?;
            drop(keys);
            *u.index_mut() = index;
            u.set_index_generation(next);
            {
                let mut d = u.diagnostics();
                for (vault, ids) in &entries {
                    if ids.is_some() {
                        d.damaged_vaults.remove(vault);
                        d.damaged_entries.retain(|(v, _)| v != vault);
                    } else {
                        d.damaged_vaults.insert(*vault);
                    }
                }
                d.damaged_entries.extend(failed);
            }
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
    ///
    /// Each entry runs in its own savepoint. An entry whose processing fails (a record whose
    /// wire bytes do not decode, for example) is rolled back alone: it keeps its unprocessed
    /// flags and its index row, is listed in
    /// `ProcessingDiagnostics::damaged_entries`, and the other entries are processed. `Err` is a
    /// failure of the transaction itself.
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
        let (rows, moved, failed) = store.tx(|tx| {
            let mut rows = Vec::new();
            let mut moved = 0;
            let mut failed = Vec::new();
            for &entry in entries {
                let processed = Store::savepoint(tx, |tx| {
                    let (current, n) = process_entry(tx, vault, entry, vk)?;
                    let Some((version, e)) = current else {
                        return Ok((None, n));
                    };
                    if shown.get(&entry).is_some_and(|row| version <= *row) {
                        return Ok((None, n));
                    }
                    let row = IndexRow::from_entry(vault, &e, version);
                    let blob = seal_row(&u.local_key(), &row)?;
                    Store::put_index_row(tx, vault, entry, u.generations(), version, &blob)?;
                    Ok((Some(row), n))
                })?;
                match processed {
                    Ok((row, n)) => {
                        moved += n;
                        rows.extend(row);
                    }
                    Err(_) => failed.push(entry),
                }
            }
            failpoint::hit("process_entries")?;
            Ok((rows, moved, failed))
        })?;
        drop(keys);
        {
            let mut d = u.diagnostics();
            for entry in entries {
                d.damaged_entries.remove(&(vault, *entry));
            }
            d.damaged_entries
                .extend(failed.into_iter().map(|entry| (vault, entry)));
        }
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

/// Writes the in-memory index rows that match `keep` again, unchanged, under `tag`, and adds
/// them to `index`: the rows a rebuild cannot recompute from the records.
fn carry_rows(
    tx: &Transaction,
    u: &Unlocked,
    tag: (u64, u64),
    index: &mut Index,
    keep: impl Fn(&IndexRow) -> bool,
) -> Result<()> {
    let rows: Vec<IndexRow> = u
        .index()
        .rows()
        .iter()
        .filter(|r| keep(r))
        .cloned()
        .collect();
    for row in rows {
        let blob = seal_row(&u.local_key(), &row)?;
        Store::put_index_row(tx, row.vault, row.entry_id, tag, row.version, &blob)?;
        index.push(row);
    }
    Ok(())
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
    use std::collections::{BTreeMap, BTreeSet};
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

    /// `(stored, duplicates)` of a report whose processing did not fail.
    fn counts(r: IngestReport) -> (usize, usize) {
        assert!(r.deferred.is_none(), "{:?}", r.deferred);
        (r.stored, r.duplicates)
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
    fn other_format_or_seq_zero_rejected_before_the_signature() {
        let f = fixture();
        let (a, b) = (login("a"), login("b"));
        let good = theirs(&f, &a, 1, TEST_NOW_MS, None);
        // The header fields are public, so a caller can build these without `from_wire`.
        let mut format_2 = theirs(&f, &b, 2, TEST_NOW_MS, None);
        format_2.header.format = 2;
        assert!(matches!(
            f.c.ingest_records(f.v, vec![good.clone(), format_2], false),
            Err(Error::Protocol(m)) if m == "unsupported record format"
        ));
        let mut seq_0 = theirs(&f, &b, 2, TEST_NOW_MS, None);
        seq_0.header.seq = 0;
        assert!(matches!(
            f.c.ingest_records(f.v, vec![good, seq_0], false),
            Err(Error::Protocol(m)) if m == "record seq 0"
        ));
        assert!(records_of(&f, a.entry_id).is_empty());
        assert!(records_of(&f, b.entry_id).is_empty());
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
        assert_eq!(counts(report), (1, 0));
    }

    #[test]
    fn ingest_while_locked_then_visible_after_unlock() {
        let f = fixture();
        let e = login("from peer");
        f.c.lock();
        let r = theirs(&f, &e, 1, TEST_NOW_MS - 1_000, None);
        let mut ev = f.c.events();
        let report = f.c.ingest_records(f.v, vec![r], false).unwrap();
        assert_eq!(counts(report), (1, 0));
        assert!(drain(&mut ev).is_empty(), "locked: stored only, no event");
        // Stored and flagged, but no index row yet (only the vault metadata row).
        let store = store_at(f.dir.path());
        assert_eq!(
            store.unprocessed_entries(f.v).unwrap(),
            BTreeSet::from([e.entry_id])
        );
        assert_eq!(store.records_for_entry(f.v, e.entry_id).unwrap().len(), 1);
        assert_eq!(store.index_rows(0, 0).unwrap().0.len(), 1);
        f.c.unlock(PW).unwrap();
        assert!(store.unprocessed_entries(f.v).unwrap().is_empty());
        assert_eq!(titles(&f, FolderFilter::All), ["from peer"]);
        assert_eq!(f.c.entry().get(f.v, e.entry_id).unwrap().body, e.body);
        assert_eq!(store.index_rows(0, 0).unwrap().0.len(), 2);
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
        assert_eq!(counts(again), (0, 1));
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
        assert_eq!(counts(report), (1, 0));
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
        store_at(dir).index_rows(0, g).unwrap().0.len()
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
        assert_eq!(counts(first), (1, 0));
        let again = f.c.ingest_records(f.v, vec![r.clone()], true).unwrap();
        assert_eq!(counts(again), (0, 1));
        let r2 = theirs(&f, &login("y"), 2, TEST_NOW_MS, None);
        let batch =
            f.c.ingest_records(f.v, vec![r2.clone(), r2], false)
                .unwrap();
        assert_eq!(counts(batch), (1, 1));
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

    /// The fixture's second member forked at seq 3: a1 (seq 1) and a3 (seq 3) are held, and
    /// b3 (seq 3, other bytes) collided. Returns a1 and the event receiver subscribed before
    /// the collision.
    fn forked_at_three(f: &Fixture) -> (Record, broadcast::Receiver<CoreEvent>) {
        let author = f.other.peer_id();
        let a1 = theirs(f, &login("a1"), 1, TEST_NOW_MS, None);
        let a3 = theirs(f, &login("a3"), 3, TEST_NOW_MS, None);
        let b3 = theirs(f, &login("b3"), 3, TEST_NOW_MS, None);
        assert_eq!(
            counts(
                f.c.ingest_records(f.v, vec![a1.clone(), a3], false)
                    .unwrap()
            ),
            (2, 0)
        );
        let mut ev = f.c.events();
        assert!(matches!(
            f.c.ingest_records(f.v, vec![b3], false),
            Err(Error::Forked { author: x, seq: 3 }) if x == author
        ));
        let forks = drain(&mut ev)
            .into_iter()
            .filter(|e| matches!(e, CoreEvent::ForkDetected { .. }))
            .count();
        assert_eq!(forks, 1);
        assert_eq!(
            store_at(f.dir.path()).forked_authors(f.v).unwrap(),
            BTreeMap::from([(author, 3)])
        );
        (a1, ev)
    }

    #[test]
    fn ingest_accepts_a_forked_authors_records_below_the_fork_seq() {
        let f = fixture();
        let author = f.other.peer_id();
        let (a1, mut ev) = forked_at_three(&f);
        // A new record below the fork seq is stored, and the fork is not announced again.
        let a2 = theirs(&f, &login("a2"), 2, TEST_NOW_MS, None);
        let stored = f.c.ingest_records(f.v, vec![a2], false).unwrap();
        assert_eq!(counts(stored), (1, 0));
        // A held record below the fork seq is a silent duplicate.
        let again = f.c.ingest_records(f.v, vec![a1], false).unwrap();
        assert_eq!(counts(again), (0, 1));
        assert!(
            !drain(&mut ev)
                .iter()
                .any(|e| matches!(e, CoreEvent::ForkDetected { .. })),
            "no second ForkDetected"
        );
        assert_eq!(titles(&f, FolderFilter::All), ["a1", "a2", "a3"]);
        let store = store_at(f.dir.path());
        assert_eq!(store.contiguous_mark(f.v, author).unwrap(), 3);
        assert_eq!(
            store.forked_authors(f.v).unwrap(),
            BTreeMap::from([(author, 3)])
        );
    }

    #[test]
    fn ingest_refuses_at_and_above_the_fork_seq() {
        let f = fixture();
        let author = f.other.peer_id();
        let (_, mut ev) = forked_at_three(&f);
        let c3 = theirs(&f, &login("c3"), 3, TEST_NOW_MS, None);
        let c4 = theirs(&f, &login("c4"), 4, TEST_NOW_MS, None);
        let c2 = theirs(&f, &login("c2"), 2, TEST_NOW_MS, None);
        // Each error carries the fork seq, not the record's seq.
        for r in [&c3, &c4] {
            assert!(matches!(
                f.c.ingest_records(f.v, vec![r.clone()], false),
                Err(Error::Forked { author: x, seq: 3 }) if x == author
            ));
            assert!(records_of(&f, r.header.entry_id).is_empty());
        }
        // A batch with a record below the fork seq and one above it is rolled back whole.
        assert!(matches!(
            f.c.ingest_records(f.v, vec![c2.clone(), c4], false),
            Err(Error::Forked { author: x, seq: 3 }) if x == author
        ));
        assert!(records_of(&f, c2.header.entry_id).is_empty());
        assert!(drain(&mut ev).is_empty());
        assert_eq!(
            store_at(f.dir.path()).forked_authors(f.v).unwrap(),
            BTreeMap::from([(author, 3)])
        );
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
    fn ingest_members_announces_new_valid_peers_only() {
        let f = fixture();
        let mut changes = f.c.member_changes();
        let mut ev = f.c.events();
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
        // Stored but not valid yet (y is no member): no change.
        assert_eq!(f.c.ingest_members(f.v, vec![sign(&x, &y)]).unwrap(), 0);
        assert!(changes.try_recv().is_err());
        assert!(drain(&mut ev).is_empty());
        // Two peers become valid: one change of the vault, one `VaultsChanged`.
        assert_eq!(
            f.c.ingest_members(f.v, vec![sign(&y, &f.other)]).unwrap(),
            2
        );
        assert_eq!(changes.try_recv().unwrap(), f.v);
        assert!(changes.try_recv().is_err());
        assert!(matches!(drain(&mut ev)[..], [CoreEvent::VaultsChanged]));
        // Records already held, and a refused batch: nothing.
        assert_eq!(
            f.c.ingest_members(f.v, vec![sign(&y, &f.other)]).unwrap(),
            0
        );
        let mut bad = sign(&DeviceIdentity::generate(), &f.other);
        bad.sig[0] ^= 1;
        assert!(f.c.ingest_members(f.v, vec![bad]).is_err());
        assert!(changes.try_recv().is_err());
        assert!(drain(&mut ev).is_empty());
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
    fn index_row_with_malformed_id_is_skipped_counted_and_written_again_on_unlock() {
        let f = fixture();
        let e = login("kept");
        f.c.entry().save(f.v, &e).unwrap();
        f.c.lock();
        // Only the row of `kept` is damaged: the `VaultMeta` row stays good.
        rusqlite::Connection::open(f.dir.path().join("p2pass.db"))
            .unwrap()
            .execute(
                "UPDATE entry_index SET vault_id = x'00' WHERE entry_id = ?1",
                [e.entry_id.0],
            )
            .unwrap();
        f.c.unlock(PW).unwrap();
        f.c.with_unlocked(|u| {
            assert_eq!(u.index_skipped, 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["kept"]);
        // The damaged row has another primary key, so `process_on_unlock` added a new good row
        // and the damaged one stays until `change_password` or `rebuild_index` deletes the old
        // generation: it is counted again on every reopen.
        let (rows, damaged) = store_at(f.dir.path()).index_rows(0, 0).unwrap();
        assert_eq!(damaged, 1);
        assert!(
            rows.iter().any(|(v, id, _)| (*v, *id) == (f.v, e.entry_id)),
            "a good row of `kept` was written again"
        );
        drop(f.c);
        let c = reopen(f.dir.path(), &f.ks);
        c.unlock(PW).unwrap();
        c.with_unlocked(|u| {
            assert_eq!(u.index_skipped, 1);
            Ok(())
        })
        .unwrap();
        assert_eq!(c.entry().get(f.v, e.entry_id).unwrap().body.title(), "kept");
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

    #[test]
    fn lower_version_unusable_record_ingested_while_locked_is_quarantined_at_unlock() {
        let f = fixture();
        let e = login("current");
        f.c.entry().save(f.v, &e).unwrap();
        let store = store_at(f.dir.path());
        assert!(
            store.unprocessed_entries(f.v).unwrap().is_empty(),
            "local writes are not flagged"
        );
        // Older than the current row, so the head-version rule alone would not process it;
        // both records have no base, so a kept one would show as a lost version.
        let wrong = VaultKey::from_bytes([7; 32]);
        let older = raw_record(&f, &titled(&e, "bad"), 1, TEST_NOW_MS - 5_000, 0, &wrong);
        f.c.lock();
        f.c.ingest_records(f.v, vec![older], false).unwrap();
        assert_eq!(
            store.unprocessed_entries(f.v).unwrap(),
            BTreeSet::from([e.entry_id])
        );
        f.c.unlock(PW).unwrap();
        assert_eq!(
            store.quarantined(f.v).unwrap(),
            [(f.other.peer_id(), 1, "DecryptOrParse".to_string())]
        );
        assert!(store.unprocessed_entries(f.v).unwrap().is_empty());
        assert_eq!(records_of(&f, e.entry_id).len(), 1);
        let listed = f.c.entry().list(f.v, FolderFilter::All).unwrap();
        assert_eq!(listed[0].title, "current");
        assert!(!listed[0].lost_version);
    }

    #[test]
    fn failed_processing_after_commit_is_deferred_and_redone() {
        let f = fixture();
        let store = store_at(f.dir.path());
        let (a, b, c) = (login("a"), login("b"), login("c"));
        let mut ev = f.c.events();
        failpoint::arm("process_entries");
        let report =
            f.c.ingest_records(f.v, vec![theirs(&f, &a, 1, TEST_NOW_MS, None)], false)
                .unwrap();
        assert_eq!(report.stored, 1);
        assert!(
            matches!(&report.deferred, Some(Error::Storage(m)) if m == "failpoint"),
            "{report:?}"
        );
        assert!(drain(&mut ev).is_empty());
        // The batch is stored and stays flagged; nothing is shown yet.
        assert_eq!(store.records_for_entry(f.v, a.entry_id).unwrap().len(), 1);
        assert_eq!(
            store.unprocessed_entries(f.v).unwrap(),
            BTreeSet::from([a.entry_id])
        );
        assert!(titles(&f, FolderFilter::All).is_empty());

        // The next ingest processes the deferred entry with its own.
        let report =
            f.c.ingest_records(f.v, vec![theirs(&f, &b, 2, TEST_NOW_MS, None)], false)
                .unwrap();
        assert_eq!(counts(report), (1, 0));
        assert_eq!(titles(&f, FolderFilter::All), ["a", "b"]);
        assert!(store.unprocessed_entries(f.v).unwrap().is_empty());

        // Or the next unlock does.
        failpoint::arm("process_entries");
        let report =
            f.c.ingest_records(f.v, vec![theirs(&f, &c, 3, TEST_NOW_MS, None)], false)
                .unwrap();
        assert!(report.deferred.is_some());
        f.c.lock();
        f.c.unlock(PW).unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["a", "b", "c"]);
        assert!(store.unprocessed_entries(f.v).unwrap().is_empty());
    }

    #[test]
    fn peer_vault_rename_broadcasts_vaults_changed() {
        let f = fixture();
        let meta = records_of(&f, EntryId::VAULT_META).remove(0);
        let mut renamed = meta.open(&f.vk).unwrap();
        let EntryBody::VaultMeta(m) = &mut renamed.body else {
            panic!("not vault metadata");
        };
        m.name = "Renamed".into();
        let base = (meta.header.author, meta.header.seq);
        let r = theirs(&f, &renamed, 1, TEST_NOW_MS + 1_000, Some(base));
        let mut ev = f.c.events();
        f.c.ingest_records(f.v, vec![r], false).unwrap();
        let events = drain(&mut ev);
        assert!(
            matches!(
                events[..],
                [CoreEvent::VaultsChanged, CoreEvent::EntriesChanged { vault }] if vault == f.v
            ),
            "{events:?}"
        );
        assert_eq!(f.c.vault().list().unwrap()[0].name, "Renamed");
    }

    /// Overwrites one column of every `records` row of `entry` in `vault`, as disk damage
    /// would.
    fn damage_records(dir: &Path, vault: VaultId, entry: EntryId, column: &str, value: &[u8]) {
        let n = store_at(dir)
            .tx(|tx| {
                Ok(tx.execute(
                    &format!(
                        "UPDATE records SET {column} = ?1 WHERE vault_id = ?2 AND entry_id = ?3"
                    ),
                    rusqlite::params![value, vault.0, entry.0],
                )?)
            })
            .unwrap();
        assert!(n > 0);
    }

    #[test]
    fn damaged_record_wire_skips_only_that_entry() {
        let f = fixture();
        let work = f.c.vault().create("Work").unwrap();
        f.c.entry().save(work, &login("w")).unwrap();
        let mine = login("mine");
        f.c.entry().save(f.v, &mine).unwrap();
        f.c.lock();
        let (bad, good) = (login("bad"), login("good"));
        let batch = vec![
            theirs(&f, &bad, 1, TEST_NOW_MS, None),
            theirs(&f, &good, 2, TEST_NOW_MS, None),
        ];
        f.c.ingest_records(f.v, batch, false).unwrap();
        // The flagged record of `bad` and the shown record of `mine` no longer decode.
        damage_records(f.dir.path(), f.v, bad.entry_id, "wire", b"garbage");
        damage_records(f.dir.path(), f.v, mine.entry_id, "wire", b"garbage");

        f.c.unlock(PW).unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["good", "mine"]);
        assert_eq!(f.c.entry().get(f.v, good.entry_id).unwrap().body, good.body);
        assert!(f.c.entry().get(f.v, mine.entry_id).is_err());
        assert_eq!(f.c.search("user").unwrap().len(), 3, "good, mine and w");
        assert_eq!(all_titles(&f.c)["Work"], ["w"]);
        let store = store_at(f.dir.path());
        assert_eq!(
            store.unprocessed_entries(f.v).unwrap(),
            BTreeSet::from([bad.entry_id]),
            "the damaged entry keeps its flag"
        );
        f.c.with_unlocked(|u| {
            let d = u.diagnostics();
            assert_eq!(d.damaged_entries, BTreeSet::from([(f.v, bad.entry_id)]));
            assert!(d.damaged_vaults.is_empty());
            assert!(d.unlock_errors.is_empty());
            Ok(())
        })
        .unwrap();

        // Later ingests into the vault are processed; the damaged entry is skipped again.
        let late = login("late");
        let report =
            f.c.ingest_records(f.v, vec![theirs(&f, &late, 3, TEST_NOW_MS, None)], false)
                .unwrap();
        assert_eq!(counts(report), (1, 0));
        assert_eq!(titles(&f, FolderFilter::All), ["good", "late", "mine"]);

        // A rebuild keeps the rows of entries it cannot read.
        f.c.rebuild_index_for_test().unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["good", "late", "mine"]);
        assert_eq!(all_titles(&f.c)["Work"], ["w"]);
    }

    #[test]
    fn damaged_record_header_skips_only_that_vault() {
        let f = fixture();
        let work = f.c.vault().create("Work").unwrap();
        let (w_member, wk) = (second_member(&f.c, work), vault_key(&f.c, work));
        let (mine, kept) = (login("mine"), login("kept"));
        f.c.entry().save(f.v, &mine).unwrap();
        f.c.entry().save(f.v, &kept).unwrap();
        f.c.lock();
        let w = login("w");
        let r = foreign_record(&w_member, work, &w, hlc(TEST_NOW_MS), 1, None, &wk);
        f.c.ingest_records(work, vec![r], false).unwrap();
        // A malformed author column in one row of the first vault.
        damage_records(f.dir.path(), f.v, mine.entry_id, "author", &[1]);

        f.c.unlock(PW).unwrap();
        assert_eq!(
            all_titles(&f.c)["Work"],
            ["w"],
            "the other vault is processed"
        );
        assert_eq!(titles(&f, FolderFilter::All), ["kept", "mine"]);
        assert_eq!(f.c.entry().get(f.v, kept.entry_id).unwrap().body, kept.body);
        f.c.with_unlocked(|u| {
            let d = u.diagnostics();
            assert_eq!(d.damaged_vaults, BTreeSet::from([f.v]));
            assert!(d.damaged_entries.is_empty());
            Ok(())
        })
        .unwrap();

        // A rebuild keeps the rows of the vault it cannot read.
        f.c.rebuild_index_for_test().unwrap();
        assert_eq!(titles(&f, FolderFilter::All), ["kept", "mine"]);
        assert_eq!(all_titles(&f.c)["Work"], ["w"]);
        assert_eq!(f.c.vault().list().unwrap().len(), 2);
    }

    #[test]
    fn unusable_unprocessed_record_is_never_a_lost_version() {
        let f = fixture();
        let e = login("mine");
        f.c.entry().save(f.v, &e).unwrap();
        // A parallel first write (no base, like the saved one) that does not open, left
        // unprocessed in `records`.
        let wrong = VaultKey::from_bytes([7; 32]);
        let bad = raw_record(&f, &titled(&e, "bad"), 1, TEST_NOW_MS - 5_000, 0, &wrong);
        failpoint::arm("process_entries");
        let report = f.c.ingest_records(f.v, vec![bad], false).unwrap();
        assert!(report.deferred.is_some());
        assert_eq!(records_of(&f, e.entry_id).len(), 2);
        let listed = f.c.entry().list(f.v, FolderFilter::All).unwrap();
        assert!(!listed[0].lost_version, "list");
        assert!(!f.c.search("mine").unwrap()[0].lost_version, "search");
        // Neither a dismiss nor a save stores the id of the unusable record.
        f.c.entry().dismiss_lost_versions(f.v, e.entry_id).unwrap();
        f.c.entry().save(f.v, &titled(&e, "again")).unwrap();
        let store = store_at(f.dir.path());
        assert!(store.dismissed_lost(f.v, e.entry_id).unwrap().is_empty());
    }

    #[test]
    fn rename_reads_the_current_usable_metadata_record() {
        let f = fixture();
        let meta = records_of(&f, EntryId::VAULT_META).remove(0);
        let original = meta.open(&f.vk).unwrap();
        let EntryBody::VaultMeta(created) = &original.body else {
            panic!("not vault metadata");
        };
        let created = (created.created_by, created.created_at);
        // A newer metadata record that names vault-key generation 1: it opens under the key,
        // but it is not usable. Left unprocessed, so it is still in `records`.
        let mut other = original.clone();
        let EntryBody::VaultMeta(m) = &mut other.body else {
            unreachable!()
        };
        m.name = "Gen 1".into();
        m.created_at = 1;
        let unusable = raw_record(&f, &other, 1, TEST_NOW_MS + 1_000, 1, &f.vk);
        failpoint::arm("process_entries");
        let report = f.c.ingest_records(f.v, vec![unusable], false).unwrap();
        assert!(report.deferred.is_some());
        f.c.vault().rename(f.v, "Private").unwrap();
        let newest = records_of(&f, EntryId::VAULT_META)
            .into_iter()
            .find(|r| r.header.author == f.c.peer_id() && r.header.seq > meta.header.seq)
            .unwrap();
        let EntryBody::VaultMeta(renamed) = newest.open(&f.vk).unwrap().body else {
            panic!("not vault metadata");
        };
        assert_eq!(renamed.name, "Private");
        assert_eq!((renamed.created_by, renamed.created_at), created);
    }

    #[test]
    fn rebuild_index_broadcasts_quarantine_entries_and_vaults() {
        let f = fixture();
        let work = f.c.vault().create("Work").unwrap();
        let e = login("kept");
        f.c.entry().save(f.v, &e).unwrap();
        // A damaged record no processing has seen: stored directly, unflagged, below the row.
        let wrong = VaultKey::from_bytes([7; 32]);
        let bad = raw_record(&f, &titled(&e, "bad"), 1, TEST_NOW_MS - 5_000, 0, &wrong);
        let store = store_at(f.dir.path());
        let mut direct = store_at(f.dir.path());
        direct
            .tx(|tx| Store::insert_record(tx, &bad).map(drop))
            .unwrap();
        let mut ev = f.c.events();
        f.c.rebuild_index_for_test().unwrap();
        let mut vaults = [f.v, work];
        vaults.sort();
        let events = drain(&mut ev);
        assert!(
            matches!(
                events[..],
                [
                    CoreEvent::QuarantineChanged { vault, count: 1 },
                    CoreEvent::EntriesChanged { vault: first },
                    CoreEvent::EntriesChanged { vault: second },
                    CoreEvent::VaultsChanged,
                ] if vault == f.v && [first, second] == vaults
            ),
            "{events:?}"
        );
        assert_eq!(
            store.quarantined(f.v).unwrap(),
            [(f.other.peer_id(), 1, "DecryptOrParse".to_string())]
        );
        assert_eq!(titles(&f, FolderFilter::All), ["kept"]);
    }
}
