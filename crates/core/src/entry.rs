//! Entries (§4.3, §4.4): save, get, delete, list, measure and search, and the device-local
//! lost-version warning.
//!
//! `get` decrypts the current record from the store; the in-memory index serves `list` and
//! `search`, which show titles and names, never field values (ADR 0023).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use zeroize::Zeroizing;

use crate::core::{Core, CoreEvent, Unlocked};
use crate::crypto::VaultKey;
use crate::failpoint;
use crate::index::IndexRow;
use crate::lww::{self, LostVersions};
use crate::model::{
    Card, Entry, EntryBody, Folder, Identity, Kind, Login, Passkey, Secret, SshKey, VaultMeta,
};
use crate::record::{Record, sealed_len};
use crate::store::Store;
use crate::vault::next_header_fields;
use crate::{EntryId, Error, PeerId, Result, VaultId};

/// Entry calls; `Core::entry()`.
pub struct EntryApi<'a> {
    core: &'a Core,
}

/// Which entries of a vault `list` shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FolderFilter {
    /// Every entry, in or out of a folder.
    All,
    /// Entries that are in no folder.
    NoFolder,
    /// Entries in this folder.
    Folder(EntryId),
}

/// What `folders` shows of one folder: its name and how many live entries it holds.
#[derive(Clone, PartialEq, Eq)]
pub struct FolderSummary {
    pub id: EntryId,
    pub name: String,
    /// Live entries of the vault that resolve into this folder (folders are not counted).
    pub entry_count: usize,
}

impl std::fmt::Debug for FolderSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderSummary")
            .field("id", &self.id)
            .field("entry_count", &self.entry_count)
            .finish_non_exhaustive()
    }
}

/// What a list or a search shows of one entry: names, never field values.
#[derive(Clone, PartialEq, Eq)]
pub struct EntrySummary {
    pub vault: VaultId,
    pub id: EntryId,
    pub kind: Kind,
    pub title: String,
    pub username: Option<String>,
    pub urls: Vec<String>,
    pub rp_id: Option<String>,
    pub folder: Option<EntryId>,
    /// `Secret` field names; empty for other kinds.
    pub field_names: Vec<String>,
    /// A parallel edit was lost and the user has not dismissed it (§4.4, SQ27).
    pub lost_version: bool,
}

impl std::fmt::Debug for EntrySummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntrySummary")
            .field("vault", &self.vault)
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("lost_version", &self.lost_version)
            .finish_non_exhaustive()
    }
}

impl EntrySummary {
    /// The summary of `row`, with no lost-version flag yet.
    fn of(row: &IndexRow) -> EntrySummary {
        let plain = |v: &[zeroize::Zeroizing<String>]| v.iter().map(|s| s.to_string()).collect();
        EntrySummary {
            vault: row.vault,
            id: row.entry_id,
            kind: row.kind,
            title: row.title.to_string(),
            username: row.username.as_ref().map(|s| s.to_string()),
            urls: plain(&row.urls),
            rp_id: row.rp_id.as_ref().map(|s| s.to_string()),
            folder: row.folder,
            field_names: plain(&row.field_names),
            lost_version: false,
        }
    }
}

/// The password a Login had before its current one, and when it changed (design 2026-11-19
/// G7). The password is wiped on drop and never shown in `Debug`.
pub struct PreviousPassword {
    pub password: Zeroizing<String>,
    /// `updated_at` of the version that set the current password, in ms since the Unix epoch.
    pub changed_at_ms: u64,
}

impl std::fmt::Debug for PreviousPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreviousPassword")
            .field("changed_at_ms", &self.changed_at_ms)
            .finish_non_exhaustive()
    }
}

/// True for the rows a list or a search may show: live entries that are not vault metadata
/// or folders.
fn shown(row: &IndexRow) -> bool {
    !row.deleted && !matches!(row.kind, Kind::VaultMeta | Kind::Folder)
}

/// The ids of the live folders of `vault`. An entry is in a folder only if its `folder` is in
/// this set (§4.3); the set is computed at list time, so an entry that synced before its
/// folder moves in when the folder arrives.
fn live_folders(rows: &[IndexRow], vault: VaultId) -> HashSet<EntryId> {
    rows.iter()
        .filter(|r| r.vault == vault && r.kind == Kind::Folder && !r.deleted)
        .map(|r| r.entry_id)
        .collect()
}

/// The folder `row` is in: its `folder` if that is one of the live `folders` of its vault.
fn resolved_folder(row: &IndexRow, folders: &HashSet<EntryId>) -> Option<EntryId> {
    row.folder.filter(|f| folders.contains(f))
}

/// The tombstone body of `entry` (§4.4): the same kind with every field emptied (empty
/// strings, lists and byte strings, `false` flags, no options, zero times), so a deleted or
/// moved entry leaves no secret in its newest record and the record is small whatever the
/// entry was. `entry_id` and `folder` are kept; `deleted` is true and `updated_at` is `now`.
/// A Passkey's `created_at` is 0. Only `EntryApi` calls it, never for `VaultMeta`, but it
/// keeps that body's `created_by` so the result still validates.
pub(crate) fn tombstone_of(entry: &Entry, now: u64) -> Entry {
    let body = match &entry.body {
        EntryBody::VaultMeta(b) => EntryBody::VaultMeta(VaultMeta {
            name: String::new(),
            created_by: b.created_by,
            created_at: 0,
        }),
        EntryBody::Folder(_) => EntryBody::Folder(Folder {
            name: String::new(),
        }),
        EntryBody::Login(_) => EntryBody::Login(Login {
            title: String::new(),
            username: String::new(),
            password: String::new(),
            urls: Vec::new(),
            totp_secret: None,
            notes: String::new(),
        }),
        EntryBody::SshKey(_) => EntryBody::SshKey(SshKey {
            title: String::new(),
            private_key_pem: String::new(),
            public_key: String::new(),
            comment: String::new(),
            confirm_on_use: false,
        }),
        EntryBody::Card(_) => EntryBody::Card(Card {
            title: String::new(),
            holder: String::new(),
            number: String::new(),
            expiry: String::new(),
            cvv: String::new(),
            notes: String::new(),
        }),
        EntryBody::Identity(_) => EntryBody::Identity(Identity {
            title: String::new(),
            first_name: String::new(),
            middle_name: String::new(),
            last_name: String::new(),
            company: String::new(),
            address_line1: String::new(),
            address_line2: String::new(),
            city: String::new(),
            region: String::new(),
            postal_code: String::new(),
            country: String::new(),
            phone: String::new(),
            email: String::new(),
            notes: String::new(),
        }),
        EntryBody::Passkey(_) => EntryBody::Passkey(Passkey {
            rp_id: String::new(),
            rp_name: String::new(),
            user_handle: Vec::new(),
            user_name: String::new(),
            credential_id: Vec::new(),
            private_key: Vec::new(),
            created_at: 0,
        }),
        EntryBody::Secret(_) => EntryBody::Secret(Secret {
            title: String::new(),
            fields: Vec::new(),
            notes: String::new(),
            confirm_on_use: false,
        }),
    };
    Entry {
        entry_id: entry.entry_id,
        folder: entry.folder,
        created_at: 0,
        updated_at: now,
        deleted: true,
        body,
    }
}

/// Sorts by title (case-insensitive), then vault, then id.
fn sort_summaries(list: &mut [EntrySummary]) {
    list.sort_by_cached_key(|s| (s.title.to_lowercase(), s.vault, s.id));
}

/// The current record of `history` and its entry (§4.4): the highest record in the
/// `lww::current` order (`version`, then `seq`) that is usable (`ingest::usable`: held
/// vault-key generation, opens, decodes and validates).
///
/// This is the one rule for "current" that `get`, `delete`, `move_to_vault` and the `base` of
/// every write (`next_header_fields`, so `save` and `measure`) use, over the same `records`
/// rows. Ingest and unlock processing move every record of a processed entry that does not
/// open to quarantine (`ingest`), so normally the highest record opens; the fallback to the
/// next one is a defense for a record that was not processed yet.
pub(crate) fn open_current<'a>(
    history: &'a [Record],
    vk: &VaultKey,
) -> Option<(&'a Record, Entry)> {
    opened_newest_first(history, vk).next()
}

/// The usable records of `history` and their entries, newest first: the `lww::current` order
/// (`version`, then `seq`) with the usability rule of `open_current`.
fn opened_newest_first<'a>(
    history: &'a [Record],
    vk: &VaultKey,
) -> impl Iterator<Item = (&'a Record, Entry)> {
    let mut order: Vec<&Record> = history.iter().collect();
    order.sort_by_key(|r| Reverse((r.version(), r.header.seq)));
    order
        .into_iter()
        .filter_map(move |r| crate::ingest::usable(r, vk).ok().map(|e| (r, e)))
}

/// The rule of `EntryApi::previous_password` over the records of one entry.
fn previous_password_of(history: &[Record], vk: &VaultKey) -> Option<PreviousPassword> {
    let mut opened = opened_newest_first(history, vk).map(|(_, e)| e);
    let current = opened.next()?;
    let EntryBody::Login(now) = &current.body else {
        return None;
    };
    if current.deleted {
        return None;
    }
    // `updated_at` of the version just newer than the one under test.
    let mut newer_at = current.updated_at;
    for e in opened {
        let EntryBody::Login(old) = &e.body else {
            continue;
        };
        if e.deleted {
            continue;
        }
        if old.password != now.password {
            return Some(PreviousPassword {
                password: Zeroizing::new(old.password.clone()),
                changed_at_ms: newer_at,
            });
        }
        newer_at = e.updated_at;
    }
    None
}

/// `entry` as the next record carries it: `updated_at` is now, and so is `created_at` for an
/// entry without a record.
pub(crate) fn stamped(core: &Core, entry: &Entry, has_record: bool) -> Entry {
    let mut out = entry.clone();
    out.updated_at = core.now_ms();
    if !has_record {
        out.created_at = out.updated_at;
    }
    out
}

/// `lww::lost_versions` with the one usability rule (`ingest::usable`), so a record that does
/// not open (not processed yet) is never current, never lost and never dismissed. Each record
/// opens at most once; an entry with one record has no lost version and opens none.
fn lost_versions(records: &[Record], vk: &VaultKey) -> LostVersions {
    if records.len() < 2 {
        return LostVersions::None;
    }
    let usable: HashSet<(PeerId, u64)> = records
        .iter()
        .filter(|r| crate::ingest::usable(r, vk).is_ok())
        .map(|r| (r.header.author, r.header.seq))
        .collect();
    lww::lost_versions(records, |r| {
        usable.contains(&(r.header.author, r.header.seq))
    })
}

/// Sets `lost_version` on each summary from the records of its entry. One store query per
/// entry: fine for the phase-1 sizes (Task 19 measures 10,000 entries). Takes the store, then
/// the vault keys (the lock order); the caller holds neither. An entry whose records do not
/// load (damage) shows no warning, so the list still shows the other entries; `get` of that
/// entry reports the error.
fn mark_lost(core: &Core, u: &Unlocked, list: &mut [EntrySummary]) -> Result<()> {
    let store = core.store();
    let keys = u.vault_keys();
    for s in list {
        let Some(vk) = keys.get(&s.vault) else {
            continue;
        };
        let Ok(records) = store.records_for_entry(s.vault, s.id) else {
            continue;
        };
        if let LostVersions::Lost(ids) = lost_versions(&records, vk) {
            let dismissed = store.dismissed_lost(s.vault, s.id)?;
            s.lost_version = ids.iter().any(|id| !dismissed.contains(id));
        }
    }
    Ok(())
}

impl Core {
    pub fn entry(&self) -> EntryApi<'_> {
        EntryApi { core: self }
    }

    /// Entries of all vaults whose title, username, URLs, relying party id or `Secret` field
    /// names contain `query`, ignoring case (Unicode lowercase). Never field values. Folders,
    /// vault metadata and deleted entries are not hits; an empty query has none.
    pub fn search(&self, query: &str) -> Result<Vec<EntrySummary>> {
        self.with_unlocked(|u| {
            if query.is_empty() {
                return Ok(Vec::new());
            }
            let needle = query.to_lowercase();
            let has = |s: &str| s.to_lowercase().contains(&needle);
            // A copy, so no vault-key lock is held when `mark_lost` takes the store.
            let readable: HashSet<VaultId> = u.vault_keys().keys().copied().collect();
            let mut found: Vec<EntrySummary> = u
                .index()
                .rows()
                .iter()
                .filter(|r| shown(r) && readable.contains(&r.vault))
                .filter(|r| {
                    has(&r.title)
                        || r.username.iter().any(|s| has(s))
                        || r.urls.iter().any(|s| has(s))
                        || r.rp_id.iter().any(|s| has(s))
                        || r.field_names.iter().any(|s| has(s))
                })
                .map(EntrySummary::of)
                .collect();
            sort_summaries(&mut found);
            self.test_hook("search_before_mark_lost");
            mark_lost(self, u, &mut found)?;
            Ok(found)
        })
    }
}

impl EntryApi<'_> {
    /// The entries of `vault` that match `filter`, from the in-memory index, sorted by title
    /// (case-insensitive), then id. Folders are not entries here. `Error::NotFound` for a
    /// vault this session cannot read.
    pub fn list(&self, vault: VaultId, filter: FolderFilter) -> Result<Vec<EntrySummary>> {
        let core = self.core;
        core.with_unlocked(|u| {
            if !u.vault_keys().contains_key(&vault) {
                return Err(Error::NotFound);
            }
            let index = u.index();
            let folders = live_folders(index.rows(), vault);
            let in_folder = |r: &IndexRow| resolved_folder(r, &folders);
            let mut list: Vec<EntrySummary> = index
                .rows()
                .iter()
                .filter(|r| r.vault == vault && shown(r))
                .filter(|r| match filter {
                    FolderFilter::All => true,
                    FolderFilter::NoFolder => in_folder(r).is_none(),
                    FolderFilter::Folder(f) => in_folder(r) == Some(f),
                })
                .map(EntrySummary::of)
                .collect();
            drop(index);
            sort_summaries(&mut list);
            mark_lost(core, u, &mut list)?;
            Ok(list)
        })
    }

    /// The live folders of `vault` with the number of live entries in each, from the
    /// in-memory index, sorted by name (case-insensitive), then id. `Error::NotFound` for a
    /// vault this session cannot read.
    pub fn folders(&self, vault: VaultId) -> Result<Vec<FolderSummary>> {
        self.core.with_unlocked(|u| {
            if !u.vault_keys().contains_key(&vault) {
                return Err(Error::NotFound);
            }
            let index = u.index();
            let ids = live_folders(index.rows(), vault);
            let mut counts: HashMap<EntryId, usize> = HashMap::new();
            for f in index
                .rows()
                .iter()
                .filter(|r| r.vault == vault && shown(r))
                .filter_map(|r| resolved_folder(r, &ids))
            {
                *counts.entry(f).or_default() += 1;
            }
            let mut out: Vec<FolderSummary> = index
                .rows()
                .iter()
                .filter(|r| r.vault == vault && ids.contains(&r.entry_id))
                .map(|r| FolderSummary {
                    id: r.entry_id,
                    name: r.title.to_string(),
                    entry_count: counts.get(&r.entry_id).copied().unwrap_or(0),
                })
                .collect();
            out.sort_by_cached_key(|s| (s.name.to_lowercase(), s.id));
            Ok(out)
        })
    }

    /// Decrypts the current record of `entry` (never the index). `Error::NotFound` for a
    /// missing entry, a deleted one, vault metadata or a vault this session cannot read.
    pub fn get(&self, vault: VaultId, entry: EntryId) -> Result<Entry> {
        let core = self.core;
        core.with_unlocked(|u| {
            // The store comes first (lock order); the key read follows.
            let history = core.store().records_for_entry(vault, entry)?;
            let keys = u.vault_keys();
            let vk = keys.get(&vault).ok_or(Error::NotFound)?;
            open_current(&history, vk)
                .map(|(_, e)| e)
                .filter(|e| !e.deleted && e.kind() != Kind::VaultMeta)
                .ok_or(Error::NotFound)
        })
    }

    /// The wire size of the record `save` would write for `entry` now: the same header (next
    /// `seq`, `base`, next clock stamp) and the same encoding. Stores nothing, not even the
    /// clock. It does not validate and has no limit: a size above 65,536 is returned, and only
    /// `save` refuses it.
    pub fn measure(&self, vault: VaultId, entry: &Entry) -> Result<usize> {
        let core = self.core;
        core.with_unlocked(|u| {
            let me = core.peer_id();
            let (history, seq) = {
                let store = core.store();
                (
                    store.records_for_entry(vault, entry.entry_id)?,
                    store.peek_next_seq(vault, me)?,
                )
            };
            let hlc = core.peek_stamp()?;
            let keys = u.vault_keys();
            let vk = keys.get(&vault).ok_or(Error::NotFound)?;
            let header = next_header_fields(vault, entry.entry_id, seq, hlc, &history, vk);
            sealed_len(
                header,
                &stamped(core, entry, !history.is_empty()),
                vk,
                core.identity(),
            )
        })
    }

    /// Writes `entry` as a new record (§4.4): `updated_at` is now, and `created_at` too for
    /// an entry without a record. Validation and the 65,536-byte limit come from the write
    /// path, and a refused save stores nothing. `Error::Schema` for vault metadata, which
    /// only `VaultApi` writes. The save also dismisses the lost versions the entry has now.
    pub fn save(&self, vault: VaultId, entry: &Entry) -> Result<EntryId> {
        if entry.kind() == Kind::VaultMeta {
            return Err(Error::Schema(
                "vault metadata is written by the vault API".into(),
            ));
        }
        let core = self.core;
        core.with_unlocked(|u| {
            let id = core.commit_write(u, |tx| {
                let history = Store::records_for_entry_tx(tx, vault, entry.entry_id)?;
                let to_write = stamped(core, entry, !history.is_empty());
                let keys = u.vault_keys();
                let vk = keys.get(&vault).ok_or(Error::NotFound)?;
                let (_, row) = core.write_entry_record_with(tx, u, vault, vk, &to_write)?;
                if let LostVersions::Lost(ids) = lost_versions(&history, vk) {
                    Store::dismiss_lost(tx, vault, entry.entry_id, &ids)?;
                }
                Ok((entry.entry_id, row))
            })?;
            core.broadcast(CoreEvent::EntriesChanged { vault });
            Ok(id)
        })
    }

    /// Writes a tombstone (`tombstone_of`: the current entry's kind with emptied fields). `Error::NotFound` for a
    /// missing or already deleted entry, and for vault metadata.
    pub fn delete(&self, vault: VaultId, entry: EntryId) -> Result<()> {
        let core = self.core;
        core.with_unlocked(|u| {
            core.commit_write(u, |tx| {
                let keys = u.vault_keys();
                let vk = keys.get(&vault).ok_or(Error::NotFound)?;
                let history = Store::records_for_entry_tx(tx, vault, entry)?;
                let current = open_current(&history, vk)
                    .map(|(_, e)| e)
                    .filter(|e| !e.deleted && e.kind() != Kind::VaultMeta)
                    .ok_or(Error::NotFound)?;
                let tombstone = tombstone_of(&current, core.now_ms());
                let (_, row) = core.write_entry_record_with(tx, u, vault, vk, &tombstone)?;
                Ok(((), row))
            })?;
            core.broadcast(CoreEvent::EntriesChanged { vault });
            Ok(())
        })
    }

    /// Moves `entry` from `from` to `to` (§4.3): a new entry with a fresh id in `to`, every
    /// field kept except `folder` (none: folders do not cross vaults) and `updated_at` (now),
    /// and a tombstone of the source in `from`. One transaction writes both records, so a
    /// failure in either leaves both vaults as they were. Returns the new id. `Error::Schema`
    /// when the vaults are the same or the source is a folder, `Error::NotFound` for a
    /// missing, deleted or metadata source or a vault this session cannot read,
    /// `Error::TooLarge` from the write path.
    pub fn move_to_vault(&self, from: VaultId, entry: EntryId, to: VaultId) -> Result<EntryId> {
        if from == to {
            return Err(Error::Schema("source and target vault are the same".into()));
        }
        let core = self.core;
        core.with_unlocked(|u| {
            let new_id = core.commit_writes(u, |tx| {
                let keys = u.vault_keys();
                let from_key = keys.get(&from).ok_or(Error::NotFound)?;
                let to_key = keys.get(&to).ok_or(Error::NotFound)?;
                let history = Store::records_for_entry_tx(tx, from, entry)?;
                let source = open_current(&history, from_key)
                    .map(|(_, e)| e)
                    .filter(|e| !e.deleted && e.kind() != Kind::VaultMeta)
                    .ok_or(Error::NotFound)?;
                if source.kind() == Kind::Folder {
                    return Err(Error::Schema(
                        "a folder cannot move to another vault".into(),
                    ));
                }
                let now = core.now_ms();
                let mut copy = source.clone();
                copy.entry_id = EntryId::random();
                copy.folder = None;
                copy.updated_at = now;
                let (_, copy_row) = core.write_entry_record_with(tx, u, to, to_key, &copy)?;
                failpoint::hit("move_between_writes")?;
                let tombstone = tombstone_of(&source, now);
                let (_, tomb_row) =
                    core.write_entry_record_with(tx, u, from, from_key, &tombstone)?;
                failpoint::hit("move_after_tombstone")?;
                Ok((copy.entry_id, vec![copy_row, tomb_row]))
            })?;
            core.broadcast(CoreEvent::EntriesChanged { vault: from });
            core.broadcast(CoreEvent::EntriesChanged { vault: to });
            Ok(new_id)
        })
    }

    /// The password of a Login before its current one (design 2026-11-19 G7), from the
    /// entry's versions in the record log, newest first (the `open_current` order). Versions
    /// that do not open are skipped, and so are versions that are not live Logins (a
    /// tombstone). The first older version whose password differs from the current one gives
    /// the password, and the next newer version gives the time of the change.
    ///
    /// `None` when no version differs, and when the current version is not a live Login (a
    /// missing or deleted entry, another kind): a deleted entry shows no old password.
    /// `Error::NotFound` for a vault this session cannot read.
    pub fn previous_password(
        &self,
        vault: VaultId,
        entry: EntryId,
    ) -> Result<Option<PreviousPassword>> {
        let core = self.core;
        core.with_unlocked(|u| {
            // The store comes first (lock order); the key read follows.
            let history = core.store().records_for_entry(vault, entry)?;
            let keys = u.vault_keys();
            let vk = keys.get(&vault).ok_or(Error::NotFound)?;
            Ok(previous_password_of(&history, vk))
        })
    }

    /// Stores the lost versions of `entry` as dismissed on this device (§4.4, SQ27). A lost
    /// version that arrives later shows the warning again.
    pub fn dismiss_lost_versions(&self, vault: VaultId, entry: EntryId) -> Result<()> {
        let core = self.core;
        core.with_unlocked(|u| {
            // The store, then the vault keys (the lock order).
            let mut store = core.store();
            let keys = u.vault_keys();
            let vk = keys.get(&vault).ok_or(Error::NotFound)?;
            let history = store.records_for_entry(vault, entry)?;
            if let LostVersions::Lost(ids) = lost_versions(&history, vk) {
                store.tx(|tx| Store::dismiss_lost(tx, vault, entry, &ids))?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::hlc::Hlc;
    use crate::keystore::MemoryKeyStore;
    use crate::model::{
        Card, EntryBody, Folder, Identity, Login, Passkey, Secret, SecretField, SecretValue, SshKey,
    };
    use crate::record::{HeaderFields, RECORD_LIMIT, Record, seal};
    use crate::store::Store;
    use crate::testutil::{
        TEST_NOW_MS, core_in, insert_foreign_record, reopen, second_member, vault_key,
    };

    const PW: &str = "correct horse";

    struct Fixture {
        dir: tempfile::TempDir,
        c: Core,
        ks: MemoryKeyStore,
        now: Arc<AtomicU64>,
        v: VaultId,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, now) = core_in(dir.path());
        c.setup(PW).unwrap();
        let v = c.vault().create("Personal").unwrap();
        Fixture { dir, c, ks, now, v }
    }

    fn store_at(f: &Fixture) -> Store {
        Store::open(&f.dir.path().join("p2pass.db")).unwrap()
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

    fn secret(title: &str, fields: Vec<SecretField>) -> Entry {
        Entry::new(EntryBody::Secret(Secret {
            title: title.into(),
            fields,
            notes: String::new(),
            confirm_on_use: false,
        }))
    }

    fn text_field(name: &str, value: &str) -> SecretField {
        SecretField {
            name: name.into(),
            value: SecretValue::Text(value.into()),
            concealed: true,
        }
    }

    fn secret_with_bytes(n: usize) -> Entry {
        secret(
            "blob",
            vec![SecretField {
                name: "data".into(),
                value: SecretValue::Bytes(vec![0xAB; n]),
                concealed: true,
            }],
        )
    }

    fn bytes_len(e: &Entry) -> usize {
        let EntryBody::Secret(s) = &e.body else {
            panic!("not a secret");
        };
        match &s.fields[0].value {
            SecretValue::Bytes(b) => b.len(),
            SecretValue::Text(_) => panic!("not bytes"),
        }
    }

    fn set_bytes_len(e: &mut Entry, n: usize) {
        let EntryBody::Secret(s) = &mut e.body else {
            panic!("not a secret");
        };
        s.fields[0].value = SecretValue::Bytes(vec![0xAB; n]);
    }

    /// Grows the one bytes field until the record `save` would build is `target` bytes.
    fn grow_to_wire_size(f: &Fixture, e: &mut Entry, target: usize) {
        for _ in 0..8 {
            let size = f.c.entry().measure(f.v, e).unwrap();
            if size == target {
                return;
            }
            let len = bytes_len(e);
            set_bytes_len(e, (len + target).checked_sub(size).unwrap());
        }
        panic!("wire size {target} is not reachable");
    }

    fn set_title(e: &mut Entry, title: &str) {
        match &mut e.body {
            EntryBody::VaultMeta(b) => b.name = title.into(),
            EntryBody::Folder(b) => b.name = title.into(),
            EntryBody::Login(b) => b.title = title.into(),
            EntryBody::SshKey(b) => b.title = title.into(),
            EntryBody::Card(b) => b.title = title.into(),
            EntryBody::Identity(b) => b.title = title.into(),
            EntryBody::Passkey(b) => b.rp_id = title.into(),
            EntryBody::Secret(b) => b.title = title.into(),
        }
    }

    fn samples_of_every_user_kind() -> Vec<EntryBody> {
        let s = |x: &str| x.to_owned();
        vec![
            EntryBody::Folder(Folder { name: s("Work") }),
            EntryBody::Login(Login {
                title: s("GitHub"),
                username: s("ala"),
                password: s("hunter2"),
                urls: vec![s("https://github.com")],
                totp_secret: Some(s("JBSWY3DPEHPK3PXP")),
                notes: s("note"),
            }),
            EntryBody::SshKey(SshKey {
                title: s("server"),
                private_key_pem: s("-----BEGIN-----"),
                public_key: s("ssh-ed25519 AAAA"),
                comment: s("me@host"),
                confirm_on_use: true,
            }),
            EntryBody::Card(Card {
                title: s("Visa"),
                holder: s("A L"),
                number: s("4111111111111111"),
                expiry: s("12/30"),
                cvv: s("123"),
                notes: s(""),
            }),
            EntryBody::Identity(Identity {
                title: s("Me"),
                first_name: s("Anatolii"),
                middle_name: s(""),
                last_name: s("L"),
                company: s("Co"),
                address_line1: s("1 Road"),
                address_line2: s(""),
                city: s("Aarhus"),
                region: s(""),
                postal_code: s("8000"),
                country: s("DK"),
                phone: s("+45"),
                email: s("a@b.c"),
                notes: s(""),
            }),
            EntryBody::Passkey(Passkey {
                rp_id: s("example.com"),
                rp_name: s("Example"),
                user_handle: vec![1, 2, 3],
                user_name: s("ala"),
                credential_id: vec![4, 5, 6],
                private_key: vec![7; 40],
                created_at: 5,
            }),
            EntryBody::Secret(Secret {
                title: s("aws-prod"),
                fields: vec![
                    text_field("access_key_id", "AKIAXXXX"),
                    SecretField {
                        name: s("blob"),
                        value: SecretValue::Bytes(vec![0, 255, 7]),
                        concealed: false,
                    },
                ],
                notes: s("n"),
                confirm_on_use: true,
            }),
        ]
    }

    fn hits(res: Result<Vec<EntrySummary>>) -> Vec<String> {
        res.unwrap().into_iter().map(|s| s.title).collect()
    }

    fn listed(f: &Fixture) -> Vec<EntrySummary> {
        f.c.entry().list(f.v, FolderFilter::All).unwrap()
    }

    #[test]
    fn search_holds_no_vault_key_lock_while_it_waits_for_the_store() {
        use std::sync::mpsc;
        use std::time::Duration;

        let f = fixture();
        f.c.entry().save(f.v, &login("Bank")).unwrap();
        let (reached_tx, reached_rx) = mpsc::channel();
        f.c.set_test_hook("search_before_mark_lost", move |_| {
            reached_tx.send(()).unwrap();
        });
        // This thread holds the store mutex, as a writer that commits does.
        let store = f.c.store();
        let search = {
            let c = f.c.clone();
            std::thread::spawn(move || c.search("bank"))
        };
        reached_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        // A vault create adds its key after its commit: a write lock on the vault keys. If
        // search held a read lock while it waits for the store, the writer would wait too, and
        // a writer that holds the store and reads the vault keys would deadlock with both.
        let (done_tx, done_rx) = mpsc::channel();
        let adder = {
            let c = f.c.clone();
            std::thread::spawn(move || {
                c.with_unlocked(|u| {
                    u.add_vault_key(VaultId([9; 32]), Box::new(VaultKey::from_bytes([1; 32])));
                    Ok(())
                })
                .unwrap();
                done_tx.send(()).unwrap();
            })
        };
        let added = done_rx.recv_timeout(Duration::from_secs(2));
        drop(store);
        adder.join().unwrap();
        let hits = search.join().unwrap().unwrap();
        assert!(added.is_ok(), "the key write waited for search");
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn crud_every_kind() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        for body in samples_of_every_user_kind() {
            let id = c.entry().save(v, &Entry::new(body.clone())).unwrap();
            assert_eq!(c.entry().get(v, id).unwrap().body, body);
            let mut e = c.entry().get(v, id).unwrap();
            set_title(&mut e, "edited");
            c.entry().save(v, &e).unwrap();
            assert_eq!(c.entry().get(v, id).unwrap().body.title(), "edited");
            c.entry().delete(v, id).unwrap();
            assert!(matches!(c.entry().get(v, id), Err(Error::NotFound)));
        }
        assert!(listed(&f).is_empty());
    }

    #[test]
    fn secret_text_and_bytes_roundtrip() {
        let f = fixture();
        let bytes: Vec<u8> = (0..20 * 1024).map(|i| (i * 31 % 251) as u8).collect();
        let e = secret(
            "multi",
            vec![
                text_field("pem", "line one\nline two\r\n\u{1F512} trailing\n"),
                SecretField {
                    name: "bin".into(),
                    value: SecretValue::Bytes(bytes),
                    concealed: true,
                },
            ],
        );
        let id = f.c.entry().save(f.v, &e).unwrap();
        let back = f.c.entry().get(f.v, id).unwrap();
        assert_eq!(back.body, e.body);
        f.c.lock();
        f.c.unlock(PW).unwrap();
        assert_eq!(f.c.entry().get(f.v, id).unwrap().body, e.body);
    }

    #[test]
    fn save_over_limit_keeps_previous_version() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let id = c.entry().save(v, &secret_with_bytes(1_000)).unwrap();
        let mut e = c.entry().get(v, id).unwrap();
        grow_to_wire_size(&f, &mut e, 65_537);
        let before = store_at(&f).records_for_entry(v, id).unwrap().len();
        assert!(matches!(
            c.entry().save(v, &e),
            Err(Error::TooLarge {
                size: 65_537,
                limit: 65_536
            })
        ));
        assert_eq!(bytes_len(&c.entry().get(v, id).unwrap()), 1_000);
        assert_eq!(store_at(&f).records_for_entry(v, id).unwrap().len(), before);
        // One byte less is accepted.
        grow_to_wire_size(&f, &mut e, RECORD_LIMIT);
        c.entry().save(v, &e).unwrap();
        assert_eq!(bytes_len(&c.entry().get(v, id).unwrap()), bytes_len(&e));
        // A new entry over the limit leaves no record, no index row and no list entry.
        let mut fresh = secret_with_bytes(1);
        grow_to_wire_size(&f, &mut fresh, 65_537);
        assert!(matches!(
            c.entry().save(v, &fresh),
            Err(Error::TooLarge { .. })
        ));
        assert!(
            store_at(&f)
                .records_for_entry(v, fresh.entry_id)
                .unwrap()
                .is_empty()
        );
        assert_eq!(listed(&f).len(), 1);
    }

    #[test]
    fn measure_equals_stored_wire_len() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let clock_before = store_at(&f).load_clock().unwrap();
        let mut e = secret_with_bytes(0);
        for n in [0, 1, 255, 256, 1_000, 20_000] {
            set_bytes_len(&mut e, n);
            let measured = c.entry().measure(v, &e).unwrap();
            if n == 0 {
                // Measuring stores nothing, not even the clock.
                assert!(
                    store_at(&f)
                        .records_for_entry(v, e.entry_id)
                        .unwrap()
                        .is_empty()
                );
                assert_eq!(store_at(&f).load_clock().unwrap(), clock_before);
                assert_eq!(c.entry().measure(v, &e).unwrap(), measured);
            }
            c.entry().save(v, &e).unwrap();
            let stored = &store_at(&f).records_for_entry(v, e.entry_id).unwrap()[0];
            assert_eq!(stored.wire_len(), measured, "n = {n}");
        }
        // Also with the clock advanced: the counter and wall time change the header size.
        f.now.store(TEST_NOW_MS + 70_000, Ordering::SeqCst);
        set_bytes_len(&mut e, 3);
        let measured = c.entry().measure(v, &e).unwrap();
        c.entry().save(v, &e).unwrap();
        let stored = &store_at(&f).records_for_entry(v, e.entry_id).unwrap()[0];
        assert_eq!(stored.wire_len(), measured);
    }

    #[test]
    fn measure_above_the_limit_returns_the_size() {
        let f = fixture();
        let mut e = secret_with_bytes(70_000);
        let size = f.c.entry().measure(f.v, &e).unwrap();
        assert!(size > RECORD_LIMIT);
        assert!(matches!(
            f.c.entry().save(f.v, &e),
            Err(Error::TooLarge { size: s, limit: 65_536 }) if s == size
        ));
        // A mid-edit entry that save would refuse still has a size.
        let EntryBody::Secret(s) = &mut e.body else {
            unreachable!()
        };
        s.fields[0].name = String::new();
        assert!(f.c.entry().measure(f.v, &e).unwrap() > 0);
        assert!(matches!(f.c.entry().save(f.v, &e), Err(Error::Schema(_))));
    }

    #[test]
    fn save_vault_meta_refused() {
        let f = fixture();
        let meta = Entry {
            entry_id: EntryId::VAULT_META,
            folder: None,
            created_at: 1,
            updated_at: 1,
            deleted: false,
            body: EntryBody::VaultMeta(crate::model::VaultMeta {
                name: "evil".into(),
                created_by: f.c.peer_id(),
                created_at: 1,
            }),
        };
        assert!(matches!(
            f.c.entry().save(f.v, &meta),
            Err(Error::Schema(_))
        ));
        // A user kind that borrows the vault metadata id is refused too, and nothing is stored.
        let mut squatter = login("squatter");
        squatter.entry_id = EntryId::VAULT_META;
        assert!(matches!(
            f.c.entry().save(f.v, &squatter),
            Err(Error::Schema(_))
        ));
        assert!(f.c.entry().measure(f.v, &squatter).is_ok());
        assert!(listed(&f).is_empty());
        assert!(f.c.search("squatter").unwrap().is_empty());
        assert!(matches!(
            f.c.entry().get(f.v, EntryId::VAULT_META),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            f.c.entry().delete(f.v, EntryId::VAULT_META),
            Err(Error::NotFound)
        ));
        assert_eq!(f.c.vault().list().unwrap()[0].name, "Personal");
        assert_eq!(
            store_at(&f)
                .records_for_entry(f.v, EntryId::VAULT_META)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn save_and_delete_broadcast_entries_changed_after_commit() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let mut ev = c.events();
        let e = login("one");
        c.entry().save(v, &e).unwrap();
        assert!(matches!(
            ev.try_recv().unwrap(),
            CoreEvent::EntriesChanged { vault } if vault == v
        ));
        c.entry().delete(v, e.entry_id).unwrap();
        assert!(matches!(
            ev.try_recv().unwrap(),
            CoreEvent::EntriesChanged { vault } if vault == v
        ));
        // Failures send nothing.
        assert!(
            c.entry()
                .save(v, &secret("bad", vec![text_field("", "x")]))
                .is_err()
        );
        assert!(c.entry().save(v, &secret_with_bytes(70_000)).is_err());
        assert!(c.entry().delete(v, e.entry_id).is_err());
        assert!(c.entry().delete(v, EntryId::VAULT_META).is_err());
        assert!(ev.try_recv().is_err());
    }

    #[test]
    fn save_stamps_times_and_validates() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let e = login("one");
        let id = c.entry().save(v, &e).unwrap();
        assert_eq!(id, e.entry_id);
        let first = c.entry().get(v, id).unwrap();
        assert_eq!(
            (first.created_at, first.updated_at),
            (TEST_NOW_MS, TEST_NOW_MS)
        );
        f.now.store(TEST_NOW_MS + 5_000, Ordering::SeqCst);
        c.entry().save(v, &first).unwrap();
        let second = c.entry().get(v, id).unwrap();
        assert_eq!(
            (second.created_at, second.updated_at),
            (TEST_NOW_MS, TEST_NOW_MS + 5_000)
        );
        // Validation comes from the write path and stores nothing.
        let bad = secret("bad", vec![text_field("", "x")]);
        assert!(matches!(c.entry().save(v, &bad), Err(Error::Schema(_))));
        let long = login(&"a".repeat(513));
        assert!(matches!(c.entry().save(v, &long), Err(Error::Schema(_))));
        assert!(
            store_at(&f)
                .records_for_entry(v, bad.entry_id)
                .unwrap()
                .is_empty()
        );
        assert_eq!(listed(&f).len(), 1);
    }

    #[test]
    fn unknown_vault_missing_entry_and_locked() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let nowhere = VaultId([9; 32]);
        let e = login("x");
        assert!(matches!(c.entry().save(nowhere, &e), Err(Error::NotFound)));
        assert!(matches!(
            c.entry().get(nowhere, e.entry_id),
            Err(Error::NotFound)
        ));
        assert!(matches!(c.entry().get(v, e.entry_id), Err(Error::NotFound)));
        assert!(matches!(
            c.entry().delete(v, e.entry_id),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            c.entry().list(nowhere, FolderFilter::All),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            c.entry().measure(nowhere, &e),
            Err(Error::NotFound)
        ));
        let id = c.entry().save(v, &e).unwrap();
        c.entry().delete(v, id).unwrap();
        assert!(matches!(c.entry().delete(v, id), Err(Error::NotFound)));
        c.lock();
        assert!(matches!(c.entry().save(v, &e), Err(Error::Locked)));
        assert!(matches!(c.entry().get(v, id), Err(Error::Locked)));
        assert!(matches!(c.entry().delete(v, id), Err(Error::Locked)));
        assert!(matches!(c.entry().measure(v, &e), Err(Error::Locked)));
        assert!(matches!(
            c.entry().list(v, FolderFilter::All),
            Err(Error::Locked)
        ));
        assert!(matches!(c.search("x"), Err(Error::Locked)));
        assert!(matches!(
            c.entry().dismiss_lost_versions(v, id),
            Err(Error::Locked)
        ));
    }

    #[test]
    fn delete_writes_a_minimal_tombstone_and_keeps_the_old_record() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let e = login("gone");
        let id = c.entry().save(v, &e).unwrap();
        f.now.store(TEST_NOW_MS + 1_000, Ordering::SeqCst);
        c.entry().delete(v, id).unwrap();
        let recs = store_at(&f).records_for_entry(v, id).unwrap();
        assert_eq!(recs.len(), 2);
        let me = c.peer_id();
        assert_eq!(recs[0].header.base, Some((me, recs[1].header.seq)));
        let vk = vault_key(c, v);
        let tomb = recs[0].open(&vk).unwrap();
        assert!(tomb.deleted);
        assert_eq!(tomb, tombstone_of(&e, TEST_NOW_MS + 1_000));
        assert_eq!(tomb.body.title(), "");
        // The old record stays in the history with the full body.
        assert_eq!(recs[1].open(&vk).unwrap().body, e.body);
        assert_eq!(tomb.updated_at, TEST_NOW_MS + 1_000);
        // The row stays but shows as deleted: no list or search hit, no vault count.
        assert!(listed(&f).is_empty());
        assert!(c.search("gone").unwrap().is_empty());
        assert_eq!(c.vault().list().unwrap()[0].entry_count, 0);
    }

    #[test]
    fn list_filters_sorts_and_leaves_out_folders() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let folder = Entry::new(EntryBody::Folder(Folder {
            name: "Work".into(),
        }));
        let fid = c.entry().save(v, &folder).unwrap();
        let mut in_folder = login("beta");
        in_folder.folder = Some(fid);
        c.entry().save(v, &in_folder).unwrap();
        c.entry().save(v, &login("Alpha")).unwrap();
        c.entry().save(v, &login("alpha")).unwrap();
        c.entry().save(v, &login("Éclair")).unwrap();
        c.entry().save(v, &login("Zulu")).unwrap();
        let titles = |filter| hits(c.entry().list(v, filter));
        let all = listed(&f);
        // Case-insensitive title order, then id.
        let key: Vec<_> = all.iter().map(|s| (s.title.to_lowercase(), s.id)).collect();
        let mut sorted = key.clone();
        sorted.sort();
        assert_eq!(key, sorted);
        assert_eq!(
            titles(FolderFilter::All)
                .iter()
                .map(|t| t.to_lowercase())
                .collect::<Vec<_>>(),
            ["alpha", "alpha", "beta", "zulu", "éclair"]
        );
        assert_eq!(
            titles(FolderFilter::NoFolder).len(),
            4,
            "no folder rows and no in-folder entry"
        );
        assert_eq!(titles(FolderFilter::Folder(fid)), ["beta"]);
        assert!(titles(FolderFilter::Folder(EntryId([7; 16]))).is_empty());
        let summary = all.iter().find(|s| s.title == "beta").unwrap();
        assert_eq!(
            (
                summary.kind,
                summary.username.as_deref(),
                summary.folder,
                summary.lost_version
            ),
            (Kind::Login, Some("user"), Some(fid), false)
        );
    }

    #[test]
    fn search_matches_titles_and_field_names_not_values() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        c.entry()
            .save(
                v,
                &secret("aws-prod", vec![text_field("access_key_id", "AKIAXXXX")]),
            )
            .unwrap();
        c.entry().save(v, &login("Other")).unwrap();
        assert_eq!(hits(c.search("access_key")), ["aws-prod"]);
        assert!(hits(c.search("AKIAXXXX")).is_empty());
        assert_eq!(hits(c.search("AWS-PR")), ["aws-prod"]);
        let found = c.search("aws").unwrap();
        assert_eq!(found[0].field_names, ["access_key_id"]);
        assert!(c.search("").unwrap().is_empty());
        assert!(c.search("no-such-thing").unwrap().is_empty());
    }

    #[test]
    fn search_covers_username_urls_rp_id_and_unicode_case() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let mut l = login("Site");
        let EntryBody::Login(b) = &mut l.body else {
            unreachable!()
        };
        b.username = "Anatolii".into();
        b.urls = vec!["https://Example.ORG/login".into()];
        c.entry().save(v, &l).unwrap();
        let pk = samples_of_every_user_kind().remove(5);
        c.entry().save(v, &Entry::new(pk)).unwrap();
        c.entry().save(v, &login("Жук")).unwrap();
        assert_eq!(hits(c.search("anatol")), ["Site"]);
        assert_eq!(hits(c.search("example.org/LOG")), ["Site"]);
        assert_eq!(hits(c.search("EXAMPLE.COM")), ["example.com"]);
        assert_eq!(hits(c.search("жУК")), ["Жук"]);
        // Passwords and notes are not searched.
        assert!(c.search("pw").unwrap().is_empty());
    }

    #[test]
    fn search_spans_vaults_and_folders() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let v2 = c.vault().create("Work").unwrap();
        let folder = Entry::new(EntryBody::Folder(Folder {
            name: "needle-folder".into(),
        }));
        let fid = c.entry().save(v, &folder).unwrap();
        let mut inside = login("needle one");
        inside.folder = Some(fid);
        c.entry().save(v, &inside).unwrap();
        c.entry().save(v2, &login("needle two")).unwrap();
        let mut gone = login("needle three");
        gone.deleted = true;
        c.entry().save(v2, &gone).unwrap();
        let found = c.search("needle").unwrap();
        assert_eq!(
            found
                .iter()
                .map(|s| (s.title.as_str(), s.vault))
                .collect::<Vec<_>>(),
            [("needle one", v), ("needle two", v2)]
        );
        // Neither folder names nor the vault name are hits.
        assert!(c.search("Personal").unwrap().is_empty());
    }

    #[test]
    fn search_skips_vaults_without_a_key() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let v2 = c.vault().create("Other").unwrap();
        c.entry().save(v, &login("needle one")).unwrap();
        c.entry().save(v2, &login("needle two")).unwrap();
        c.lock();
        // Damage the wrapped key of `v2` (it then has no key in the next session).
        store_at(&f)
            .tx(|tx| Store::put_wrapped_key(tx, v2, 0, &[0; 72]))
            .unwrap();
        c.unlock(PW).unwrap();
        assert_eq!(hits(c.search("needle")), ["needle one"]);
        assert!(matches!(
            c.entry().list(v2, FolderFilter::All),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn index_blob_on_disk_has_no_plaintext() {
        let f = fixture();
        let mut e = login("CANARY-7f3a");
        let EntryBody::Login(b) = &mut e.body else {
            unreachable!()
        };
        b.username = "CANARY-user-7f3a".into();
        f.c.entry().save(f.v, &e).unwrap();
        let check = || {
            let mut files = 0;
            for entry in std::fs::read_dir(f.dir.path()).unwrap() {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap();
                assert!(
                    !bytes.windows(7).any(|w| w == b"CANARY-"),
                    "plaintext in {path:?}"
                );
                files += 1;
            }
            assert!(files >= 1);
        };
        check();
        // The index row is on disk and survives a restart.
        assert!(store_at(&f).index_rows(0, 0).unwrap().0.len() >= 2);
        let c = reopen(f.dir.path(), &f.ks);
        c.unlock(PW).unwrap();
        assert_eq!(hits(c.search("canary-7f3a")), ["CANARY-7f3a"]);
        check();
    }

    #[test]
    fn save_sets_base_to_current_record() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let e = login("one");
        c.entry().save(v, &e).unwrap();
        let mut again = c.entry().get(v, e.entry_id).unwrap();
        set_title(&mut again, "two");
        c.entry().save(v, &again).unwrap();
        let recs = store_at(&f).records_for_entry(v, e.entry_id).unwrap();
        let me = c.peer_id();
        let (new, old) = (&recs[0].header, &recs[1].header);
        assert_eq!(old.base, None);
        assert_eq!(new.base, Some((me, old.seq)));
        assert!(new.seq > old.seq);
        assert_eq!((old.vault_key_gen, new.vault_key_gen), (0, 0));
    }

    /// A record of `e` by `author` on `base`, older than every local record.
    fn foreign(
        f: &Fixture,
        author: &crate::DeviceIdentity,
        e: &Entry,
        seq: u64,
        base: Option<(PeerId, u64)>,
    ) -> Record {
        foreign_at(f, author, e, seq, base, TEST_NOW_MS - 1_000)
    }

    fn foreign_at(
        f: &Fixture,
        author: &crate::DeviceIdentity,
        e: &Entry,
        seq: u64,
        base: Option<(PeerId, u64)>,
        wall_ms: u64,
    ) -> Record {
        seal(
            HeaderFields {
                vault_id: f.v,
                entry_id: e.entry_id,
                seq,
                hlc: Hlc {
                    wall_ms,
                    counter: 0,
                },
                vault_key_gen: 0,
                base,
            },
            e,
            &vault_key(&f.c, f.v),
            author,
        )
        .unwrap()
    }

    fn lost(f: &Fixture) -> bool {
        listed(f)[0].lost_version
    }

    #[test]
    fn parallel_edit_shows_lost_version_until_save_or_dismiss() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let other = second_member(c, v);
        let me = c.peer_id();
        let id = c.entry().save(v, &login("v1")).unwrap();
        let mut e = c.entry().get(v, id).unwrap();
        let first = store_at(&f).records_for_entry(v, id).unwrap()[0].header.seq;
        set_title(&mut e, "v1 edited here");
        c.entry().save(v, &e).unwrap();
        assert!(!lost(&f));

        // The other member edited v1 too; their record loses and is stored, not shown.
        let mut theirs = e.clone();
        set_title(&mut theirs, "v1 edited there");
        insert_foreign_record(c, v, &foreign(&f, &other, &theirs, 1, Some((me, first))));
        assert!(lost(&f));
        assert_eq!(listed(&f)[0].title, "v1 edited here");
        assert!(c.search("edited").unwrap()[0].lost_version);

        c.entry().dismiss_lost_versions(v, id).unwrap();
        assert!(!lost(&f));
        assert!(!c.search("edited").unwrap()[0].lost_version);
        // Dismissing is device-local state and survives a restart.
        let again = reopen(f.dir.path(), &f.ks);
        again.unlock(PW).unwrap();
        assert!(!again.entry().list(v, FolderFilter::All).unwrap()[0].lost_version);
        drop(again);

        // Another parallel record on that base shows the warning again.
        insert_foreign_record(c, v, &foreign(&f, &other, &theirs, 2, Some((me, first))));
        assert!(lost(&f));
        // A save of the entry dismisses the lost ids it saw.
        let mut mine = c.entry().get(v, id).unwrap();
        set_title(&mut mine, "v3");
        c.entry().save(v, &mine).unwrap();
        assert!(!lost(&f));
        // ... and a record that arrives after the save shows it again.
        insert_foreign_record(c, v, &foreign(&f, &other, &theirs, 3, Some((me, first))));
        assert!(lost(&f));
    }

    #[test]
    fn failed_save_does_not_dismiss() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let other = second_member(c, v);
        let me = c.peer_id();
        let id = c.entry().save(v, &secret_with_bytes(10)).unwrap();
        let first = store_at(&f).records_for_entry(v, id).unwrap()[0].header.seq;
        let mut e = c.entry().get(v, id).unwrap();
        insert_foreign_record(c, v, &foreign(&f, &other, &e, 1, Some((me, first))));
        // The local record is newer and stays current; the foreign one shares its base.
        assert!(listed(&f)[0].lost_version);
        grow_to_wire_size(&f, &mut e, 65_537);
        assert!(matches!(c.entry().save(v, &e), Err(Error::TooLarge { .. })));
        assert!(
            listed(&f)[0].lost_version,
            "a refused save dismisses nothing"
        );
        assert!(store_at(&f).dismissed_lost(v, id).unwrap().is_empty());
    }

    #[test]
    fn foreign_winner_becomes_current_and_next_save_uses_it_as_base() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let other = second_member(c, v);
        let me = c.peer_id();
        let id = c.entry().save(v, &login("mine")).unwrap();
        let first = store_at(&f).records_for_entry(v, id).unwrap()[0].header.seq;
        let mut theirs = c.entry().get(v, id).unwrap();
        set_title(&mut theirs, "theirs");
        // Newer than every local record.
        let rec = foreign_at(
            &f,
            &other,
            &theirs,
            1,
            Some((me, first)),
            TEST_NOW_MS + 10_000,
        );
        insert_foreign_record(c, v, &rec);
        assert_eq!(c.entry().get(v, id).unwrap().body.title(), "theirs");
        assert_eq!(listed(&f)[0].title, "theirs");
        assert!(
            !lost(&f),
            "the local record is on the chain of its own base"
        );
        // Ingest moved the clock past the received stamp, so the local save is newer.
        let mut e = c.entry().get(v, id).unwrap();
        set_title(&mut e, "merged");
        c.entry().save(v, &e).unwrap();
        let newest = &store_at(&f).records_for_entry(v, id).unwrap()[0];
        assert_eq!(newest.header.base, Some((other.peer_id(), 1)));
        assert_eq!(c.entry().get(v, id).unwrap().body.title(), "merged");
    }

    fn folder(name: &str) -> Entry {
        Entry::new(EntryBody::Folder(Folder { name: name.into() }))
    }

    fn login_in(title: &str, folder: EntryId) -> Entry {
        let mut e = login(title);
        e.folder = Some(folder);
        e
    }

    fn titles_in(f: &Fixture, v: VaultId, filter: FolderFilter) -> Vec<String> {
        hits(f.c.entry().list(v, filter))
    }

    #[test]
    fn deleting_folder_keeps_items_under_no_folder() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let fid = c.entry().save(v, &folder("Work")).unwrap();
        let item = c.entry().save(v, &login_in("kept", fid)).unwrap();
        assert_eq!(titles_in(&f, v, FolderFilter::Folder(fid)), ["kept"]);
        let records_before = store_at(&f).records_for_entry(v, item).unwrap().len();
        c.entry().delete(v, fid).unwrap();
        assert!(titles_in(&f, v, FolderFilter::Folder(fid)).is_empty());
        assert_eq!(titles_in(&f, v, FolderFilter::NoFolder), ["kept"]);
        assert_eq!(titles_in(&f, v, FolderFilter::All), ["kept"]);
        assert!(c.entry().folders(v).unwrap().is_empty());
        // The folder got one tombstone; the item was not rewritten and keeps its folder id.
        assert_eq!(store_at(&f).records_for_entry(v, fid).unwrap().len(), 2);
        assert_eq!(
            store_at(&f).records_for_entry(v, item).unwrap().len(),
            records_before
        );
        assert_eq!(c.entry().get(v, item).unwrap().folder, Some(fid));
    }

    #[test]
    fn item_before_its_folder_shows_no_folder_then_folder() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let fresh = folder("Late");
        c.entry()
            .save(v, &login_in("early", fresh.entry_id))
            .unwrap();
        assert_eq!(titles_in(&f, v, FolderFilter::NoFolder), ["early"]);
        assert!(titles_in(&f, v, FolderFilter::Folder(fresh.entry_id)).is_empty());
        c.entry().save(v, &fresh).unwrap();
        assert_eq!(
            titles_in(&f, v, FolderFilter::Folder(fresh.entry_id)),
            ["early"]
        );
        assert!(titles_in(&f, v, FolderFilter::NoFolder).is_empty());
        let folders = c.entry().folders(v).unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].entry_count, 1);
    }

    #[test]
    fn folder_id_from_other_vault_not_resolved() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let other = c.vault().create("Other").unwrap();
        let fid = c.entry().save(other, &folder("Elsewhere")).unwrap();
        c.entry().save(v, &login_in("here", fid)).unwrap();
        assert_eq!(titles_in(&f, v, FolderFilter::NoFolder), ["here"]);
        assert!(titles_in(&f, v, FolderFilter::Folder(fid)).is_empty());
        assert_eq!(c.entry().folders(other).unwrap()[0].entry_count, 0);
        assert!(c.entry().folders(v).unwrap().is_empty());
    }

    #[test]
    fn folder_id_pointing_to_login_not_resolved() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let target = c.entry().save(v, &login("not a folder")).unwrap();
        c.entry().save(v, &login_in("child", target)).unwrap();
        assert!(titles_in(&f, v, FolderFilter::Folder(target)).is_empty());
        let mut no_folder = titles_in(&f, v, FolderFilter::NoFolder);
        no_folder.sort();
        assert_eq!(no_folder, ["child", "not a folder"]);
        assert!(c.entry().folders(v).unwrap().is_empty());
    }

    #[test]
    fn same_name_folders_both_exist() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let a = c.entry().save(v, &folder("Work")).unwrap();
        let b = c.entry().save(v, &folder("work")).unwrap();
        let z = c.entry().save(v, &folder("Alpha")).unwrap();
        c.entry().save(v, &login_in("one", a)).unwrap();
        c.entry().save(v, &login_in("two", a)).unwrap();
        c.entry().save(v, &login_in("three", b)).unwrap();
        let folders = c.entry().folders(v).unwrap();
        assert_eq!(folders.len(), 3);
        assert_eq!(folders[0].id, z);
        assert_eq!(folders[0].name, "Alpha");
        // Equal names (ignoring case) sort by id.
        let mut ids = [a, b];
        ids.sort();
        assert_eq!([folders[1].id, folders[2].id], ids);
        let count = |id| folders.iter().find(|s| s.id == id).unwrap().entry_count;
        assert_eq!((count(a), count(b), count(z)), (2, 1, 0));
        // Folders are not entries in a list.
        assert_eq!(titles_in(&f, v, FolderFilter::All).len(), 3);
    }

    #[test]
    fn folders_count_only_live_entries_of_the_folder() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let fid = c.entry().save(v, &folder("Work")).unwrap();
        c.entry().save(v, &login_in("live", fid)).unwrap();
        let gone = c.entry().save(v, &login_in("gone", fid)).unwrap();
        c.entry().delete(v, gone).unwrap();
        assert_eq!(c.entry().folders(v).unwrap()[0].entry_count, 1);
        let nowhere = VaultId([9; 32]);
        assert!(matches!(c.entry().folders(nowhere), Err(Error::NotFound)));
        c.lock();
        assert!(matches!(c.entry().folders(v), Err(Error::Locked)));
    }

    #[test]
    fn save_with_no_folder_clears_dangling() {
        let f = fixture();
        let (c, v) = (&f.c, f.v);
        let id = c.entry().save(v, &login_in("x", EntryId([5; 16]))).unwrap();
        assert_eq!(c.entry().get(v, id).unwrap().folder, Some(EntryId([5; 16])));
        let mut e = c.entry().get(v, id).unwrap();
        e.folder = None;
        c.entry().save(v, &e).unwrap();
        assert_eq!(c.entry().get(v, id).unwrap().folder, None);
        assert_eq!(titles_in(&f, v, FolderFilter::NoFolder), ["x"]);
    }

    #[test]
    fn move_to_vault_new_entry_id_and_tombstone() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let fid = c.entry().save(a, &folder("Work")).unwrap();
        let id = c.entry().save(a, &login_in("moving", fid)).unwrap();
        let before = c.entry().get(a, id).unwrap();
        f.now.store(TEST_NOW_MS + 5_000, Ordering::SeqCst);
        let mut ev = c.events();
        let new = c.entry().move_to_vault(a, id, b).unwrap();
        assert_ne!(new, id);
        assert!(matches!(c.entry().get(a, id), Err(Error::NotFound)));
        let moved = c.entry().get(b, new).unwrap();
        assert_eq!(moved.folder, None);
        assert_eq!(moved.body, before.body);
        assert_eq!(moved.created_at, before.created_at);
        assert_eq!(moved.updated_at, TEST_NOW_MS + 5_000);
        assert!(!moved.deleted);
        assert!(listed(&f).is_empty());
        assert_eq!(
            c.entry().list(b, FolderFilter::NoFolder).unwrap()[0].id,
            new
        );
        // The target record starts a chain; the tombstone's base is the source record.
        let target = &store_at(&f).records_for_entry(b, new).unwrap();
        assert_eq!(target.len(), 1);
        assert_eq!(target[0].header.base, None);
        let source = store_at(&f).records_for_entry(a, id).unwrap();
        assert_eq!(source.len(), 2);
        let newest = source.iter().max_by_key(|r| r.header.seq).unwrap();
        let oldest = source.iter().min_by_key(|r| r.header.seq).unwrap();
        assert_eq!(
            newest.header.base,
            Some((oldest.header.author, oldest.header.seq))
        );
        // One event per vault, after the commit.
        let mut seen = Vec::new();
        while let Ok(CoreEvent::EntriesChanged { vault }) = ev.try_recv() {
            seen.push(vault);
        }
        seen.sort();
        let mut want = [a, b];
        want.sort();
        assert_eq!(seen, want);
        // Survives a restart.
        c.lock();
        c.unlock(PW).unwrap();
        assert!(matches!(c.entry().get(a, id), Err(Error::NotFound)));
        assert_eq!(c.entry().get(b, new).unwrap().body, before.body);
    }

    #[test]
    fn move_to_vault_crash_between_writes_exposes_neither() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let id = c.entry().save(a, &login("stay")).unwrap();
        let rows_a = store_at(&f).records_for_entry(a, id).unwrap().len();
        let clock = store_at(&f).load_clock().unwrap();
        crate::failpoint::arm("move_between_writes");
        assert!(c.entry().move_to_vault(a, id, b).is_err());
        assert!(c.entry().get(a, id).is_ok());
        assert_eq!(c.entry().list(b, FolderFilter::All).unwrap().len(), 0);
        assert_eq!(c.entry().list(a, FolderFilter::All).unwrap().len(), 1);
        assert_eq!(store_at(&f).records_for_entry(a, id).unwrap().len(), rows_a);
        assert_eq!(store_at(&f).load_clock().unwrap(), clock);
        // After a restart the disk shows the same.
        c.lock();
        c.unlock(PW).unwrap();
        assert!(c.entry().get(a, id).is_ok());
        assert_eq!(c.entry().list(b, FolderFilter::All).unwrap().len(), 0);
        // The failpoint fired once; the move works now.
        assert!(c.entry().move_to_vault(a, id, b).is_ok());
    }

    #[test]
    fn move_to_vault_refusals_write_nothing() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let id = c.entry().save(a, &login("x")).unwrap();
        let count = |v, id| store_at(&f).records_for_entry(v, id).unwrap().len();
        let (src, meta) = (count(a, id), count(a, EntryId::VAULT_META));
        let clock = store_at(&f).load_clock().unwrap();
        assert!(matches!(
            c.entry().move_to_vault(a, id, a),
            Err(Error::Schema(m)) if m == "source and target vault are the same"
        ));
        assert!(matches!(
            c.entry().move_to_vault(a, EntryId([3; 16]), b),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            c.entry().move_to_vault(a, EntryId::VAULT_META, b),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            c.entry().move_to_vault(a, id, VaultId([9; 32])),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            c.entry().move_to_vault(VaultId([9; 32]), id, b),
            Err(Error::NotFound)
        ));
        // Every refusal above wrote no record and did not move the clock.
        assert_eq!((count(a, id), count(a, EntryId::VAULT_META)), (src, meta));
        assert_eq!(store_at(&f).load_clock().unwrap(), clock);
        assert!(c.entry().list(b, FolderFilter::All).unwrap().is_empty());
        c.entry().delete(a, id).unwrap();
        assert!(matches!(
            c.entry().move_to_vault(a, id, b),
            Err(Error::NotFound)
        ));
        assert!(c.entry().list(b, FolderFilter::All).unwrap().is_empty());
        c.lock();
        assert!(matches!(
            c.entry().move_to_vault(a, id, b),
            Err(Error::Locked)
        ));
    }

    #[test]
    fn move_to_vault_failure_after_both_writes_rolls_back_both() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let id = c.entry().save(a, &login("stay")).unwrap();
        let before = store_at(&f).records_for_entry(a, id).unwrap().len();
        let clock = store_at(&f).load_clock().unwrap();
        crate::failpoint::arm("move_after_tombstone");
        assert!(c.entry().move_to_vault(a, id, b).is_err());
        assert!(c.entry().get(a, id).is_ok());
        assert_eq!(listed(&f).len(), 1);
        assert!(c.entry().list(b, FolderFilter::All).unwrap().is_empty());
        assert_eq!(store_at(&f).records_for_entry(a, id).unwrap().len(), before);
        assert_eq!(store_at(&f).load_clock().unwrap(), clock);
        c.lock();
        c.unlock(PW).unwrap();
        assert!(c.entry().get(a, id).is_ok());
        assert!(c.entry().list(b, FolderFilter::All).unwrap().is_empty());
    }

    fn refused(result: Result<()>) {
        assert!(
            matches!(result, Err(Error::OwnHistoryBehind)),
            "expected OwnHistoryBehind, got {result:?}"
        );
    }

    #[test]
    fn write_block_refuses_save_delete_rename_and_move_to_vault_in_both_vaults() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let in_a = c.entry().save(a, &login("in a")).unwrap();
        let in_b = c.entry().save(b, &login("in b")).unwrap();
        let state = || {
            let s = store_at(&f);
            (
                s.contiguous_mark(a, c.peer_id()).unwrap(),
                s.contiguous_mark(b, c.peer_id()).unwrap(),
                s.load_clock().unwrap(),
            )
        };
        let before = state();
        let mut published = c.local_writes();

        // `a` is blocked.
        let guard = c.block_writes(a);
        let stamp = c.peek_stamp().unwrap();
        refused(c.entry().save(a, &login("new")).map(drop));
        refused(
            c.entry()
                .save(a, &c.entry().get(a, in_a).unwrap())
                .map(drop),
        );
        refused(c.entry().delete(a, in_a));
        refused(c.vault().rename(a, "renamed"));
        // A refusal is checked before the clock is stamped.
        assert_eq!(c.peek_stamp().unwrap(), stamp);
        // The blocked vault is the source (the tombstone is refused after the copy was
        // written) and the target (the copy is refused first).
        refused(c.entry().move_to_vault(a, in_a, b).map(drop));
        refused(c.entry().move_to_vault(b, in_b, a).map(drop));
        assert_eq!(state(), before);
        assert_eq!(c.entry().list(b, FolderFilter::All).unwrap().len(), 1);
        // A vault without a guard takes writes.
        c.entry().save(b, &login("fine")).unwrap();
        drop(guard);
        let before = state();

        // `b` is blocked: the same four refusals, with the two vaults swapped.
        let guard = c.block_writes(b);
        refused(c.entry().save(b, &login("new")).map(drop));
        refused(c.entry().delete(b, in_b));
        refused(c.vault().rename(b, "renamed"));
        refused(c.entry().move_to_vault(a, in_a, b).map(drop));
        refused(c.entry().move_to_vault(b, in_b, a).map(drop));
        assert_eq!(state(), before);
        assert_eq!(c.entry().list(a, FolderFilter::All).unwrap().len(), 1);
        c.entry().save(a, &login("fine")).unwrap();
        drop(guard);

        // The refusals published nothing: only the two saves above did.
        let seen: Vec<VaultId> = std::iter::from_fn(|| published.try_recv().ok())
            .map(|(vault, _)| vault)
            .collect();
        assert_eq!(seen, [b, a]);
        // Nothing stays blocked.
        c.entry().delete(a, in_a).unwrap();
        c.entry().move_to_vault(b, in_b, a).unwrap();
        c.vault().rename(a, "renamed").unwrap();
    }

    #[test]
    fn write_block_guards_are_counted_and_release_on_drop() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let first = c.block_writes(a);
        let second = c.block_writes(a);
        let other = c.block_writes(b);
        refused(c.entry().save(a, &login("x")).map(drop));
        drop(first);
        refused(c.entry().save(a, &login("x")).map(drop));
        drop(second);
        c.entry().save(a, &login("x")).unwrap();
        // The guard of `b` never blocked `a`, and still blocks `b`.
        refused(c.entry().save(b, &login("x")).map(drop));
        drop(other);
        c.entry().save(b, &login("x")).unwrap();
        // A guard outlives the handle it came from.
        let guard = c.clone().block_writes(a);
        refused(c.entry().save(a, &login("x")).map(drop));
        drop(guard);
        c.entry().save(a, &login("x")).unwrap();
    }

    #[test]
    fn local_writes_publish_every_record_after_commit() {
        use tokio::sync::broadcast::error::TryRecvError;

        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let mut rx = c.local_writes();

        let id = c.entry().save(a, &login("one")).unwrap();
        let (vault, record) = rx.try_recv().unwrap();
        assert_eq!(vault, a);
        assert_eq!(
            (record.header.entry_id, record.header.author),
            (id, c.peer_id())
        );
        // The published record is the stored one.
        assert_eq!(store_at(&f).records_for_entry(a, id).unwrap(), [record]);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // A move writes two records, one per vault: the copy in the target first.
        let moved = c.entry().move_to_vault(a, id, b).unwrap();
        let (copy_vault, copy) = rx.try_recv().unwrap();
        let (tomb_vault, tomb) = rx.try_recv().unwrap();
        assert_eq!((copy_vault, copy.header.entry_id), (b, moved));
        assert_eq!((tomb_vault, tomb.header.entry_id), (a, id));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // Delete, rename and create go through the same path.
        c.entry().delete(b, moved).unwrap();
        assert_eq!(rx.try_recv().unwrap().0, b);
        c.vault().rename(a, "renamed").unwrap();
        let (vault, meta) = rx.try_recv().unwrap();
        assert_eq!((vault, meta.header.entry_id), (a, EntryId::VAULT_META));
        let created = c.vault().create("New").unwrap();
        let (vault, meta) = rx.try_recv().unwrap();
        assert_eq!(
            (vault, meta.header.entry_id),
            (created, EntryId::VAULT_META)
        );
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        // Every receiver gets its own copy.
        let mut late = c.local_writes();
        c.entry().save(a, &login("two")).unwrap();
        assert_eq!(rx.try_recv().unwrap(), late.try_recv().unwrap());
    }

    #[test]
    fn local_writes_send_nothing_on_rollback() {
        use tokio::sync::broadcast::error::TryRecvError;

        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let id = c.entry().save(a, &login("stay")).unwrap();
        let mut rx = c.local_writes();
        crate::failpoint::arm("move_after_tombstone");
        assert!(c.entry().move_to_vault(a, id, b).is_err());
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        // The two records of the failed commit are gone from the buffer too: the next
        // commit publishes only its own record.
        let next = c.entry().save(a, &login("next")).unwrap();
        let (vault, record) = rx.try_recv().unwrap();
        assert_eq!((vault, record.header.entry_id), (a, next));
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn move_to_vault_refuses_a_folder() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let fid = c.entry().save(a, &folder("Work")).unwrap();
        let before = store_at(&f).records_for_entry(a, fid).unwrap().len();
        assert!(matches!(
            c.entry().move_to_vault(a, fid, b),
            Err(Error::Schema(_))
        ));
        assert_eq!(c.entry().folders(a).unwrap().len(), 1);
        assert!(c.entry().folders(b).unwrap().is_empty());
        assert_eq!(
            store_at(&f).records_for_entry(a, fid).unwrap().len(),
            before
        );
    }

    #[test]
    fn tombstone_of_every_kind_validates_and_is_empty() {
        let mut bodies = samples_of_every_user_kind();
        bodies.push(EntryBody::VaultMeta(crate::model::VaultMeta {
            name: "v".into(),
            created_by: PeerId([1; 32]),
            created_at: 9,
        }));
        for body in bodies {
            let mut e = Entry::new(body);
            if e.kind() == Kind::VaultMeta {
                e.entry_id = EntryId::VAULT_META;
            } else if e.kind() != Kind::Folder {
                e.folder = Some(EntryId([8; 16]));
            }
            e.created_at = 11;
            e.updated_at = 12;
            let t = tombstone_of(&e, 77);
            let kind = e.kind();
            crate::schema::validate(&t).unwrap_or_else(|err| panic!("{kind:?}: {err:?}"));
            assert_eq!(t.kind(), kind);
            assert_eq!((t.entry_id, t.folder), (e.entry_id, e.folder));
            assert!(t.deleted);
            assert_eq!((t.created_at, t.updated_at), (0, 77));
            assert_eq!(t.body.title(), "", "{kind:?}");
            assert_ne!(t.body, e.body);
        }
    }

    #[test]
    fn delete_and_move_work_for_an_entry_at_the_record_limit() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        for mv in [false, true] {
            let mut e = secret_with_bytes(1_000);
            grow_to_wire_size(&f, &mut e, RECORD_LIMIT);
            let id = c.entry().save(a, &e).unwrap();
            if mv {
                let new = c.entry().move_to_vault(a, id, b).unwrap();
                assert_eq!(bytes_len(&c.entry().get(b, new).unwrap()), bytes_len(&e));
            } else {
                c.entry().delete(a, id).unwrap();
            }
            assert!(matches!(c.entry().get(a, id), Err(Error::NotFound)));
            // History keeps the old full record next to the small tombstone.
            let mut history = store_at(&f).records_for_entry(a, id).unwrap();
            assert_eq!(history.len(), 2);
            history.sort_by_key(|r| r.header.seq);
            assert_eq!(history[0].wire_len(), RECORD_LIMIT);
            assert!(history[1].wire_len() < 1_000);
        }
        assert_eq!(c.entry().list(b, FolderFilter::All).unwrap().len(), 1);
        assert!(listed(&f).is_empty());
    }

    fn set_password(f: &Fixture, id: EntryId, pw: &str) {
        let mut e = f.c.entry().get(f.v, id).unwrap();
        let EntryBody::Login(l) = &mut e.body else {
            panic!("not a login");
        };
        l.password = pw.into();
        f.c.entry().save(f.v, &e).unwrap();
    }

    fn rename(f: &Fixture, id: EntryId, title: &str) {
        let mut e = f.c.entry().get(f.v, id).unwrap();
        set_title(&mut e, title);
        f.c.entry().save(f.v, &e).unwrap();
    }

    fn previous(f: &Fixture, id: EntryId) -> Option<(String, u64)> {
        f.c.entry()
            .previous_password(f.v, id)
            .unwrap()
            .map(|p| (p.password.to_string(), p.changed_at_ms))
    }

    #[test]
    fn previous_password_cases() {
        let f = fixture();
        let at = |s: u64| {
            f.now.store(TEST_NOW_MS + s * 1_000, Ordering::SeqCst);
            TEST_NOW_MS + s * 1_000
        };
        // One version (password "pw").
        let id = f.c.entry().save(f.v, &login("Site")).unwrap();
        assert_eq!(previous(&f, id), None);
        // A new title only: no version has another password.
        at(1);
        rename(&f, id, "Site 2");
        assert_eq!(previous(&f, id), None);
        // The password changed once: the old one and the time of the change.
        let t2 = at(2);
        set_password(&f, id, "p2");
        assert_eq!(previous(&f, id), Some(("pw".into(), t2)));
        // Changed twice: the second newest.
        let t3 = at(3);
        set_password(&f, id, "p3");
        assert_eq!(previous(&f, id), Some(("p2".into(), t3)));
        // Only the title changed after the password change: still the password before it.
        at(4);
        rename(&f, id, "Site 3");
        assert_eq!(previous(&f, id), Some(("p2".into(), t3)));
        let shown = f.c.entry().previous_password(f.v, id).unwrap().unwrap();
        let text = format!("{shown:?}");
        assert!(!text.contains("p2"), "{text}");
        // A Card has no password.
        let card =
            f.c.entry()
                .save(
                    f.v,
                    &Entry::new(EntryBody::Card(Card {
                        title: "Visa".into(),
                        holder: "A".into(),
                        number: "4111".into(),
                        expiry: "12/30".into(),
                        cvv: "123".into(),
                        notes: String::new(),
                    })),
                )
                .unwrap();
        at(5);
        let mut e = f.c.entry().get(f.v, card).unwrap();
        let EntryBody::Card(c) = &mut e.body else {
            panic!("not a card");
        };
        c.cvv = "456".into();
        f.c.entry().save(f.v, &e).unwrap();
        assert_eq!(previous(&f, card), None);
        // A missing entry gives none; a vault this session cannot read is not found.
        assert_eq!(previous(&f, EntryId([5; 16])), None);
        assert!(matches!(
            f.c.entry().previous_password(VaultId([9; 32]), id),
            Err(Error::NotFound)
        ));
        // A deleted entry shows no old password.
        at(6);
        f.c.entry().delete(f.v, id).unwrap();
        assert_eq!(previous(&f, id), None);
    }

    #[test]
    fn previous_password_skips_records_that_do_not_open() {
        let f = fixture();
        let id = f.c.entry().save(f.v, &login("Site")).unwrap();
        f.now.store(TEST_NOW_MS + 2_000, Ordering::SeqCst);
        set_password(&f, id, "new");
        // Two records of the entry under another key: one between the two versions, one above
        // both. Stored directly, so no processing moves them to quarantine.
        let other = crate::testutil::identity_n(9);
        let wrong = VaultKey::from_bytes([9; 32]);
        let mut e = f.c.entry().get(f.v, id).unwrap();
        let EntryBody::Login(l) = &mut e.body else {
            panic!("not a login");
        };
        l.password = "unreadable".into();
        for (seq, wall_ms) in [(1, TEST_NOW_MS + 1_000), (2, TEST_NOW_MS + 5_000)] {
            let hlc = Hlc {
                wall_ms,
                counter: 0,
            };
            let r = crate::testutil::foreign_record(&other, f.v, &e, hlc, seq, None, &wrong);
            f.c.store().tx(|tx| Store::insert_record(tx, &r)).unwrap();
        }
        assert_eq!(store_at(&f).records_for_entry(f.v, id).unwrap().len(), 4);
        assert_eq!(previous(&f, id), Some(("pw".into(), TEST_NOW_MS + 2_000)));
    }

    #[test]
    fn passkey_move_keeps_credential_id_and_key() {
        let f = fixture();
        let (c, a) = (&f.c, f.v);
        let b = c.vault().create("Other").unwrap();
        let pk = Entry::new(EntryBody::Passkey(Passkey {
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            user_handle: vec![1, 2, 3],
            user_name: "ala".into(),
            credential_id: vec![4, 5, 6],
            private_key: vec![7; 40],
            created_at: 5,
        }));
        let id = c.entry().save(a, &pk).unwrap();
        let new = c.entry().move_to_vault(a, id, b).unwrap();
        assert_eq!(c.entry().get(b, new).unwrap().body, pk.body);
        assert!(matches!(c.entry().get(a, id), Err(Error::NotFound)));
        assert_eq!(c.search("example.com").unwrap().len(), 1);
    }
}
