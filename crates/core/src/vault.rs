//! Vaults (§4.2, §6 Create): genesis, list, rename, members and the relay setting. Also the
//! one write path for entry records (`write_entry_record_with`) that every entry save uses.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::Transaction;

use crate::core::{Core, CoreEvent, Unlocked};
use crate::crypto::{self, TopicKey, VaultKey};
use crate::entry::open_current;
use crate::hlc::Hlc;
use crate::index::{IndexRow, seal_row};
use crate::members::{MemberRecord, Role, valid_members};
use crate::model::{Entry, EntryBody, Kind, VaultMeta};
use crate::record::{HeaderFields, Record, seal};
use crate::schema::NAME_LIMIT;
use crate::store::{InsertOutcome, Store};
use crate::{EntryId, Error, PeerId, Result, VaultId};

/// Vault calls; `Core::vault()`.
pub struct VaultApi<'a> {
    core: &'a Core,
}

/// One readable vault, as the vault list shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultSummary {
    pub id: VaultId,
    pub name: String,
    /// Live entries that are not folders.
    pub entry_count: usize,
    pub quarantined: usize,
    pub allow_relay: bool,
    /// Device identities seen on two computers (§5).
    pub forked: Vec<MemberInfo>,
}

impl std::fmt::Debug for VaultSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSummary")
            .field("id", &self.id)
            .field("entry_count", &self.entry_count)
            .field("quarantined", &self.quarantined)
            .field("allow_relay", &self.allow_relay)
            .field("forked", &self.forked)
            .finish_non_exhaustive()
    }
}

/// A vault member. `name` is the device name this device knows for the peer (`peers.name`,
/// SQ4); for this device it is `CoreConfig::device_name`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MemberInfo {
    pub peer: PeerId,
    pub name: Option<String>,
    pub is_self: bool,
}

/// The key store account of a vault's topic key (§4.5).
pub(crate) fn topic_key_account(vault: VaultId) -> String {
    format!("topic-key/{}", vault.to_hex())
}

/// The header fields of the next record of an entry: `seq` and `hlc` as given, `base` the
/// current record of `history` (`entry::open_current`, the rule `get` uses), and the vault
/// key generation v1 writes. The write path and `entry.measure` both build their header
/// here, so they agree.
pub(crate) fn next_header_fields(
    vault: VaultId,
    entry_id: EntryId,
    seq: u64,
    hlc: Hlc,
    history: &[Record],
    vk: &VaultKey,
) -> HeaderFields {
    let base = open_current(history, vk).map(|(r, _)| (r.header.author, r.header.seq));
    HeaderFields {
        vault_id: vault,
        entry_id,
        seq,
        hlc,
        vault_key_gen: 0,
        base,
    }
}

/// A vault name is 1 to `NAME_LIMIT` UTF-8 bytes (§4.3).
fn check_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::Schema("vault name is empty".into()));
    }
    if name.len() > NAME_LIMIT {
        return Err(Error::Schema(format!(
            "vault name is {} bytes, limit is {NAME_LIMIT}",
            name.len()
        )));
    }
    Ok(())
}

impl Core {
    pub fn vault(&self) -> VaultApi<'_> {
        VaultApi { core: self }
    }

    /// The one write path for an entry record (§4.4), inside `tx`: stamps the clock and
    /// stores it, takes the next own `seq`, sets `base` to the entry's current record,
    /// seals (validation and the 65,536-byte limit), stores the record and its encrypted
    /// index row. `vk` is the vault key, which the caller read from `u` (`create` writes
    /// before its key is in the unlocked state). Call it inside `commit_write`, which commits
    /// and then updates the in-memory index.
    pub(crate) fn write_entry_record_with(
        &self,
        tx: &Transaction,
        u: &Unlocked,
        vault: VaultId,
        vk: &VaultKey,
        entry: &Entry,
    ) -> Result<(Record, IndexRow)> {
        // First, so a refused write stamps nothing and stores nothing (SQ34).
        if self.is_write_blocked(vault) {
            return Err(Error::OwnHistoryBehind);
        }
        let me = self.peer_id();
        let hlc = self.stamp(tx)?;
        let seq = Store::next_seq(tx, vault, me)?;
        let history = Store::records_for_entry_tx(tx, vault, entry.entry_id)?;
        let header = next_header_fields(vault, entry.entry_id, seq, hlc, &history, vk);
        let record = seal(header, entry, vk, self.identity())?;
        if Store::insert_record(tx, &record)? != InsertOutcome::Inserted {
            return Err(Error::Storage("own record conflicts".into()));
        }
        let row = IndexRow::from_entry(vault, entry, record.version());
        let blob = seal_row(&u.local_key(), &row)?;
        Store::put_index_row(
            tx,
            vault,
            entry.entry_id,
            u.generations(),
            record.version(),
            &blob,
        )?;
        // For `commit_writes`, which sends it once the transaction commits.
        self.local_buffer().push((vault, record.clone()));
        Ok((record, row))
    }

    /// The one way to write while unlocked. Takes the store mutex, then refuses a session
    /// that a `lock()` replaced (`Error::Locked`, nothing written): a later unlock already
    /// read the disk and would miss the write. Runs `f` in one transaction, commits, and puts
    /// the index row `f` returns in the in-memory index under the same store lock, so index
    /// updates apply in commit order. Once the check passes, a new unlock waits on the store
    /// mutex and reads the committed write.
    pub(crate) fn commit_write<R>(
        &self,
        u: &Unlocked,
        f: impl FnOnce(&Transaction) -> Result<(R, IndexRow)>,
    ) -> Result<R> {
        self.commit_writes(u, |tx| f(tx).map(|(out, row)| (out, vec![row])))
    }

    /// `commit_write` for a transaction that writes several records: `f` returns the index
    /// rows of all of them, and none reaches the in-memory index unless the commit succeeds.
    ///
    /// The records `f` creates through `write_entry_record_with` go to `local_writes` after the
    /// commit, still under the store lock, so receivers see them in commit order. A failed or
    /// rolled back transaction sends none of them.
    pub(crate) fn commit_writes<R>(
        &self,
        u: &Unlocked,
        f: impl FnOnce(&Transaction) -> Result<(R, Vec<IndexRow>)>,
    ) -> Result<R> {
        self.test_hook("write_before_store");
        let mut store = self.store();
        if !self.is_live(u) {
            return Err(Error::Locked);
        }
        // The store mutex is held until the end, so the buffer is ours.
        self.local_buffer().clear();
        let committed = store.tx(f);
        let written = std::mem::take(&mut *self.local_buffer());
        let (out, rows) = committed?;
        {
            let mut index = u.index_mut();
            for row in rows {
                index.upsert(row);
            }
        }
        self.publish_local_writes(written);
        Ok(out)
    }

    /// Writes `entry` to `vault` through `commit_write`. `Error::NotFound` without the vault
    /// key. The entry API has its own closure (`save` also dismisses lost versions).
    #[cfg(test)]
    pub(crate) fn write_entry(
        &self,
        u: &Unlocked,
        vault: VaultId,
        entry: &Entry,
    ) -> Result<Record> {
        self.commit_write(u, |tx| {
            let keys = u.vault_keys();
            let vk = keys.get(&vault).ok_or(Error::NotFound)?;
            self.write_entry_record_with(tx, u, vault, vk, entry)
        })
    }

    /// Installs `vault` on this device after a join, or in a test: the one commit of a vault
    /// that another device created. Needs the unlocked state (`Error::Locked` otherwise, nothing
    /// stored). In this order, which `process_entries` needs (it skips a vault without a key):
    ///
    /// 1. One transaction (`commit_writes`): the `vaults` row with `genesis` (an existing row
    ///    is fine), the vault key wrapped under the local key (replacing an earlier value),
    ///    every record of `members`, and with `allow_relay` "Allow relayed sync" on (the
    ///    joiner's relay consent, §4.8 step 4; `false` leaves the toggle as it is). No index
    ///    rows.
    /// 2. The vault key joins the unlocked state.
    /// 3. The topic key goes to the key store.
    /// 4. `ingest_records` stores `vault_meta` and processes it, so the vault is listed with
    ///    its name. A failure of that processing (`IngestReport::deferred`) is not an error:
    ///    everything is stored then, and the next ingest into the vault or the next unlock
    ///    processes the record (until then the vault is listed without a name).
    ///
    /// Every step can run again, so a call that failed in step 3 or 4 is repeated with the same
    /// arguments. The caller checked `members` (the joiner checks the whole chain, `join`): they
    /// are stored as given. `vault_meta` must be the record of an author in `members`;
    /// `ingest_records` refuses it otherwise.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn install_vault(
        &self,
        vault: VaultId,
        genesis: PeerId,
        vault_key: Box<VaultKey>,
        topic_key: &TopicKey,
        members: Vec<MemberRecord>,
        vault_meta: Record,
        allow_relay: bool,
    ) -> Result<()> {
        self.with_unlocked(|u| {
            self.commit_writes(u, |tx| {
                Store::insert_vault(tx, vault, genesis)?;
                let wrapped = crypto::wrap_vault_key(&u.local_key(), vault, &vault_key);
                Store::put_wrapped_key(tx, vault, u.generations().0, &wrapped)?;
                for member in &members {
                    Store::insert_member(tx, member)?;
                }
                if allow_relay {
                    Store::set_allow_relay(tx, vault, true)?;
                }
                Ok(((), Vec::new()))
            })?;
            u.add_vault_key(vault, vault_key);
            self.keystore()
                .put(&topic_key_account(vault), topic_key.as_bytes())?;
            // A deferred processing step is healed later (see above).
            self.ingest_records(vault, vec![vault_meta], false)?;
            Ok(())
        })
    }

    /// The local part of Leave (§6): deletes everything this device stores of `vault`, forgets
    /// its key and index rows in memory, removes its topic key from the key store and sends
    /// `VaultsChanged`. `Node::leave` does the rest (sessions, invite, topic).
    ///
    /// Needs the unlocked state (`Error::Locked`, nothing changed). `Error::NotFound` for a vault
    /// this device has not created or joined; the test is the `vaults` row, so a vault whose
    /// key did not unwrap can be left too. One transaction (`Store::delete_vault`) deletes the
    /// rows. The vault key and the index rows leave memory while the store mutex is still held,
    /// so a write cannot use the key after the rows are gone, and an unlock sees either all or
    /// nothing of the vault. Then the topic key is deleted. A failure of that delete is not an
    /// error: the vault is gone, `vault_topics` lists only vaults with a row, and a later join
    /// of the vault writes the item again.
    ///
    /// A `lock()` after the commit does not turn the result into `Locked`: the vault is gone, so
    /// the call returns `Ok`.
    pub(crate) fn leave_vault(&self, vault: VaultId) -> Result<()> {
        let mut deleted = false;
        let out = self.with_unlocked(|u| {
            let mut store = self.store();
            // Like `commit_writes`: a session that a lock replaced must not delete, because the
            // new session already read the vault.
            if !self.is_live(u) {
                return Err(Error::Locked);
            }
            known(&store, vault)?;
            store.tx(|tx| Store::delete_vault(tx, vault))?;
            deleted = true;
            u.remove_vault_key(vault);
            u.index_mut().remove_vault(vault);
            // Best effort, as after a password change: the freed pages and the old versions of
            // them in the log would keep the wrapped key and the records until a checkpoint.
            let _ = store.checkpoint();
            Ok(())
        });
        if !deleted {
            return out;
        }
        // A stale item is harmless (see above).
        let _ = self.keystore().delete(&topic_key_account(vault));
        self.broadcast(CoreEvent::VaultsChanged);
        self.broadcast(CoreEvent::ClientsChanged);
        Ok(())
    }

    fn member_info(&self, peer: PeerId, names: &BTreeMap<PeerId, String>) -> MemberInfo {
        let is_self = peer == self.peer_id();
        let name = names
            .get(&peer)
            .cloned()
            .or_else(|| is_self.then(|| self.device_name().to_owned()));
        MemberInfo {
            peer,
            name,
            is_self,
        }
    }
}

impl VaultApi<'_> {
    /// Every vault this session can read, sorted by name, then id. A vault without a
    /// `VaultMeta` index row shows an empty name.
    pub fn list(&self) -> Result<Vec<VaultSummary>> {
        let core = self.core;
        core.with_unlocked(|u| {
            let ids: Vec<VaultId> = u.vault_keys().keys().copied().collect();
            let shown: Vec<(VaultId, String, usize)> = {
                let index = u.index();
                ids.into_iter()
                    .map(|id| {
                        let rows = index.rows().iter().filter(|r| r.vault == id);
                        let name = rows
                            .clone()
                            .find(|r| {
                                r.entry_id == EntryId::VAULT_META && r.kind == Kind::VaultMeta
                            })
                            .map(|r| r.title.to_string())
                            .unwrap_or_default();
                        let count = rows
                            .filter(|r| {
                                !r.deleted && !matches!(r.kind, Kind::VaultMeta | Kind::Folder)
                            })
                            .count();
                        (id, name, count)
                    })
                    .collect()
            };
            let store = core.store();
            let mut out = Vec::with_capacity(shown.len());
            for (id, name, entry_count) in shown {
                let forked = store.forked_authors(id)?;
                let names = if forked.is_empty() {
                    BTreeMap::new()
                } else {
                    store.peer_names(id)?
                };
                out.push(VaultSummary {
                    id,
                    name,
                    entry_count,
                    quarantined: store.quarantine_count(id)?,
                    allow_relay: store.allow_relay(id)?,
                    forked: forked
                        .into_keys()
                        .map(|p| core.member_info(p, &names))
                        .collect(),
                });
            }
            drop(store);
            out.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
            Ok(out)
        })
    }

    /// Creates a vault (§6 Create) in one transaction: the pinned genesis author, the
    /// self-signed genesis member record, the `VaultMeta` record and the wrapped vault key.
    /// The topic key goes to the key store before the commit and is deleted again if the
    /// commit fails. Then the key joins the unlocked state and `VaultsChanged` goes out.
    ///
    /// A `lock()` while this runs returns `Error::Locked`; a vault already committed stays
    /// and shows after the next unlock.
    pub fn create(&self, name: &str) -> Result<VaultId> {
        check_name(name)?;
        let core = self.core;
        core.with_unlocked(|u| {
            let vault = VaultId::random();
            let vk = Box::new(VaultKey::generate());
            let topic_key = crypto::topic_key(&vk);
            let account = topic_key_account(vault);
            let me = core.peer_id();
            let now = core.now_ms();
            let entry = Entry {
                entry_id: EntryId::VAULT_META,
                folder: None,
                created_at: now,
                updated_at: now,
                deleted: false,
                body: EntryBody::VaultMeta(VaultMeta {
                    name: name.to_owned(),
                    created_by: me,
                    created_at: now,
                }),
            };
            let mut key_stored = false;
            let written = core.commit_write(u, |tx| {
                if !Store::insert_vault(tx, vault, me)? {
                    return Err(Error::Storage("vault id already in use".into()));
                }
                let id = core.identity();
                let hlc = core.stamp(tx)?;
                let genesis = MemberRecord::sign(vault, me, id.enc_public(), Role::Full, hlc, id);
                if !Store::insert_member(tx, &genesis)? {
                    return Err(Error::Storage("genesis member already stored".into()));
                }
                let wrapped = crypto::wrap_vault_key(&u.local_key(), vault, &vk);
                Store::put_wrapped_key(tx, vault, u.generations().0, &wrapped)?;
                let (_, row) = core.write_entry_record_with(tx, u, vault, &vk, &entry)?;
                core.keystore().put(&account, topic_key.as_bytes())?;
                key_stored = true;
                crate::failpoint::hit("create_vault_commit")?;
                Ok(((), row))
            });
            if let Err(e) = written {
                if key_stored {
                    // The commit error is the one to report; a stale item is harmless.
                    let _ = core.keystore().delete(&account);
                }
                return Err(e);
            }
            // No other call knows `vault` yet, so adding its key after the store lock is safe.
            u.add_vault_key(vault, vk);
            core.broadcast(CoreEvent::VaultsChanged);
            Ok(vault)
        })
    }

    /// Writes a new `VaultMeta` record with `name`; its `base` is the previous one. The
    /// creator and creation time stay. `Error::NotFound` for a vault this session cannot
    /// read.
    pub fn rename(&self, vault: VaultId, name: &str) -> Result<()> {
        check_name(name)?;
        let core = self.core;
        core.with_unlocked(|u| {
            core.commit_write(u, |tx| {
                let keys = u.vault_keys();
                let vk = keys.get(&vault).ok_or(Error::NotFound)?;
                // The current record by the one rule (`open_current`), as `get` reads it.
                let history = Store::records_for_entry_tx(tx, vault, EntryId::VAULT_META)?;
                let mut entry = open_current(&history, vk)
                    .map(|(_, e)| e)
                    .filter(|e| e.kind() == Kind::VaultMeta)
                    .ok_or(Error::NotFound)?;
                let EntryBody::VaultMeta(meta) = &mut entry.body else {
                    unreachable!("filtered on Kind::VaultMeta");
                };
                meta.name = name.to_owned();
                entry.updated_at = core.now_ms();
                let (_, row) = core.write_entry_record_with(tx, u, vault, vk, &entry)?;
                Ok(((), row))
            })?;
            core.broadcast(CoreEvent::VaultsChanged);
            Ok(())
        })
    }

    /// The valid members of `vault` (§4.2), once per peer. Member records are plaintext, so
    /// this works while locked.
    pub fn members(&self, vault: VaultId) -> Result<Vec<MemberInfo>> {
        let (genesis, records, names) = {
            let store = self.core.store();
            let genesis = store.vault_genesis(vault)?.ok_or(Error::NotFound)?;
            (genesis, store.members(vault)?.0, store.peer_names(vault)?)
        };
        let mut seen = BTreeSet::new();
        Ok(valid_members(vault, &genesis, &records)
            .into_iter()
            .filter(|r| seen.insert(r.member))
            .map(|r| self.core.member_info(r.member, &names))
            .collect())
    }

    /// Every vault on this device, in id order. Works while locked (`list` needs the vault
    /// keys).
    pub fn ids(&self) -> Result<Vec<VaultId>> {
        self.core.store().vault_ids()
    }

    /// How many records of `vault` are in its log, quarantine not counted. Works while locked.
    pub fn record_count(&self, vault: VaultId) -> Result<u64> {
        let store = self.core.store();
        known(&store, vault)?;
        store.record_count(vault)
    }

    /// How many records of `vault` are in quarantine. Works while locked.
    pub fn quarantine_count(&self, vault: VaultId) -> Result<usize> {
        let store = self.core.store();
        known(&store, vault)?;
        store.quarantine_count(vault)
    }

    /// Whether `vault` may use relays (SQ5); off by default. Works while locked.
    pub fn allow_relay(&self, vault: VaultId) -> Result<bool> {
        let store = self.core.store();
        known(&store, vault)?;
        store.allow_relay(vault)
    }

    /// Sets the relay opt-in of `vault` and broadcasts `VaultsChanged`. Works while locked.
    pub fn set_allow_relay(&self, vault: VaultId, allow: bool) -> Result<()> {
        {
            let mut store = self.core.store();
            known(&store, vault)?;
            store.tx(|tx| Store::set_allow_relay(tx, vault, allow))?;
        }
        self.core.broadcast(CoreEvent::VaultsChanged);
        Ok(())
    }
}

/// `Error::NotFound` unless `vault` is created or joined on this device.
fn known(store: &Store, vault: VaultId) -> Result<()> {
    store.vault_genesis(vault)?.map(drop).ok_or(Error::NotFound)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::keystore::{KeyStore, MemoryKeyStore};
    use crate::model::{Folder, Login};
    use crate::testutil::{
        add_peer_member, core_in, install_from, install_from_with, reopen, vault_key,
    };

    const PW: &str = "correct horse";

    fn setup() -> (tempfile::TempDir, Core, MemoryKeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let (c, ks, _) = core_in(dir.path());
        c.setup(PW).unwrap();
        (dir, c, ks)
    }

    fn store_at(dir: &Path) -> Store {
        Store::open(&dir.join("p2pass.db")).unwrap()
    }

    fn names(list: Result<Vec<VaultSummary>>) -> Vec<String> {
        list.unwrap().into_iter().map(|v| v.name).collect()
    }

    fn meta_records(dir: &Path, v: VaultId) -> Vec<Record> {
        store_at(dir)
            .records_for_entry(v, EntryId::VAULT_META)
            .unwrap()
    }

    fn login(title: &str) -> Entry {
        Entry::new(EntryBody::Login(Login {
            title: title.into(),
            username: "u".into(),
            password: "p".into(),
            urls: vec![],
            totp_secret: None,
            notes: String::new(),
        }))
    }

    /// A second set-up core that `host` already lists as a member of `vault`.
    fn joiner(host: &Core, vault: VaultId) -> (tempfile::TempDir, Core, MemoryKeyStore) {
        let dir = tempfile::tempdir().unwrap();
        let (b, ks, _) = core_in(dir.path());
        b.setup(PW).unwrap();
        add_peer_member(host, &b, vault);
        (dir, b, ks)
    }

    #[test]
    fn install_vault_makes_the_vault_listed_and_readable_after_it_returns() {
        let (da, a, _) = setup();
        let v = a.vault().create("Shared").unwrap();
        let (db, b, ks_b) = joiner(&a, v);

        // Locked: the call needs the unlocked state and stores nothing.
        b.lock();
        assert!(matches!(install_from(&a, &b, v), Err(Error::Locked)));
        assert_eq!(store_at(db.path()).vault_genesis(v).unwrap(), None);
        b.unlock(PW).unwrap();

        let mut events = b.events();
        install_from(&a, &b, v).unwrap();
        // Listed with the name of the VaultMeta record, and both devices are members.
        let list = b.vault().list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!((list[0].id, list[0].name.as_str()), (v, "Shared"));
        let peers: BTreeSet<PeerId> = b
            .vault()
            .members(v)
            .unwrap()
            .into_iter()
            .map(|m| m.peer)
            .collect();
        assert_eq!(peers, BTreeSet::from([a.peer_id(), b.peer_id()]));
        assert!(
            std::iter::from_fn(|| events.try_recv().ok())
                .any(|e| matches!(e, CoreEvent::VaultsChanged))
        );
        // The vault key is in the unlocked state: a record of A opens on B.
        let id = a.entry().save(v, &login("from a")).unwrap();
        let record = store_at(da.path())
            .records_for_entry(v, id)
            .unwrap()
            .remove(0);
        b.ingest_records(v, vec![record], false).unwrap();
        assert!(matches!(
            b.entry().get(v, id).unwrap().body,
            EntryBody::Login(l) if l.title == "from a"
        ));
        // The topic key is in the key store.
        let topic = KeyStore::Memory(ks_b)
            .get(&topic_key_account(v))
            .unwrap()
            .expect("topic key item");
        let expected = crypto::topic_key(&vault_key(&a, v));
        assert_eq!(topic.as_slice(), expected.as_bytes().as_slice());
        // The wrapped key and the index row are on disk: a restart shows the same.
        b.lock();
        b.unlock(PW).unwrap();
        assert_eq!(names(b.vault().list()), ["Shared"]);
        assert!(b.entry().get(v, id).is_ok());
    }

    #[test]
    fn install_vault_turns_on_relayed_sync_only_when_asked() {
        // §4.8 step 4: the joiner's relay consent turns the toggle on, in the install.
        let (_da, a, _) = setup();
        let v = a.vault().create("Shared").unwrap();
        let (_db, b, _) = joiner(&a, v);
        install_from(&a, &b, v).unwrap();
        assert!(
            !b.vault().allow_relay(v).unwrap(),
            "off without the consent"
        );
        install_from_with(&a, &b, v, true).unwrap();
        assert!(b.vault().allow_relay(v).unwrap());
        // An install without the consent (a re-join) does not turn it off.
        install_from(&a, &b, v).unwrap();
        assert!(b.vault().allow_relay(v).unwrap());
        // A locked install stores nothing, the toggle neither.
        let (_dc, c, _) = joiner(&a, v);
        c.lock();
        assert!(matches!(
            install_from_with(&a, &c, v, true),
            Err(Error::Locked)
        ));
        assert!(!c.store().allow_relay(v).unwrap());
    }

    #[test]
    fn install_vault_tolerates_an_existing_vaults_row() {
        let (_da, a, _) = setup();
        let v = a.vault().create("Shared").unwrap();
        let (db, b, _) = joiner(&a, v);
        // The row of an earlier, interrupted install.
        assert!(
            b.store()
                .tx(|tx| Store::insert_vault(tx, v, a.peer_id()))
                .unwrap()
        );
        install_from(&a, &b, v).unwrap();
        assert_eq!(names(b.vault().list()), ["Shared"]);
        // Installing again changes nothing and fails nothing.
        install_from(&a, &b, v).unwrap();
        assert_eq!(names(b.vault().list()), ["Shared"]);
        let s = store_at(db.path());
        assert_eq!(s.vault_ids().unwrap(), [v]);
        assert_eq!(s.vault_genesis(v).unwrap(), Some(a.peer_id()));
        assert_eq!(s.members(v).unwrap().0.len(), 2);
        assert_eq!(s.wrapped_keys(0).unwrap().len(), 1);
        assert_eq!(
            s.records_for_entry(v, EntryId::VAULT_META).unwrap().len(),
            1
        );

        // An install whose processing step fails stores everything and returns Ok: the vault
        // is listed without a name until the next processing (here a repeat) heals it.
        let (dc, c, _) = joiner(&a, v);
        crate::failpoint::arm("process_entries");
        install_from(&a, &c, v).unwrap();
        assert_eq!(store_at(dc.path()).vault_ids().unwrap(), [v]);
        assert_eq!(names(c.vault().list()), [""]);
        install_from(&a, &c, v).unwrap();
        assert_eq!(names(c.vault().list()), ["Shared"]);
    }

    #[test]
    fn create_vault_lists_with_name() {
        let (_dir, c, _) = setup();
        let v = c.vault().create("Personal").unwrap();
        assert_eq!(names(c.vault().list()), ["Personal"]);
        let list = c.vault().list().unwrap();
        assert_eq!(list[0].id, v);
        assert_eq!(list[0].entry_count, 0);
        assert_eq!(list[0].quarantined, 0);
        assert!(!list[0].allow_relay);
        assert!(list[0].forked.is_empty());
    }

    #[test]
    fn list_sorted_by_name_then_id() {
        let (_dir, c, _) = setup();
        c.vault().create("b").unwrap();
        let a1 = c.vault().create("a").unwrap();
        let a2 = c.vault().create("a").unwrap();
        let list = c.vault().list().unwrap();
        let got: Vec<_> = list.iter().map(|v| (v.name.as_str(), v.id)).collect();
        let (lo, hi) = if a1 < a2 { (a1, a2) } else { (a2, a1) };
        assert_eq!(got[..2], [("a", lo), ("a", hi)]);
        assert_eq!(got[2].0, "b");
    }

    #[test]
    fn create_requires_unlocked() {
        let (_dir, c, _) = setup();
        c.lock();
        assert!(matches!(c.vault().create("x"), Err(Error::Locked)));
        assert!(matches!(c.vault().list(), Err(Error::Locked)));
    }

    #[test]
    fn genesis_member_is_self_only() {
        let (dir, c, _) = setup();
        let v = c.vault().create("Personal").unwrap();
        let members = c.vault().members(v).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].peer, c.peer_id());
        assert!(members[0].is_self);
        assert_eq!(members[0].name.as_deref(), Some("test device"));
        let stored = store_at(dir.path()).members(v).unwrap().0;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].member, stored[0].added_by);
        assert_eq!(stored[0].role, crate::members::Role::Full);
        assert_eq!(
            store_at(dir.path()).vault_genesis(v).unwrap(),
            Some(c.peer_id())
        );
        // Members are plaintext: readable while locked.
        c.lock();
        assert_eq!(c.vault().members(v).unwrap().len(), 1);
        assert!(matches!(
            c.vault().members(VaultId([9; 32])),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn topic_key_stored_in_keystore() {
        let (_dir, c, ks) = setup();
        let v = c.vault().create("Personal").unwrap();
        let item = KeyStore::Memory(ks)
            .get(&format!("topic-key/{}", v.to_hex()))
            .unwrap()
            .expect("topic key item");
        assert_eq!(item.len(), 32);
        let expected = c
            .with_unlocked(|u| Ok(crypto::topic_key(&u.vault_keys()[&v]).as_bytes().to_vec()))
            .unwrap();
        assert_eq!(item.as_slice(), expected.as_slice());
    }

    #[test]
    fn rename_writes_new_vault_meta_record() {
        let (dir, c, _) = setup();
        let v = c.vault().create("Personal").unwrap();
        c.vault().rename(v, "Private").unwrap();
        assert_eq!(names(c.vault().list()), ["Private"]);
        let recs = meta_records(dir.path(), v);
        assert_eq!(recs.len(), 2);
        // Highest version first.
        let (new, old) = (&recs[0].header, &recs[1].header);
        let me = c.peer_id();
        assert_eq!((old.author, old.seq, old.base), (me, 1, None));
        assert_eq!((new.author, new.seq, new.base), (me, 2, Some((me, 1))));
        assert_eq!((old.vault_key_gen, new.vault_key_gen), (0, 0));
        assert!(new.hlc > old.hlc);
        // The renamed record keeps the creator and creation time.
        let vk = c
            .with_unlocked(|u| Ok(u.vault_keys()[&v].as_bytes().to_owned()))
            .unwrap();
        let vk = VaultKey::from_bytes(vk);
        let (a, b) = (recs[1].open(&vk).unwrap(), recs[0].open(&vk).unwrap());
        let (EntryBody::VaultMeta(a), EntryBody::VaultMeta(b)) = (&a.body, &b.body) else {
            panic!("not vault meta");
        };
        assert_eq!(
            (b.name.as_str(), b.created_by, b.created_at),
            ("Private", me, a.created_at)
        );
        assert!(matches!(
            c.vault().rename(VaultId([9; 32]), "x"),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn vault_name_limit() {
        let (_dir, c, _) = setup();
        assert!(matches!(
            c.vault().create(&"a".repeat(513)),
            Err(Error::Schema(_))
        ));
        assert!(matches!(c.vault().create(""), Err(Error::Schema(_))));
        // Limits count UTF-8 bytes: 257 × "ж" is 514 bytes.
        assert!(matches!(
            c.vault().create(&"ж".repeat(257)),
            Err(Error::Schema(_))
        ));
        let v = c.vault().create(&"ж".repeat(256)).unwrap();
        assert!(matches!(c.vault().rename(v, ""), Err(Error::Schema(_))));
        assert!(matches!(
            c.vault().rename(v, &"a".repeat(513)),
            Err(Error::Schema(_))
        ));
        c.vault().create(&"a".repeat(512)).unwrap();
        assert_eq!(c.vault().list().unwrap().len(), 2);
    }

    #[test]
    fn relay_toggle_default_off_and_persists() {
        let (dir, c, ks) = setup();
        let v = c.vault().create("Personal").unwrap();
        assert!(!c.vault().allow_relay(v).unwrap());
        c.vault().set_allow_relay(v, true).unwrap();
        assert!(c.vault().allow_relay(v).unwrap());
        assert!(c.vault().list().unwrap()[0].allow_relay);
        drop(c);
        // Plaintext setting: readable and writable while locked.
        let c = reopen(dir.path(), &ks);
        assert!(c.vault().allow_relay(v).unwrap());
        c.vault().set_allow_relay(v, false).unwrap();
        assert!(!c.vault().allow_relay(v).unwrap());
        let unknown = VaultId([9; 32]);
        assert!(matches!(
            c.vault().allow_relay(unknown),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            c.vault().set_allow_relay(unknown, true),
            Err(Error::NotFound)
        ));
    }

    #[test]
    fn vault_list_survives_lock_unlock() {
        let (dir, c, ks) = setup();
        let v = c.vault().create("Personal").unwrap();
        c.vault().rename(v, "Private").unwrap();
        c.lock();
        c.unlock(PW).unwrap();
        assert_eq!(names(c.vault().list()), ["Private"]);
        drop(c);
        let c = reopen(dir.path(), &ks);
        c.unlock(PW).unwrap();
        assert_eq!(names(c.vault().list()), ["Private"]);
        c.with_unlocked(|u| {
            assert_eq!(u.index_skipped, 0);
            assert_eq!(u.index().len(), 1);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn failed_create_leaves_nothing_behind() {
        let (dir, c, ks) = setup();
        let mut ev = c.events();
        crate::failpoint::arm("create_vault_commit");
        assert!(matches!(c.vault().create("x"), Err(Error::Storage(_))));
        assert_eq!(ks.accounts(), ["device-identity"]);
        let store = store_at(dir.path());
        assert!(store.vault_ids().unwrap().is_empty());
        assert!(store.wrapped_keys(0).unwrap().is_empty());
        assert!(store.index_rows(0, 0).unwrap().0.is_empty());
        assert!(c.vault().list().unwrap().is_empty());
        c.with_unlocked(|u| {
            assert!(u.vault_keys().is_empty());
            assert!(u.index().is_empty());
            Ok(())
        })
        .unwrap();
        assert!(ev.try_recv().is_err());
        c.vault().create("y").unwrap();
        assert_eq!(names(c.vault().list()), ["y"]);
    }

    #[test]
    fn create_rename_and_relay_broadcast_vaults_changed() {
        let (_dir, c, _) = setup();
        let mut ev = c.events();
        let v = c.vault().create("a").unwrap();
        assert!(matches!(ev.try_recv().unwrap(), CoreEvent::VaultsChanged));
        c.vault().rename(v, "b").unwrap();
        assert!(matches!(ev.try_recv().unwrap(), CoreEvent::VaultsChanged));
        c.vault().set_allow_relay(v, true).unwrap();
        assert!(matches!(ev.try_recv().unwrap(), CoreEvent::VaultsChanged));
        assert!(ev.try_recv().is_err());
    }

    #[test]
    fn every_write_persists_the_clock() {
        let (dir, c, _) = setup();
        let v = c.vault().create("a").unwrap();
        let store = store_at(dir.path());
        let member_hlc = store.members(v).unwrap().0[0].hlc;
        let meta_hlc = meta_records(dir.path(), v)[0].header.hlc;
        assert!(meta_hlc > member_hlc);
        assert_eq!(store.load_clock().unwrap(), meta_hlc);
        c.vault().rename(v, "b").unwrap();
        assert_eq!(
            store.load_clock().unwrap(),
            meta_records(dir.path(), v)[0].header.hlc
        );
    }

    #[test]
    fn list_counts_live_user_entries_only() {
        let (_dir, c, _) = setup();
        let v = c.vault().create("a").unwrap();
        c.with_unlocked(|u| {
            c.write_entry(u, v, &login("one"))?;
            c.write_entry(
                u,
                v,
                &Entry::new(EntryBody::Folder(Folder { name: "f".into() })),
            )?;
            let mut gone = login("two");
            c.write_entry(u, v, &gone)?;
            gone.deleted = true;
            c.write_entry(u, v, &gone)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(c.vault().list().unwrap()[0].entry_count, 1);
    }

    #[test]
    fn write_sets_base_to_current_record_and_updates_index() {
        let (dir, c, _) = setup();
        let v = c.vault().create("a").unwrap();
        let mut e = login("one");
        let (r1, r2) = c
            .with_unlocked(|u| {
                let r1 = c.write_entry(u, v, &e)?;
                e.body = login("two").body;
                let r2 = c.write_entry(u, v, &e)?;
                Ok((r1, r2))
            })
            .unwrap();
        // seq 1 is the VaultMeta record.
        assert_eq!((r1.header.seq, r1.header.base), (2, None));
        assert_eq!((r2.header.seq, r2.header.base), (3, Some((c.peer_id(), 2))));
        let titles = c
            .with_unlocked(|u| {
                Ok(u.index()
                    .rows()
                    .iter()
                    .filter(|r| r.entry_id == e.entry_id)
                    .map(|r| (r.title.to_string(), r.version))
                    .collect::<Vec<_>>())
            })
            .unwrap();
        assert_eq!(titles, [("two".to_string(), r2.version())]);
        assert_eq!(store_at(dir.path()).index_rows(0, 0).unwrap().0.len(), 2);
    }

    #[test]
    fn write_without_vault_key_is_not_found() {
        let (_dir, c, _) = setup();
        let res = c.with_unlocked(|u| c.write_entry(u, VaultId([9; 32]), &login("x")));
        assert!(matches!(res, Err(Error::NotFound)));
    }

    #[test]
    fn list_reports_forked_authors() {
        let (dir, c, _) = setup();
        let v = c.vault().create("a").unwrap();
        let other = PeerId([7; 32]);
        store_at(dir.path())
            .tx(|tx| Store::mark_forked(tx, v, other, 4))
            .unwrap();
        let forked = &c.vault().list().unwrap()[0].forked;
        assert_eq!(forked.len(), 1);
        assert_eq!(forked[0].peer, other);
        assert!(!forked[0].is_self);
    }

    #[test]
    fn ids_and_record_count_work_while_locked() {
        let (_dir, c, _) = setup();
        let v = c.vault().create("a").unwrap();
        let w = c.vault().create("b").unwrap();
        c.entry().save(v, &login("one")).unwrap();
        c.entry().save(v, &login("two")).unwrap();
        c.lock();
        let mut want = vec![v, w];
        want.sort();
        assert_eq!(c.vault().ids().unwrap(), want);
        // The VaultMeta record and the two entries; the VaultMeta record only.
        assert_eq!(c.vault().record_count(v).unwrap(), 3);
        assert_eq!(c.vault().record_count(w).unwrap(), 1);
    }

    #[test]
    fn record_count_of_an_unknown_vault_is_not_found() {
        let (_dir, c, _) = setup();
        c.vault().create("a").unwrap();
        assert!(matches!(
            c.vault().record_count(VaultId([9; 32])),
            Err(Error::NotFound)
        ));
    }

    /// A lock and a new unlock between a write's state read and its store lock: the new
    /// session read the disk first, so the old session must not write.
    #[test]
    fn write_from_a_replaced_session_is_refused() {
        let (dir, c, ks) = setup();
        let v = c.vault().create("a").unwrap();
        let relock = |c: &Core| {
            c.lock();
            c.unlock(PW).unwrap();
        };
        c.set_test_hook("write_before_store", relock);
        assert!(matches!(c.vault().create("b"), Err(Error::Locked)));
        c.set_test_hook("write_before_store", relock);
        assert!(matches!(c.vault().rename(v, "renamed"), Err(Error::Locked)));
        let e = login("x");
        c.set_test_hook("write_before_store", relock);
        let res = c.with_unlocked(|u| c.write_entry(u, v, &e));
        assert!(matches!(res, Err(Error::Locked)));

        // Nothing was committed.
        let store = store_at(dir.path());
        assert_eq!(store.vault_ids().unwrap(), [v]);
        assert_eq!(store.wrapped_keys(0).unwrap().len(), 1);
        assert_eq!(meta_records(dir.path(), v).len(), 1);
        assert!(store.records_for_entry(v, e.entry_id).unwrap().is_empty());
        assert_eq!(store.index_rows(0, 0).unwrap().0.len(), 1);
        assert_eq!(ks.accounts().len(), 2); // device identity and one topic key
        // The live session matches the disk, and writes work again.
        assert_eq!(names(c.vault().list()), ["a"]);
        c.with_unlocked(|u| {
            assert_eq!(u.index().len(), 1);
            assert_eq!(u.vault_keys().len(), 1);
            Ok(())
        })
        .unwrap();
        c.vault().rename(v, "b").unwrap();
        assert_eq!(names(c.vault().list()), ["b"]);
    }

    #[test]
    fn vault_name_not_on_disk_in_plaintext() {
        let (dir, c, _) = setup();
        let v = c.vault().create("CANARY-VAULT-9f2").unwrap();
        c.vault().rename(v, "CANARY-VAULT-9f2 renamed").unwrap();
        let check = || {
            let mut files = 0;
            for f in std::fs::read_dir(dir.path()).unwrap() {
                let path = f.unwrap().path();
                let bytes = std::fs::read(&path).unwrap();
                assert!(
                    !bytes.windows(16).any(|w| w == b"CANARY-VAULT-9f2"),
                    "plaintext vault name in {path:?}"
                );
                files += 1;
            }
            assert!(files >= 1);
        };
        // While open (records in the -wal file), then after close (checkpointed).
        check();
        drop(c);
        check();
    }

    #[test]
    fn quarantine_count_starts_at_zero() {
        let (_dir, c, _) = setup();
        let v = c.vault().create("a").unwrap();
        c.lock();
        assert_eq!(c.vault().quarantine_count(v).unwrap(), 0);
        assert!(matches!(
            c.vault().quarantine_count(VaultId([9; 32])),
            Err(Error::NotFound)
        ));
    }
}
