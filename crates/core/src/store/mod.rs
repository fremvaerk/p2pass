//! The SQLite store (§4.5): record log, quarantine, members, wrapped keys and the encrypted
//! index in one file. Only ciphertext, public keys and ids are stored, so SQL errors never
//! carry a secret.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::hlc::Hlc;
use crate::members::MemberRecord;
use crate::record::Record;
use crate::{ClientId, ClientInfo, ClientKind, EntryId, Error, KdfParams, PeerId, Result, VaultId};

#[cfg(test)]
mod tests;

/// Migration 1.
const SCHEMA_V1: &str = include_str!("schema.sql");

/// Migration 2: the connected apps (`clients`, `client_vaults`).
const SCHEMA_V2: &str = include_str!("schema_v2.sql");

/// The schema version this build writes.
const SCHEMA_VERSION: i64 = 2;

/// The tables that hold rows of a vault, keyed by `vault_id`, in the order `delete_vault` clears
/// them (`vaults` last). `devices` and `settings` are the only other tables and are device-wide.
const VAULT_TABLES: [&str; 10] = [
    "wrapped_keys",
    "records",
    "quarantine",
    "entry_index",
    "members",
    "peers",
    "vault_settings",
    "dismissed_lost",
    "client_vaults",
    "vaults",
];

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Storage(e.to_string())
    }
}

/// SQLite integers are signed 64-bit; ids and counters above that cannot be stored.
fn to_i64(v: u64) -> Result<i64> {
    i64::try_from(v).map_err(|_| Error::Storage("integer out of range".into()))
}

fn corrupt() -> Error {
    Error::Storage("stored value is malformed".into())
}

fn peer_id(b: Vec<u8>) -> Result<PeerId> {
    Ok(PeerId(b.try_into().map_err(|_| corrupt())?))
}

fn vault_id(b: Vec<u8>) -> Result<VaultId> {
    Ok(VaultId(b.try_into().map_err(|_| corrupt())?))
}

type ClientRowRaw = (Vec<u8>, String, String, i64);

fn client_row(r: &rusqlite::Row) -> rusqlite::Result<ClientRowRaw> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn client_vaults_on(conn: &Connection, client: ClientId) -> Result<Option<BTreeSet<VaultId>>> {
    let exists = conn
        .query_row(
            "SELECT 1 FROM clients WHERE client_id = ?1",
            params![client.0],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !exists {
        return Ok(None);
    }
    let mut stmt = conn.prepare("SELECT vault_id FROM client_vaults WHERE client_id = ?1")?;
    let ids = stmt
        .query_map(params![client.0], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ids.into_iter()
        .map(vault_id)
        .collect::<Result<_>>()
        .map(Some)
}

/// The local database.
pub struct Store {
    conn: Connection,
}

/// Creates the file with mode 0600 before SQLite sees it. SQLite gives the `-wal` and `-shm`
/// files the mode of the main file.
fn create_private_file(path: &Path) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .map(drop)
        .map_err(|e| Error::Storage(e.to_string()))
}

impl Store {
    /// Opens (and on first use creates) the database at `path`.
    pub fn open(path: &Path) -> Result<Store> {
        create_private_file(path)?;
        let mut conn = Connection::open(path)?;
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.pragma_update(None, "secure_delete", true)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if !(0..=SCHEMA_VERSION).contains(&version) {
            return Err(Error::Storage("database is newer than this app".into()));
        }
        if version < SCHEMA_VERSION {
            // All missing migrations run in one transaction: a failure keeps the old version.
            let tx = conn.transaction()?;
            if version < 1 {
                tx.execute_batch(SCHEMA_V1)?;
            }
            if version < 2 {
                tx.execute_batch(SCHEMA_V2)?;
            }
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
        }
        Ok(Store { conn })
    }

    /// Runs `f` in one transaction: commit on `Ok`, roll back on `Err`.
    pub fn tx<R>(&mut self, f: impl FnOnce(&Transaction) -> Result<R>) -> Result<R> {
        let tx = self.conn.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// Copies the write-ahead log into the database file and truncates the log
    /// (`PRAGMA wal_checkpoint(TRUNCATE)`), so pages of a replaced generation do not stay in
    /// the `-wal` file. A reader that holds an old snapshot keeps the log from shrinking; that is
    /// the `Err` or a partial checkpoint, and callers treat it as best effort.
    pub fn checkpoint(&self) -> Result<()> {
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// Runs `f` inside a savepoint of `tx`. The outer `Result` is the savepoint itself; the
    /// inner one is `f`'s. If `f` fails, only what it wrote is rolled back and `tx` goes on,
    /// so one damaged item does not undo the rest of a batch.
    pub fn savepoint<R>(
        tx: &Transaction,
        f: impl FnOnce(&Transaction) -> Result<R>,
    ) -> Result<Result<R>> {
        tx.execute_batch("SAVEPOINT item")?;
        let out = f(tx);
        if out.is_ok() {
            tx.execute_batch("RELEASE item")?;
        } else {
            tx.execute_batch("ROLLBACK TO item; RELEASE item")?;
        }
        Ok(out)
    }

    // --- connected apps ---

    /// Adds a client and its vault set. `token_hash` is BLAKE3 of the token.
    pub(crate) fn insert_client(
        tx: &Transaction,
        client: ClientId,
        kind: ClientKind,
        label: &str,
        token_hash: &[u8; 32],
        created_at: u64,
        vaults: &BTreeSet<VaultId>,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO clients (client_id, kind, label, token_hash, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                client.0,
                kind.as_str(),
                label,
                token_hash,
                to_i64(created_at)?
            ],
        )?;
        for v in vaults {
            tx.execute(
                "INSERT INTO client_vaults (client_id, vault_id) VALUES (?1, ?2)",
                params![client.0, v.0],
            )?;
        }
        Ok(())
    }

    /// Replaces the vault set of `client`. `NotFound` for an unknown client.
    pub(crate) fn replace_client_vaults(
        tx: &Transaction,
        client: ClientId,
        vaults: &BTreeSet<VaultId>,
    ) -> Result<()> {
        if Store::client_vaults_tx(tx, client)?.is_none() {
            return Err(Error::NotFound);
        }
        tx.execute(
            "DELETE FROM client_vaults WHERE client_id = ?1",
            params![client.0],
        )?;
        for v in vaults {
            tx.execute(
                "INSERT INTO client_vaults (client_id, vault_id) VALUES (?1, ?2)",
                params![client.0, v.0],
            )?;
        }
        Ok(())
    }

    /// Deletes a client (its vault rows go with it). `NotFound` for an unknown client.
    pub(crate) fn delete_client(tx: &Transaction, client: ClientId) -> Result<()> {
        let n = tx.execute(
            "DELETE FROM clients WHERE client_id = ?1",
            params![client.0],
        )?;
        if n == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// The vault set of `client`, or `None` if there is no such client.
    pub(crate) fn client_vaults_tx(
        tx: &Transaction,
        client: ClientId,
    ) -> Result<Option<BTreeSet<VaultId>>> {
        client_vaults_on(tx, client)
    }

    /// The kind and the vault set of `client`, or `None` if there is no such client. A write of
    /// a connected app (`ConnectedApi`) reads both inside its write transaction.
    pub(crate) fn client_access_tx(
        tx: &Transaction,
        client: ClientId,
    ) -> Result<Option<(ClientKind, BTreeSet<VaultId>)>> {
        let kind: Option<String> = tx
            .query_row(
                "SELECT kind FROM clients WHERE client_id = ?1",
                params![client.0],
                |r| r.get(0),
            )
            .optional()?;
        let Some(kind) = kind else {
            return Ok(None);
        };
        let kind = ClientKind::parse(&kind).ok_or_else(corrupt)?;
        // The row exists in this transaction, so the vault set is there too.
        let vaults = client_vaults_on(tx, client)?.unwrap_or_default();
        Ok(Some((kind, vaults)))
    }

    /// The client with this token hash.
    pub(crate) fn client_by_hash(&self, hash: &[u8; 32]) -> Result<Option<ClientInfo>> {
        self.client_where("c.token_hash = ?1", hash.as_slice())
    }

    /// The client with this id.
    pub(crate) fn client_by_id(&self, client: ClientId) -> Result<Option<ClientInfo>> {
        self.client_where("c.client_id = ?1", client.0.as_slice())
    }

    fn client_where(&self, cond: &str, key: &[u8]) -> Result<Option<ClientInfo>> {
        let row = self
            .conn
            .query_row(
                &format!(
                    "SELECT c.client_id, c.kind, c.label, c.created_at FROM clients c WHERE {cond}"
                ),
                params![key],
                client_row,
            )
            .optional()?;
        row.map(|r| self.finish_client(r)).transpose()
    }

    /// Every client, sorted by `created_at`, then id.
    pub(crate) fn list_clients(&self) -> Result<Vec<ClientInfo>> {
        let mut stmt = self.conn.prepare(
            "SELECT client_id, kind, label, created_at FROM clients \
             ORDER BY created_at, client_id",
        )?;
        let rows = stmt
            .query_map([], client_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter().map(|r| self.finish_client(r)).collect()
    }

    fn finish_client(&self, (id, kind, label, created_at): ClientRowRaw) -> Result<ClientInfo> {
        let id = ClientId(id.try_into().map_err(|_| corrupt())?);
        let vaults = client_vaults_on(&self.conn, id)?.unwrap_or_default();
        Ok(ClientInfo {
            id,
            kind: ClientKind::parse(&kind).ok_or_else(corrupt)?,
            label,
            vaults,
            created_at: u64::try_from(created_at).map_err(|_| corrupt())?,
        })
    }

    // --- vaults and members ---

    /// Pins the genesis author of `vault`. Returns false if the vault is already known.
    pub fn insert_vault(tx: &Transaction, vault: VaultId, genesis: PeerId) -> Result<bool> {
        let n = tx.execute(
            "INSERT OR IGNORE INTO vaults (vault_id, genesis) VALUES (?1, ?2)",
            params![vault.0, genesis.0],
        )?;
        Ok(n == 1)
    }

    /// Deletes everything this device stores of `vault` (§6 Leave): the wrapped keys, records,
    /// quarantine, entry index rows, member records, peer rows, relay setting and dismissed
    /// lost versions, and last the `vaults` row, so `vault_genesis` is `None` again and a later
    /// join of the vault inserts it anew. Other vaults and the device tables stay. Phase 2 adds
    /// the connected-app ACL rows here. Call it inside the transaction of the leave.
    pub fn delete_vault(tx: &Transaction, vault: VaultId) -> Result<()> {
        for table in VAULT_TABLES {
            tx.execute(
                &format!("DELETE FROM {table} WHERE vault_id = ?1"),
                params![vault.0],
            )?;
        }
        Ok(())
    }

    /// The connection, for tests that change rows with SQL.
    #[cfg(test)]
    pub(crate) fn conn_for_test(&self) -> &Connection {
        &self.conn
    }

    /// Rows of `vault` in every table that has a `vault_id` column, found from the schema, so
    /// a table added later is counted too (tests of Leave).
    #[cfg(test)]
    pub(crate) fn vault_row_counts(&self, vault: VaultId) -> Result<BTreeMap<String, i64>> {
        let tables: Vec<String> = self
            .conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = BTreeMap::new();
        for table in tables {
            let has_vault_id = self
                .conn
                .prepare(&format!("SELECT name FROM pragma_table_info('{table}')"))?
                .query_map([], |r| r.get::<_, String>(0))?
                .any(|c| c.is_ok_and(|c| c == "vault_id"));
            if has_vault_id {
                let n = self.conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE vault_id = ?1"),
                    params![vault.0],
                    |r| r.get(0),
                )?;
                out.insert(table, n);
            }
        }
        Ok(out)
    }

    pub fn vault_genesis(&self, vault: VaultId) -> Result<Option<PeerId>> {
        self.conn
            .query_row(
                "SELECT genesis FROM vaults WHERE vault_id = ?1",
                [vault.0],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .map(peer_id)
            .transpose()
    }

    /// Whether `vault` has a `vaults` row, read inside `tx`. A writer that stores rows of a
    /// vault checks it in its own transaction: `delete_vault` (Leave) runs in a transaction
    /// too, so the two cannot interleave.
    pub fn has_vault(tx: &Transaction, vault: VaultId) -> Result<bool> {
        Ok(tx
            .query_row(
                "SELECT 1 FROM vaults WHERE vault_id = ?1",
                [vault.0],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Every known vault, in id order.
    pub fn vault_ids(&self) -> Result<Vec<VaultId>> {
        let mut stmt = self
            .conn
            .prepare("SELECT vault_id FROM vaults ORDER BY vault_id")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|b| vault_id(b?)).collect()
    }

    /// Stores a member record. Returns false for a duplicate `(vault, member, added_by)`.
    pub fn insert_member(tx: &Transaction, m: &MemberRecord) -> Result<bool> {
        let n = tx.execute(
            "INSERT OR IGNORE INTO members (vault_id, member, added_by, wire) VALUES (?1, ?2, ?3, ?4)",
            params![m.vault_id.0, m.member.0, m.added_by.0, m.to_wire()],
        )?;
        Ok(n == 1)
    }

    /// Every stored member record of `vault`, oldest insert first, and the number of rows
    /// skipped because their wire bytes do not decode (damage: one such row must not hide the
    /// other members). A skipped member is unknown until a peer sends it again.
    pub fn members(&self, vault: VaultId) -> Result<(Vec<MemberRecord>, usize)> {
        let mut stmt = self
            .conn
            .prepare("SELECT wire FROM members WHERE vault_id = ?1 ORDER BY rowid")?;
        let rows = stmt.query_map([vault.0], |r| r.get::<_, Vec<u8>>(0))?;
        let mut members = Vec::new();
        let mut undecodable = 0;
        for wire in rows {
            match MemberRecord::from_wire(&wire?) {
                Ok(m) => members.push(m),
                Err(_) => undecodable += 1,
            }
        }
        Ok((members, undecodable))
    }

    // --- records ---

    /// Stores a record in the log. `(vault, author, seq)` is looked up in the log and in
    /// quarantine: identical bytes are a silent `Duplicate` (§5). Different bytes are a
    /// `Conflict`: nothing is stored and the transaction goes on, so the caller can
    /// `mark_forked`.
    pub fn insert_record(tx: &Transaction, r: &Record) -> Result<InsertOutcome> {
        insert_row(tx, "records", r, None)
    }

    /// `insert_record` for a record from another device: an `Inserted` record is flagged
    /// unprocessed until `mark_processed` (or a move to quarantine) in a later processing step.
    pub fn insert_ingested(tx: &Transaction, r: &Record) -> Result<InsertOutcome> {
        let outcome = insert_row(tx, "records", r, None)?;
        if outcome == InsertOutcome::Inserted {
            let h = &r.header;
            tx.execute(
                "UPDATE records SET unprocessed = 1 WHERE vault_id = ?1 AND author = ?2 AND seq = ?3",
                params![h.vault_id.0, h.author.0, to_i64(h.seq)?],
            )?;
        }
        Ok(outcome)
    }

    /// Clears the unprocessed flag of every record of `entry`.
    pub fn mark_processed(tx: &Transaction, vault: VaultId, entry: EntryId) -> Result<()> {
        tx.execute(
            "UPDATE records SET unprocessed = 0
             WHERE vault_id = ?1 AND entry_id = ?2 AND unprocessed = 1",
            params![vault.0, entry.0],
        )?;
        Ok(())
    }

    /// The entries of `vault` with at least one unprocessed record.
    pub fn unprocessed_entries(&self, vault: VaultId) -> Result<BTreeSet<EntryId>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT entry_id FROM records WHERE vault_id = ?1 AND unprocessed = 1",
        )?;
        let rows = stmt.query_map([vault.0], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|e| Ok(EntryId(e?.try_into().map_err(|_| corrupt())?)))
            .collect()
    }

    /// Stores a record that failed validation, with the reason. It still counts toward the
    /// contiguous mark and is still forwarded (SQ11). Outcomes as for `insert_record`.
    pub fn insert_quarantine(tx: &Transaction, r: &Record, reason: &str) -> Result<InsertOutcome> {
        insert_row(tx, "quarantine", r, Some(reason))
    }

    /// Removes the record `(vault, author, seq)` from the log, the first half of a move to
    /// quarantine (`insert_quarantine` refuses a `(vault, author, seq)` the log still holds).
    /// Returns whether a row was removed.
    pub fn delete_record(
        tx: &Transaction,
        vault: VaultId,
        author: PeerId,
        seq: u64,
    ) -> Result<bool> {
        let n = tx.execute(
            "DELETE FROM records WHERE vault_id = ?1 AND author = ?2 AND seq = ?3",
            params![vault.0, author.0, to_i64(seq)?],
        )?;
        Ok(n == 1)
    }

    /// Per entry of `vault` with a record in the log, the highest record version
    /// `(wall_ms, counter, author)`. Reads header columns only, never the wire bytes.
    pub fn entry_heads(&self, vault: VaultId) -> Result<BTreeMap<EntryId, (u64, u32, PeerId)>> {
        let mut stmt = self.conn.prepare(
            "SELECT entry_id, wall_ms, counter, author FROM records WHERE vault_id = ?1",
        )?;
        let rows = stmt.query_map([vault.0], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut heads: BTreeMap<EntryId, (u64, u32, PeerId)> = BTreeMap::new();
        for row in rows {
            let (entry, wall, counter, author) = row?;
            let entry = EntryId(entry.try_into().map_err(|_| corrupt())?);
            let version = (
                u64::try_from(wall).map_err(|_| corrupt())?,
                u32::try_from(counter).map_err(|_| corrupt())?,
                peer_id(author)?,
            );
            heads
                .entry(entry)
                .and_modify(|v| *v = (*v).max(version))
                .or_insert(version);
        }
        Ok(heads)
    }

    /// `(author, seq, reason)` of every quarantined record of `vault`, in `(author, seq)` order.
    pub fn quarantined(&self, vault: VaultId) -> Result<Vec<(PeerId, u64, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT author, seq, reason FROM quarantine WHERE vault_id = ?1 ORDER BY author, seq",
        )?;
        let rows = stmt.query_map([vault.0], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (author, seq, reason) = row?;
            Ok((
                peer_id(author)?,
                u64::try_from(seq).map_err(|_| corrupt())?,
                reason.ok_or_else(corrupt)?,
            ))
        })
        .collect()
    }

    /// Marks `author` forked in `vault` at `seq` (§5, SQ30). A second call keeps the lowest
    /// `seq`.
    pub fn mark_forked(tx: &Transaction, vault: VaultId, author: PeerId, seq: u64) -> Result<()> {
        tx.execute(
            "INSERT INTO peers (vault_id, peer_id, forked_at_seq) VALUES (?1, ?2, ?3)
             ON CONFLICT (vault_id, peer_id) DO UPDATE
             SET forked_at_seq = MIN(COALESCE(forked_at_seq, excluded.forked_at_seq),
                                     excluded.forked_at_seq)",
            params![vault.0, author.0, to_i64(seq)?],
        )?;
        Ok(())
    }

    /// The forked authors of `vault`, each with the lowest `seq` that collided.
    pub fn forked_authors(&self, vault: VaultId) -> Result<BTreeMap<PeerId, u64>> {
        let mut stmt = self.conn.prepare(
            "SELECT peer_id, forked_at_seq FROM peers
             WHERE vault_id = ?1 AND forked_at_seq IS NOT NULL",
        )?;
        let rows = stmt.query_map([vault.0], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })?;
        rows.map(|row| {
            let (author, seq) = row?;
            Ok((peer_id(author)?, u64::try_from(seq).map_err(|_| corrupt())?))
        })
        .collect()
    }

    /// The next free `seq` for `author` in `vault`: the highest stored plus one.
    pub fn next_seq(tx: &Transaction, vault: VaultId, author: PeerId) -> Result<u64> {
        next_seq(tx, vault, author)
    }

    /// `next_seq` outside a transaction: what the next write would take, nothing stored.
    pub fn peek_next_seq(&self, vault: VaultId, author: PeerId) -> Result<u64> {
        next_seq(&self.conn, vault, author)
    }

    /// The highest `n` such that `author` has every `seq` in `1..=n` in `records` or
    /// `quarantine` (SQ11). Zero if `seq` 1 is missing.
    pub fn contiguous_mark(&self, vault: VaultId, author: PeerId) -> Result<u64> {
        contiguous_mark(&self.conn, vault, author)
    }

    /// The contiguous mark of every author with a record in either table, and the number of
    /// distinct author values skipped because they are not 32 bytes (damage: one such row must
    /// not stop the exchange for the other authors).
    pub fn version_vector(&self, vault: VaultId) -> Result<(BTreeMap<PeerId, u64>, usize)> {
        let mut stmt = self.conn.prepare(
            "SELECT author FROM records WHERE vault_id = ?1
             UNION
             SELECT author FROM quarantine WHERE vault_id = ?1",
        )?;
        let rows = stmt.query_map([vault.0], |r| r.get::<_, Vec<u8>>(0))?;
        let mut authors = Vec::new();
        let mut malformed = 0;
        for author in rows {
            match peer_id(author?) {
                Ok(a) => authors.push(a),
                Err(_) => malformed += 1,
            }
        }
        let marks = authors
            .into_iter()
            .map(|a| Ok((a, self.contiguous_mark(vault, a)?)))
            .collect::<Result<_>>()?;
        Ok((marks, malformed))
    }

    /// Whether some author of `vault` holds a record above its contiguous mark, in `records` or
    /// `quarantine`: it lacks `seq` 1 or a `seq` between 1 and its highest (an interrupted
    /// checkpoint can leave such records). `version_vector` does not name those records.
    pub fn has_gaps(&self, vault: VaultId) -> Result<bool> {
        // `UNION` keeps one row per (author, seq): an author has no gap exactly when its seqs
        // are 1..=n, that is MIN 1 and COUNT n = MAX. A NULL or non-positive seq (damage) is
        // a gap too.
        let gaps: bool = self.conn.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM (
                     SELECT author, seq FROM records WHERE vault_id = ?1
                     UNION
                     SELECT author, seq FROM quarantine WHERE vault_id = ?1)
                 GROUP BY author
                 HAVING MIN(seq) IS NOT 1 OR COUNT(*) IS NOT MAX(seq))",
            [vault.0],
            |r| r.get(0),
        )?;
        Ok(gaps)
    }

    /// The fingerprint of `vault`: every row of `records` and `quarantine`, identified by
    /// (author, seq, BLAKE3 of `wire`) recomputed on each call (not the `record_hash` column), a
    /// damaged column in as a marker with its raw value. A row moved between the tables, or in
    /// both, counts once. Never fails on a damaged row.
    pub fn fingerprint(&self, vault: VaultId) -> Result<crate::Fingerprint> {
        let mut stmt = self.conn.prepare(
            "SELECT author, seq, wire FROM records WHERE vault_id = ?1
             UNION ALL
             SELECT author, seq, wire FROM quarantine WHERE vault_id = ?1",
        )?;
        let mut rows = stmt.query([vault.0])?;
        let mut builder = crate::fingerprint::Builder::default();
        while let Some(r) = rows.next()? {
            builder.add(r.get_ref(0)?, r.get_ref(1)?, r.get_ref(2)?);
        }
        Ok(builder.finish(&vault.0))
    }

    /// Records of `author` with `seq >= from_seq`, from the log and from quarantine, in `seq`
    /// order, and the number of rows skipped because their wire bytes do not decode (damage:
    /// one such row must not stop the backfill of the others). Quarantined records are
    /// forwarded too (SQ11).
    pub fn records_from(
        &self,
        vault: VaultId,
        author: PeerId,
        from_seq: u64,
    ) -> Result<(Vec<Record>, usize)> {
        let mut stmt = self.conn.prepare(
            "SELECT wire FROM (
                 SELECT seq, wire FROM records
                     WHERE vault_id = ?1 AND author = ?2 AND seq >= ?3
                 UNION ALL
                 SELECT seq, wire FROM quarantine
                     WHERE vault_id = ?1 AND author = ?2 AND seq >= ?3)
             ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![vault.0, author.0, to_i64(from_seq)?], |r| {
            r.get::<_, Vec<u8>>(0)
        })?;
        let mut records = Vec::new();
        let mut undecodable = 0;
        for wire in rows {
            match Record::from_wire(&wire?) {
                Ok(r) => records.push(r),
                Err(_) => undecodable += 1,
            }
        }
        Ok((records, undecodable))
    }

    /// The checkpoint of `vault` (§5 step 3): per entry, the record with the highest version
    /// `(wall_ms, counter, author)` over `records` and `quarantine`, then the highest `seq`,
    /// in entry id order. A quarantined record can be the highest, and is sent like the others
    /// (SQ11). Only the records a receiver accepts compete (SQ40): a record of a forked author
    /// at or above its fork `seq` is left out first, so it never hides an older version of
    /// its entry, and an entry with no other record is left out. The scan reads header
    /// columns only; only the winning rows' `wire` is read. The second value counts winning
    /// rows whose wire bytes do not decode (damage): the entry is left out of the checkpoint
    /// and the backfill covers it. A damaged row that does not win is not read and not
    /// counted.
    pub fn checkpoint_records(&self, vault: VaultId) -> Result<(Vec<Record>, usize)> {
        let mut stmt = self.conn.prepare(
            "WITH heads(quarantined, entry_id, wall_ms, counter, author, seq) AS (
                 SELECT 0, r.entry_id, r.wall_ms, r.counter, r.author, r.seq FROM records r
                     LEFT JOIN peers p ON p.vault_id = r.vault_id AND p.peer_id = r.author
                     WHERE r.vault_id = ?1
                       AND (p.forked_at_seq IS NULL OR r.seq < p.forked_at_seq)
                 UNION ALL
                 SELECT 1, q.entry_id, q.wall_ms, q.counter, q.author, q.seq FROM quarantine q
                     LEFT JOIN peers p ON p.vault_id = q.vault_id AND p.peer_id = q.author
                     WHERE q.vault_id = ?1
                       AND (p.forked_at_seq IS NULL OR q.seq < p.forked_at_seq)),
             best(quarantined, entry_id, author, seq, rank) AS (
                 SELECT quarantined, entry_id, author, seq,
                        ROW_NUMBER() OVER (PARTITION BY entry_id
                            ORDER BY wall_ms DESC, counter DESC, author DESC, seq DESC)
                 FROM heads)
             SELECT COALESCE(r.wire, q.wire)
             FROM best
             LEFT JOIN records r ON best.quarantined = 0 AND r.vault_id = ?1
                                AND r.author = best.author AND r.seq = best.seq
             LEFT JOIN quarantine q ON best.quarantined = 1 AND q.vault_id = ?1
                                   AND q.author = best.author AND q.seq = best.seq
             WHERE best.rank = 1
             ORDER BY best.entry_id",
        )?;
        let rows = stmt.query_map([vault.0], |r| r.get::<_, Option<Vec<u8>>>(0))?;
        let mut records = Vec::new();
        let mut undecodable = 0;
        for wire in rows {
            match wire?.as_deref().map(Record::from_wire) {
                Some(Ok(r)) => records.push(r),
                _ => undecodable += 1,
            }
        }
        Ok((records, undecodable))
    }

    /// Every version of `entry` in the log (not quarantine), highest version first:
    /// `(wall_ms, counter, author)` descending.
    pub fn records_for_entry(&self, vault: VaultId, entry: EntryId) -> Result<Vec<Record>> {
        records_for_entry(&self.conn, vault, entry)
    }

    /// `records_for_entry` inside a transaction.
    pub fn records_for_entry_tx(
        tx: &Transaction,
        vault: VaultId,
        entry: EntryId,
    ) -> Result<Vec<Record>> {
        records_for_entry(tx, vault, entry)
    }

    /// How many records of `vault` are in `records` (quarantine not counted).
    pub fn record_count(&self, vault: VaultId) -> Result<u64> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM records WHERE vault_id = ?1",
            [vault.0],
            |r| r.get(0),
        )?;
        u64::try_from(n).map_err(|_| corrupt())
    }

    /// How many records of `vault` are in quarantine.
    pub fn quarantine_count(&self, vault: VaultId) -> Result<usize> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM quarantine WHERE vault_id = ?1",
            [vault.0],
            |r| r.get(0),
        )?;
        usize::try_from(n).map_err(|_| corrupt())
    }

    // --- peers and settings ---

    /// The device names known for the peers of `vault` (`peers.name`, SQ4).
    pub fn peer_names(&self, vault: VaultId) -> Result<BTreeMap<PeerId, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT peer_id, name FROM peers WHERE vault_id = ?1 AND name IS NOT NULL")?;
        let rows = stmt.query_map([vault.0], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.map(|row| {
            let (peer, name) = row?;
            Ok((peer_id(peer)?, name))
        })
        .collect()
    }

    /// Records that a peer was seen in `vault` (§4.5 `peers`): `last_seen = now_ms`, and the
    /// device name (SQ4) and address hint when given. `None` keeps the stored value. The fork
    /// mark and the backoff columns are never touched.
    pub fn upsert_peer_seen(
        tx: &Transaction,
        vault: VaultId,
        peer: PeerId,
        name: Option<&str>,
        addr_hint: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO peers (vault_id, peer_id, name, addr_hint, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (vault_id, peer_id) DO UPDATE
             SET name = COALESCE(excluded.name, name),
                 addr_hint = COALESCE(excluded.addr_hint, addr_hint),
                 last_seen = excluded.last_seen",
            params![vault.0, peer.0, name, addr_hint, to_i64(now_ms)?],
        )?;
        Ok(())
    }

    /// Stores the retry state of `peer` in `vault` (§5): `backoff_ms` is the un-jittered base
    /// (0 after a success), `next_attempt_ms` the wall time of the next attempt. The name, the
    /// address hint, `last_seen` and the fork mark are never touched.
    pub fn set_peer_backoff(
        tx: &Transaction,
        vault: VaultId,
        peer: PeerId,
        backoff_ms: u64,
        next_attempt_ms: u64,
    ) -> Result<()> {
        tx.execute(
            "INSERT INTO peers (vault_id, peer_id, backoff_ms, next_attempt)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (vault_id, peer_id) DO UPDATE
             SET backoff_ms = excluded.backoff_ms,
                 next_attempt = excluded.next_attempt",
            params![
                vault.0,
                peer.0,
                to_i64(backoff_ms)?,
                to_i64(next_attempt_ms)?
            ],
        )?;
        Ok(())
    }

    /// Every `peers` row of `vault`, in peer id order. A NULL `backoff_ms` or `next_attempt`
    /// reads as 0.
    pub fn peer_rows(&self, vault: VaultId) -> Result<Vec<PeerRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT peer_id, name, addr_hint, last_seen, backoff_ms, next_attempt FROM peers
             WHERE vault_id = ?1 ORDER BY peer_id",
        )?;
        let rows = stmt.query_map([vault.0], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })?;
        let to_u64 = |v: Option<i64>| -> Result<u64> {
            v.map_or(Ok(0), |v| u64::try_from(v).map_err(|_| corrupt()))
        };
        rows.map(|row| {
            let (peer, name, addr_hint, last_seen, backoff_ms, next_attempt) = row?;
            Ok(PeerRow {
                peer: peer_id(peer)?,
                name,
                addr_hint,
                last_seen: last_seen.map(|v| to_u64(Some(v))).transpose()?,
                backoff_ms: to_u64(backoff_ms)?,
                next_attempt_ms: to_u64(next_attempt)?,
            })
        })
        .collect()
    }

    /// Whether `vault` may use relays (SQ5). Off unless set.
    pub fn allow_relay(&self, vault: VaultId) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT allow_relay FROM vault_settings WHERE vault_id = ?1",
                [vault.0],
                |r| r.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    pub fn set_allow_relay(tx: &Transaction, vault: VaultId, allow: bool) -> Result<()> {
        tx.execute(
            "INSERT INTO vault_settings (vault_id, allow_relay) VALUES (?1, ?2)
             ON CONFLICT (vault_id) DO UPDATE SET allow_relay = ?2",
            params![vault.0, allow],
        )?;
        Ok(())
    }

    /// The device setting `key`, if set.
    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()?
            .flatten())
    }

    pub fn set_setting(tx: &Transaction, key: &str, value: &str) -> Result<()> {
        tx.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = ?2",
            params![key, value],
        )?;
        Ok(())
    }

    /// Removes the device setting `key`; a missing one is not an error.
    pub fn delete_setting(tx: &Transaction, key: &str) -> Result<()> {
        tx.execute("DELETE FROM settings WHERE key = ?1", [key])?;
        Ok(())
    }

    // --- clock ---

    /// The last stored hybrid logical clock value; zero if none was saved.
    pub fn load_clock(&self) -> Result<Hlc> {
        let row: Option<(Option<i64>, Option<i64>)> = self
            .conn
            .query_row(
                "SELECT clock_wall, clock_counter FROM devices WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (Some(wall), Some(counter)) = row.unwrap_or_default() else {
            return Ok(Hlc::default());
        };
        Ok(Hlc {
            wall_ms: u64::try_from(wall).map_err(|_| corrupt())?,
            counter: u32::try_from(counter).map_err(|_| corrupt())?,
        })
    }

    /// Stores the clock, creating the `devices` row if it is absent.
    pub fn save_clock(tx: &Transaction, hlc: Hlc) -> Result<()> {
        tx.execute(
            "INSERT INTO devices (id, clock_wall, clock_counter) VALUES (1, ?1, ?2)
             ON CONFLICT (id) DO UPDATE SET clock_wall = ?1, clock_counter = ?2",
            params![to_i64(hlc.wall_ms)?, hlc.counter],
        )?;
        Ok(())
    }

    // --- device setup (§4.1, §4.5) ---

    /// Records this device's own peer id, creating the `devices` row if it is absent.
    pub fn set_peer_id(tx: &Transaction, peer: PeerId) -> Result<()> {
        tx.execute(
            "INSERT INTO devices (id, peer_id) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET peer_id = ?1",
            [peer.0],
        )?;
        Ok(())
    }

    /// The peer id recorded by `set_peer_id`, if any.
    pub fn device_peer_id(&self) -> Result<Option<PeerId>> {
        self.conn
            .query_row("SELECT peer_id FROM devices WHERE id = 1", [], |r| {
                r.get::<_, Option<Vec<u8>>>(0)
            })
            .optional()?
            .flatten()
            .map(peer_id)
            .transpose()
    }

    /// The password setup of this device; `None` until `insert_device_setup` ran.
    pub fn device_setup(&self) -> Result<Option<DeviceSetup>> {
        type Row = (
            Vec<u8>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<Vec<u8>>,
            Option<i64>,
            Option<i64>,
        );
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT salt, kdf_m, kdf_t, kdf_p, password_check, key_generation,
                        index_generation
                 FROM devices WHERE id = 1 AND salt IS NOT NULL",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((salt, Some(m), Some(t), Some(p), Some(check), Some(kgen), Some(igen))) = row
        else {
            return match row {
                None => Ok(None),
                Some(_) => Err(corrupt()),
            };
        };
        let u32_of = |v: i64| u32::try_from(v).map_err(|_| corrupt());
        let u64_of = |v: i64| u64::try_from(v).map_err(|_| corrupt());
        Ok(Some(DeviceSetup {
            salt: salt.try_into().map_err(|_| corrupt())?,
            kdf: KdfParams {
                m_kib: u32_of(m)?,
                t: u32_of(t)?,
                p: u32_of(p)?,
            },
            password_check: check,
            key_generation: u64_of(kgen)?,
            index_generation: u64_of(igen)?,
        }))
    }

    /// Stores the first password setup. Returns false (and writes nothing) if a salt is
    /// already stored.
    pub fn insert_device_setup(tx: &Transaction, s: &DeviceSetup) -> Result<bool> {
        let n = tx.execute(
            "INSERT INTO devices (id, salt, kdf_m, kdf_t, kdf_p, password_check, key_generation,
                                  index_generation)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (id) DO UPDATE SET
                 salt = ?1, kdf_m = ?2, kdf_t = ?3, kdf_p = ?4, password_check = ?5,
                 key_generation = ?6, index_generation = ?7
             WHERE devices.salt IS NULL",
            params![
                s.salt,
                s.kdf.m_kib,
                s.kdf.t,
                s.kdf.p,
                s.password_check,
                to_i64(s.key_generation)?,
                to_i64(s.index_generation)?
            ],
        )?;
        Ok(n == 1)
    }

    /// Replaces the password setup after a master-password change (§7): the salt, the
    /// parameters, the password check and `key_generation`. `index_generation`, the peer id
    /// and the clock stay. `Error::NeedsSetup` (nothing written) if no setup is stored.
    pub fn set_password_setup(
        tx: &Transaction,
        salt: &[u8; 16],
        kdf: &KdfParams,
        password_check: &[u8],
        key_generation: u64,
    ) -> Result<()> {
        let n = tx.execute(
            "UPDATE devices SET salt = ?1, kdf_m = ?2, kdf_t = ?3, kdf_p = ?4,
                                password_check = ?5, key_generation = ?6
             WHERE id = 1 AND salt IS NOT NULL",
            params![
                salt,
                kdf.m_kib,
                kdf.t,
                kdf.p,
                password_check,
                to_i64(key_generation)?
            ],
        )?;
        if n != 1 {
            return Err(Error::NeedsSetup);
        }
        Ok(())
    }

    // --- wrapped vault keys and the encrypted index ---

    /// Stores `vault`'s key wrapped under the local key of `key_generation`, replacing any
    /// earlier value.
    pub fn put_wrapped_key(
        tx: &Transaction,
        vault: VaultId,
        key_generation: u64,
        wrapped: &[u8],
    ) -> Result<()> {
        tx.execute(
            "INSERT OR REPLACE INTO wrapped_keys (vault_id, key_generation, wrapped)
             VALUES (?1, ?2, ?3)",
            params![vault.0, to_i64(key_generation)?, wrapped],
        )?;
        Ok(())
    }

    /// Every wrapped vault key of `key_generation`, in vault id order.
    pub fn wrapped_keys(&self, key_generation: u64) -> Result<Vec<(VaultId, Vec<u8>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT vault_id, wrapped FROM wrapped_keys WHERE key_generation = ?1
             ORDER BY vault_id",
        )?;
        let rows = stmt.query_map([to_i64(key_generation)?], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        rows.map(|row| {
            let (vault, wrapped) = row?;
            Ok((vault_id(vault)?, wrapped))
        })
        .collect()
    }

    /// Deletes every wrapped vault key that is not of `key_generation`.
    pub fn delete_wrapped_keys_except(tx: &Transaction, key_generation: u64) -> Result<()> {
        tx.execute(
            "DELETE FROM wrapped_keys WHERE key_generation <> ?1",
            [to_i64(key_generation)?],
        )?;
        Ok(())
    }

    /// Stores the encrypted index row of `entry`, replacing an earlier row of the same
    /// generations. `version` is `(wall_ms, counter, author)` of the record the row shows.
    pub fn put_index_row(
        tx: &Transaction,
        vault: VaultId,
        entry: EntryId,
        generations: (u64, u64),
        version: (u64, u32, PeerId),
        blob: &[u8],
    ) -> Result<()> {
        let (key_generation, index_generation) = generations;
        let (wall_ms, counter, author) = version;
        tx.execute(
            "INSERT OR REPLACE INTO entry_index (vault_id, entry_id, key_generation,
                                                 index_generation, wall_ms, counter, author, blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                vault.0,
                entry.0,
                to_i64(key_generation)?,
                to_i64(index_generation)?,
                to_i64(wall_ms)?,
                counter,
                author.0,
                blob
            ],
        )?;
        Ok(())
    }

    /// Makes `index_generation` the authoritative generation of the index rows (§4.5).
    pub fn set_index_generation(tx: &Transaction, index_generation: u64) -> Result<()> {
        tx.execute(
            "UPDATE devices SET index_generation = ?1 WHERE id = 1",
            [to_i64(index_generation)?],
        )?;
        Ok(())
    }

    /// Deletes every index row that is not of `generations` (`(key_generation,
    /// index_generation)`).
    pub fn delete_index_rows_except(tx: &Transaction, generations: (u64, u64)) -> Result<()> {
        tx.execute(
            "DELETE FROM entry_index WHERE NOT (key_generation = ?1 AND index_generation = ?2)",
            params![to_i64(generations.0)?, to_i64(generations.1)?],
        )?;
        Ok(())
    }

    // --- dismissed lost versions (device-local, §4.4) ---

    /// Marks the records `lost` (`(author, seq)`) of `entry` as dismissed. Known ones stay.
    pub fn dismiss_lost(
        tx: &Transaction,
        vault: VaultId,
        entry: EntryId,
        lost: &[(PeerId, u64)],
    ) -> Result<()> {
        let mut stmt = tx.prepare(
            "INSERT OR IGNORE INTO dismissed_lost (vault_id, entry_id, author, seq)
             VALUES (?1, ?2, ?3, ?4)",
        )?;
        for (author, seq) in lost {
            stmt.execute(params![vault.0, entry.0, author.0, to_i64(*seq)?])?;
        }
        Ok(())
    }

    /// The `(author, seq)` of every dismissed lost record of `entry`.
    pub fn dismissed_lost(
        &self,
        vault: VaultId,
        entry: EntryId,
    ) -> Result<BTreeSet<(PeerId, u64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT author, seq FROM dismissed_lost WHERE vault_id = ?1 AND entry_id = ?2",
        )?;
        let rows = stmt.query_map(params![vault.0, entry.0], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })?;
        rows.map(|row| {
            let (author, seq) = row?;
            Ok((peer_id(author)?, u64::try_from(seq).map_err(|_| corrupt())?))
        })
        .collect()
    }

    /// Every encrypted index row of `(key_generation, index_generation)`, in id order, and the
    /// number of rows skipped because their `vault_id` or `entry_id` has the wrong length
    /// (damage: one such row must not fail the unlock). The index is derived data: processing
    /// on unlock writes a skipped entry's row again.
    #[allow(clippy::type_complexity)]
    pub fn index_rows(
        &self,
        key_generation: u64,
        index_generation: u64,
    ) -> Result<(Vec<(VaultId, EntryId, Vec<u8>)>, usize)> {
        let mut stmt = self.conn.prepare(
            "SELECT vault_id, entry_id, blob FROM entry_index
             WHERE key_generation = ?1 AND index_generation = ?2
             ORDER BY vault_id, entry_id",
        )?;
        let rows = stmt.query_map(
            params![to_i64(key_generation)?, to_i64(index_generation)?],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )?;
        let mut index = Vec::new();
        let mut malformed = 0;
        for row in rows {
            let (vault, entry, blob) = row?;
            let (Ok(vault), Ok(entry)) = (vault_id(vault), <[u8; 16]>::try_from(entry)) else {
                malformed += 1;
                continue;
            };
            index.push((vault, EntryId(entry), blob));
        }
        Ok((index, malformed))
    }
}

/// The password setup stored in the `devices` row (§4.1): plaintext, no secret. The
/// password check proves a local key without any vault (SQ9).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceSetup {
    pub salt: [u8; 16],
    pub kdf: KdfParams,
    pub password_check: Vec<u8>,
    /// Generation of the local key; `wrapped_keys` and `entry_index` rows carry it (§7).
    pub key_generation: u64,
    /// Generation of the index rows (§4.5 index execution model).
    pub index_generation: u64,
}

/// One `peers` row (§4.5): what this device knows of a peer in one vault. Ids and plaintext
/// only.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeerRow {
    pub peer: PeerId,
    /// The device name the peer gave in its `Hello` (SQ4).
    pub name: Option<String>,
    pub addr_hint: Option<Vec<u8>>,
    pub last_seen: Option<u64>,
    /// The un-jittered retry base in ms; 0 after a success or when never set.
    pub backoff_ms: u64,
    /// Wall time (ms) of the next attempt; 0 when never set.
    pub next_attempt_ms: u64,
}

/// What `insert_record` and `insert_quarantine` did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InsertOutcome {
    Inserted,
    /// The same bytes are already held under this `(vault, author, seq)`.
    Duplicate,
    /// Different bytes are held under this `(vault, author, seq)`; this record was not stored.
    Conflict {
        existing_hash: [u8; 32],
    },
}

/// Inserts into `table` unless `(vault, author, seq)` is in `records` or `quarantine`.
/// `table` is one of two fixed names, never input.
fn insert_row(
    tx: &Transaction,
    table: &str,
    r: &Record,
    reason: Option<&str>,
) -> Result<InsertOutcome> {
    let h = &r.header;
    let seq = to_i64(h.seq)?;
    let hash = r.record_hash();
    let existing: Option<Vec<u8>> = tx
        .query_row(
            "SELECT record_hash FROM records WHERE vault_id = ?1 AND author = ?2 AND seq = ?3
             UNION ALL
             SELECT record_hash FROM quarantine WHERE vault_id = ?1 AND author = ?2 AND seq = ?3",
            params![h.vault_id.0, h.author.0, seq],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(existing) = existing {
        let existing_hash: [u8; 32] = existing.try_into().map_err(|_| corrupt())?;
        return Ok(if existing_hash == hash {
            InsertOutcome::Duplicate
        } else {
            InsertOutcome::Conflict { existing_hash }
        });
    }
    let wire = r.to_wire();
    let (wall, counter) = (to_i64(h.hlc.wall_ms)?, h.hlc.counter);
    let (base_author, base_seq) = match &h.base {
        Some((author, seq)) => (Some(author.0.to_vec()), Some(to_i64(*seq)?)),
        None => (None, None),
    };
    match reason {
        None => tx.execute(
            &format!(
                "INSERT INTO {table} (vault_id, entry_id, author, seq, wall_ms, counter, wire,
                                      record_hash, vault_key_gen, base_author, base_seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)"
            ),
            params![
                h.vault_id.0,
                h.entry_id.0,
                h.author.0,
                seq,
                wall,
                counter,
                wire,
                hash,
                h.vault_key_gen,
                base_author,
                base_seq
            ],
        )?,
        Some(reason) => tx.execute(
            &format!(
                "INSERT INTO {table} (vault_id, entry_id, author, seq, wall_ms, counter, wire,
                                      record_hash, vault_key_gen, base_author, base_seq, reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
            ),
            params![
                h.vault_id.0,
                h.entry_id.0,
                h.author.0,
                seq,
                wall,
                counter,
                wire,
                hash,
                h.vault_key_gen,
                base_author,
                base_seq,
                reason
            ],
        )?,
    };
    Ok(InsertOutcome::Inserted)
}

/// The next free `seq` for `author` in `vault`: the highest stored plus one.
fn next_seq(conn: &Connection, vault: VaultId, author: PeerId) -> Result<u64> {
    let max: i64 = conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM (
             SELECT seq FROM records WHERE vault_id = ?1 AND author = ?2
             UNION ALL
             SELECT seq FROM quarantine WHERE vault_id = ?1 AND author = ?2)",
        params![vault.0, author.0],
        |r| r.get(0),
    )?;
    u64::try_from(max)
        .ok()
        .and_then(|m| m.checked_add(1))
        .ok_or_else(corrupt)
}

fn records_for_entry(conn: &Connection, vault: VaultId, entry: EntryId) -> Result<Vec<Record>> {
    let mut stmt = conn.prepare(
        "SELECT wire FROM records WHERE vault_id = ?1 AND entry_id = ?2
         ORDER BY wall_ms DESC, counter DESC, author DESC",
    )?;
    let rows = stmt.query_map(params![vault.0, entry.0], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|w| Record::from_wire(&w?)).collect()
}

/// Gap query over `records ∪ quarantine`: the smallest `seq` with no successor is the end of
/// the run that starts at 1, provided `seq` 1 exists.
fn contiguous_mark(conn: &Connection, vault: VaultId, author: PeerId) -> Result<u64> {
    let mark: i64 = conn.query_row(
        "WITH s(seq) AS (
             SELECT seq FROM records WHERE vault_id = ?1 AND author = ?2
             UNION
             SELECT seq FROM quarantine WHERE vault_id = ?1 AND author = ?2)
         SELECT COALESCE((
             SELECT MIN(a.seq) FROM s a
             WHERE NOT EXISTS (SELECT 1 FROM s b WHERE b.seq = a.seq + 1)
               AND EXISTS (SELECT 1 FROM s WHERE seq = 1)), 0)",
        params![vault.0, author.0],
        |r| r.get(0),
    )?;
    u64::try_from(mark).map_err(|_| corrupt())
}
