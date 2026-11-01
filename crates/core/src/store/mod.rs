//! The SQLite store (§4.5): record log, quarantine, members, wrapped keys and the encrypted
//! index in one file. Only ciphertext, public keys and ids are stored, so SQL errors never
//! carry a secret.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::hlc::Hlc;
use crate::members::MemberRecord;
use crate::record::Record;
use crate::{EntryId, Error, PeerId, Result, VaultId};

#[cfg(test)]
mod tests;

/// Migration 1.
const SCHEMA_V1: &str = include_str!("schema.sql");

/// The schema version this build writes.
const SCHEMA_VERSION: i64 = 1;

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
        match version {
            0 => {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA_V1)?;
                tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
                tx.commit()?;
            }
            SCHEMA_VERSION => {}
            _ => return Err(Error::Storage("database is newer than this app".into())),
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

    // --- vaults and members ---

    /// Pins the genesis author of `vault`. Returns false if the vault is already known.
    pub fn insert_vault(tx: &Transaction, vault: VaultId, genesis: PeerId) -> Result<bool> {
        let n = tx.execute(
            "INSERT OR IGNORE INTO vaults (vault_id, genesis) VALUES (?1, ?2)",
            params![vault.0, genesis.0],
        )?;
        Ok(n == 1)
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

    /// Every stored member record of `vault`, oldest insert first.
    pub fn members(&self, vault: VaultId) -> Result<Vec<MemberRecord>> {
        let mut stmt = self
            .conn
            .prepare("SELECT wire FROM members WHERE vault_id = ?1 ORDER BY rowid")?;
        let rows = stmt.query_map([vault.0], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|w| MemberRecord::from_wire(&w?)).collect()
    }

    // --- records ---

    /// Stores a record in the log. `(vault, author, seq)` is looked up in the log and in
    /// quarantine: identical bytes are a silent `Duplicate` (§5). Different bytes are a
    /// `Conflict`: nothing is stored and the transaction goes on, so the caller can
    /// `mark_forked`.
    pub fn insert_record(tx: &Transaction, r: &Record) -> Result<InsertOutcome> {
        insert_row(tx, "records", r, None)
    }

    /// Stores a record that failed validation, with the reason. It still counts toward the
    /// contiguous mark and is still forwarded (SQ11). Outcomes as for `insert_record`.
    pub fn insert_quarantine(tx: &Transaction, r: &Record, reason: &str) -> Result<InsertOutcome> {
        insert_row(tx, "quarantine", r, Some(reason))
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
        let max: i64 = tx.query_row(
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

    /// The highest `n` such that `author` has every `seq` in `1..=n` in `records` or
    /// `quarantine` (SQ11). Zero if `seq` 1 is missing.
    pub fn contiguous_mark(&self, vault: VaultId, author: PeerId) -> Result<u64> {
        contiguous_mark(&self.conn, vault, author)
    }

    /// The contiguous mark of every author with a record in either table.
    pub fn version_vector(&self, vault: VaultId) -> Result<BTreeMap<PeerId, u64>> {
        let mut stmt = self.conn.prepare(
            "SELECT author FROM records WHERE vault_id = ?1
             UNION
             SELECT author FROM quarantine WHERE vault_id = ?1",
        )?;
        let authors = stmt
            .query_map([vault.0], |r| r.get::<_, Vec<u8>>(0))?
            .map(|a| peer_id(a?))
            .collect::<Result<Vec<_>>>()?;
        authors
            .into_iter()
            .map(|a| Ok((a, self.contiguous_mark(vault, a)?)))
            .collect()
    }

    /// Records of `author` with `seq >= from_seq`, from the log and from quarantine, in `seq`
    /// order. Quarantined records are forwarded too (SQ11).
    pub fn records_from(
        &self,
        vault: VaultId,
        author: PeerId,
        from_seq: u64,
    ) -> Result<Vec<Record>> {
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
        rows.map(|w| Record::from_wire(&w?)).collect()
    }

    /// Every version of `entry` in the log (not quarantine), highest version first:
    /// `(wall_ms, counter, author)` descending.
    pub fn records_for_entry(&self, vault: VaultId, entry: EntryId) -> Result<Vec<Record>> {
        let mut stmt = self.conn.prepare(
            "SELECT wire FROM records WHERE vault_id = ?1 AND entry_id = ?2
             ORDER BY wall_ms DESC, counter DESC, author DESC",
        )?;
        let rows = stmt.query_map(params![vault.0, entry.0], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|w| Record::from_wire(&w?)).collect()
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
