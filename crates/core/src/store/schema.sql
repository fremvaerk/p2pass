-- Migration 1 (PRAGMA user_version 0 -> 1). Only ciphertext, public keys and ids are stored.

CREATE TABLE devices (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    peer_id BLOB,
    salt BLOB,
    kdf_m INTEGER,
    kdf_t INTEGER,
    kdf_p INTEGER,
    clock_wall INTEGER,
    clock_counter INTEGER,
    key_generation INTEGER,
    index_generation INTEGER,
    password_check BLOB
);

-- The genesis author pinned when the vault is created or joined (member validation, §4.2).
CREATE TABLE vaults (
    vault_id BLOB PRIMARY KEY,
    genesis BLOB NOT NULL
);

CREATE TABLE wrapped_keys (
    vault_id BLOB,
    key_generation INTEGER,
    wrapped BLOB,
    PRIMARY KEY (vault_id, key_generation)
);

-- `seq` is per author per vault (SQ22). `record_hash` is the BLAKE3 of `wire`: identical bytes
-- are a duplicate, different bytes under one (vault_id, author, seq) mark the author forked (§5).
-- `vault_key_gen`, `base_author` and `base_seq` mirror the signed header (§4.4); `base_*` are
-- NULL for the first record of an entry. `unprocessed` is 1 for a record from another device
-- that was not opened yet (ingest sets it; processing clears it or moves the record to
-- quarantine); local writes store 0.
CREATE TABLE records (
    vault_id BLOB,
    entry_id BLOB,
    author BLOB,
    seq INTEGER,
    wall_ms INTEGER,
    counter INTEGER,
    wire BLOB,
    record_hash BLOB NOT NULL,
    vault_key_gen INTEGER NOT NULL,
    base_author BLOB,
    base_seq INTEGER,
    unprocessed INTEGER NOT NULL DEFAULT 0,
    UNIQUE (vault_id, author, seq)
);
CREATE INDEX records_by_entry ON records (vault_id, entry_id);
CREATE INDEX records_unprocessed ON records (vault_id, entry_id) WHERE unprocessed = 1;

CREATE TABLE quarantine (
    vault_id BLOB,
    entry_id BLOB,
    author BLOB,
    seq INTEGER,
    wall_ms INTEGER,
    counter INTEGER,
    wire BLOB,
    record_hash BLOB NOT NULL,
    vault_key_gen INTEGER NOT NULL,
    base_author BLOB,
    base_seq INTEGER,
    reason TEXT,
    UNIQUE (vault_id, author, seq)
);
CREATE INDEX quarantine_by_entry ON quarantine (vault_id, entry_id);

CREATE TABLE members (
    vault_id BLOB,
    member BLOB,
    added_by BLOB,
    wire BLOB,
    UNIQUE (vault_id, member, added_by)
);

CREATE TABLE peers (
    vault_id BLOB,
    peer_id BLOB,
    name TEXT,
    addr_hint BLOB,
    last_seen INTEGER,
    backoff_ms INTEGER,
    next_attempt INTEGER,
    -- SQ30: NULL = not forked; else the lowest seq at which this author's records collided (§5).
    forked_at_seq INTEGER,
    PRIMARY KEY (vault_id, peer_id)
);

-- Lost versions the user dismissed (§4.4), keyed by the dismissed record.
CREATE TABLE dismissed_lost (
    vault_id BLOB,
    entry_id BLOB,
    author BLOB,
    seq INTEGER,
    PRIMARY KEY (vault_id, entry_id, author, seq)
);

CREATE TABLE entry_index (
    vault_id BLOB,
    entry_id BLOB,
    key_generation INTEGER,
    index_generation INTEGER,
    wall_ms INTEGER,
    counter INTEGER,
    author BLOB,
    blob BLOB,
    PRIMARY KEY (vault_id, entry_id, key_generation, index_generation)
);

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

-- SQ5: relay use is opt-in per vault.
CREATE TABLE vault_settings (
    vault_id BLOB PRIMARY KEY,
    allow_relay INTEGER NOT NULL DEFAULT 0
);
