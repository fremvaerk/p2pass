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

-- `seq` is per author per vault (SQ22).
CREATE TABLE records (
    vault_id BLOB,
    entry_id BLOB,
    author BLOB,
    seq INTEGER,
    wall_ms INTEGER,
    counter INTEGER,
    wire BLOB,
    UNIQUE (vault_id, author, seq)
);
CREATE INDEX records_by_entry ON records (vault_id, entry_id);

CREATE TABLE quarantine (
    vault_id BLOB,
    entry_id BLOB,
    author BLOB,
    seq INTEGER,
    wall_ms INTEGER,
    counter INTEGER,
    wire BLOB,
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
    PRIMARY KEY (vault_id, peer_id)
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
