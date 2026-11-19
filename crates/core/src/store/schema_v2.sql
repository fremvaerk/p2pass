-- Migration 2 (PRAGMA user_version 1 -> 2): connected apps (design 2026-11-19 §4.3).
CREATE TABLE clients (
    client_id BLOB PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('Browser', 'Cli')),
    label TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);
CREATE TABLE client_vaults (
    client_id BLOB NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
    vault_id BLOB NOT NULL,
    PRIMARY KEY (client_id, vault_id)
);
