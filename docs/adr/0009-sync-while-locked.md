# 0009 — Sync continues while locked; `topic_key` lives in the keychain

Status: accepted · Date: 2026-08-23, revised 2026-09-20

## Context
A phone is locked most of the day; a desktop must serve the extension. If
sync required the master password, devices would rarely overlap.

## Options considered
1. **Sync encrypted records while locked.** Replication needs only the device
   identity and the discovery topic, not the content key.
2. **Sync only while unlocked.** Simpler threat model; Bramble's choice, and
   its most-cited limitation.

## Decision
Option 1. Device signing/encryption keys and each vault's `topic_key` are
stored in the OS keychain, accessible while locked. Records are verified
(signature, membership) on ingest and decrypted/indexed on unlock.

## Consequences
- The index can be stale while locked; a rebuild runs on unlock.
- A record that verifies but fails to decrypt or parse later is quarantined
  and the next valid version becomes current.
- The original "topic = hash(vault_key)" design broke this (a locked device
  cannot derive it); hence the separately stored `topic_key` (→ 0021).
