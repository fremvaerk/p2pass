# 0011 — Append-only encrypted record log + per-row-encrypted SQLite index

Status: accepted; the `browsers` table is now `clients` for all connected apps (ADR 0024) · Date: 2026-08-23, revised 2026-09-20 (index model)

## Context
The sync unit and the on-disk format should be the same thing; search must
be fast; nothing plaintext may touch disk.

## Options considered
1. **Append-only log of signed, encrypted records (source of truth) + a
   SQLite materialised index that is rebuildable.**
2. **Single encrypted blob per vault**, re-encrypted on each change, whole
   blobs exchanged on sync. Trivial, but sync cost grows with vault size and
   history is lost.
3. **Let the p2p library's data layer decide** (iroh-docs, Hypercore feeds).
   Ties the format to the library — conflicts with 0003.
4. Index encryption: whole-database (SQLCipher) vs **per-row blobs under the
   local key**, decrypted into memory on unlock. Whole-DB encryption would
   block locked sync (0009) from writing records.

## Decision
Options 1 + 4-per-row. One SQLite file per device holds records, quarantine,
members, peers, wrapped keys, browsers, and the encrypted index.

## Consequences
- Search runs in memory over decrypted index rows; nothing decrypted is
  written to disk.
- Deleting the file = leaving every vault on that device.
- Records ≤ 64 KiB; attachments are not a v1 feature.
