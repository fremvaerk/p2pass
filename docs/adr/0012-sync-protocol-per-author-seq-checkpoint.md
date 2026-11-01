# 0012 — Per-author `seq` reconciliation, members first, checkpoint-first transfer

Status: accepted · Date: 2026-08-24 (checkpoint), revised 2026-09-20 (seq), 2026-11-01 (forked authors, own-author rule, re-check, optional checkpoint)

## Context
PearPass reports slow onboarding for large vaults (full history replay).
LWW lets a joiner become usable with only the latest record per entry. The
first design used per-author HLC version vectors, which external review
showed cannot represent gaps once records arrive out of order.

## Options considered
1. Version vector over per-author HLC + checkpoint-first. Broken: "highest
   HLC seen" cannot express a missing older record (Codex #1).
2. **Per-author contiguous `seq` numbers; version vector = highest contiguous
   seq held; checkpoint records stored out-of-order without advancing the
   mark; backfill streams in `seq` order and skips duplicates.**
3. Full record-set comparison (Bloom/IBLT). More general, more machinery.

## Decision
Option 2. Session order: `Hello` → `Members` → `VersionVector` → checkpoint
(fresh joiners only) → backfill → `Done`. Retry with jittered exponential
backoff per peer; "complete" = both `Done` vectors equal.

## Consequences
- `records` is unique on `(author, seq)`; interrupted sessions are always
  resumable.
- An unknown author is a protocol error, not a buffering case, because
  membership is transferred first.
- The iOS extension may append records only under a shared-device-identity
  file lock, since `seq` is per author.

## Amendment 2026-11-01: cloned or restored devices, re-check, optional checkpoint
Source: comparison with Anytype any-sync (spec appendix, 2026-11-01).
any-sync names a change by its hash; p2pass names a record by
`(author, seq)`, so two different records can share a name when one device
identity runs on two computers (Migration Assistant while the old Mac stays
in use; a Time Machine restore with a lower `seq`). Before this amendment the
second record was dropped silently and one device's edits never arrived.

- `records` stores a BLAKE3 `record_hash` of the wire bytes and is unique on
  `(vault_id, author, seq)` (`seq` counts per author per vault). Identical
  bytes are still dropped silently. A different hash marks the author
  `forked` for that vault (device-local), further records from it are
  refused, the other side gets a `Forked { author, seq }` frame before the
  stream closes, and the vault shows a fork warning.
- A forked author is left out of the `Done` comparison, so the session can
  complete and the vault shows the fork warning instead of "syncing".
- Own-author rule: a peer's `VersionVector` with a higher mark for my own
  author means my store is older (a restore). I backfill my own records
  first, move my next `seq` above that mark, and refuse local writes to that
  vault until the session ends (with or without success). A peer whose `Done`
  mark for my author is higher than what it backfilled is a protocol error.
- Device keys use a migratable, non-synchronizable keychain class by default
  (spec §4.1; an open decision for the user), so a clone used on two Macs is
  expected and fork detection is the safety net.
- Periodic re-check: on an open session, `VersionVector` is sent again after
  5 minutes without traffic; a difference starts backfill (any-sync re-runs
  head sync every 20 s for lost pushes).
- The checkpoint phase is optional for the sender (a future `Storage` member
  cannot choose the highest usable record); the receiver converges by
  backfill alone.
- Later design item: re-signing a device's own colliding records with new
  `seq` values.
