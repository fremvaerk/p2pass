# 0012 — Per-author `seq` reconciliation, members first, checkpoint-first transfer

Status: accepted · Date: 2026-08-24 (checkpoint), revised 2026-09-20 (seq), 2026-11-01 (forked authors, own-author rule, re-check, optional checkpoint), 2026-11-02 (forked-author prefix, write-block release, `Members` resend)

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

## Amendment 2026-11-02: forked-author prefix, write-block release, `Members` resend
Source: phase-1B execution; spec §5 and review log 2026-11-02; index SQ40–SQ44.
This amendment replaces two sentences of the 2026-11-01 amendment above and adds
four rules. Nothing else in the decision changes.

- Forked author: "further records from it are refused" becomes: records at or
  above the lowest conflicting `seq` `s` are refused, records below `s` stay
  exchangeable. The author is treated as if its log ended at `s - 1`: its vector
  mark is capped at `s - 1` (a fork at `seq` 1 leaves it out), backfill and
  checkpoint send `seq < s`, and the checkpoint picks the highest usable record
  per entry among the records the receiver accepts. A conflict below `s` lowers
  `s`. Refusing everything lost data: a device that joined after the fork never
  got the entries whose latest version the forked author wrote before the
  clone. `Done` still leaves forked authors out. A side that does not know of
  the fork also leaves out an author that the peer's `Done` omits, but only
  when its own mark for that author is not above the mark the peer's
  `VersionVector` carried, so a device that joined after the fork completes
  and a device that holds the author's records at or above the fork `seq`
  does not, as before.
- Own-author rule: "refuse local writes ... until the session ends" becomes:
  the write block ends when the peer's `Done` passes the claim check, at the
  latest when the session ends. While it is held, each frame wait is at most
  30 s. A re-check `VersionVector` that claims more of this device's own
  records than it holds is a protocol error; the next session applies the full
  rule.
- A received `Forked { author, seq }` whose author is not a valid member, or
  whose `seq` is 0 or above `i64::MAX`, is a protocol error. The frame carries
  no proof; a version that carries both conflicting signed records waits for
  the revocation work (ADR 0008).
- `Members` is sent again when the member set changes on an open session and
  before every re-check `VersionVector`, so a new member does not stay out of
  sync with three or more devices.
- The checkpoint goes to a peer whose marks sum to at most 1 (a fresh joiner
  holds its `VaultMeta` record, so its vector is never empty).
