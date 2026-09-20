# 0012 — Per-author `seq` reconciliation, members first, checkpoint-first transfer

Status: accepted · Date: 2026-08-24 (checkpoint), revised 2026-09-20 (seq)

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
