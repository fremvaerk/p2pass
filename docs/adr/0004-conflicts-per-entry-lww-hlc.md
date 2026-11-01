# 0004 — Per-entry last-writer-wins on a hybrid logical clock

Status: accepted · Date: 2026-08-23, revised 2026-08-24 (HLC), 2026-09-20 (guarantee narrowed), 2026-11-01 (parallel edits detected via `base`)

## Context
Devices edit offline and reconcile later. The merge rule determines data
model complexity, dependency weight, and what users see.

## Options considered
1. **Per-entry LWW.** Each entry is a unit; the highest-versioned record wins;
   older records kept as history. Edits to different entries never conflict.
2. **Per-field CRDT** (automerge). Concurrent edits to different fields of one
   entry both survive. Heavy dependency, much more complexity (PearPass'
   Autobase causal DAG + quorum checkpoints show the cost).
3. **Surface conflicts** ("conflicted copy"). Safest for passwords, worst UX.
4. Version stamp: pure Lamport counter vs **HLC** `(wall_ms, counter, author)`.
   A Lamport counter can let a long-offline edit spree beat a newer edit;
   HLC tracks wall-clock when clocks are sane (adopted from Bramble).

## Decision
Options 1 + 4-HLC. Order is `(wall_ms, counter, author bytes)`; records >1 h
ahead of local time are rejected; the clock is persisted so restarts never go
backwards. The guarantee is a deterministic total order that equals
wall-clock order when clocks are within skew — **not** "newest always wins"
(Codex #3). Tombstones are ordinary stamped records; a concurrent edit
stamped higher than a delete wins.

## Consequences
- Merge compares plaintext headers only — no decryption during merge.
- History is free (all records retained); a history UI and log compaction
  are later features that pull in opposite directions.
- Concurrent edits to the same entry lose one side silently. Accepted for a
  single-user product. (Amended 2026-11-01: the loss is detected and shown;
  see below.)

## Amendment 2026-11-01: detect parallel edits with `base`
Source: comparison with Anytype any-sync, whose changes name the heads they
were made on (spec appendix, 2026-11-01).

- Every record header carries `base: Option<(PeerId, u64)>`, the
  `(author, seq)` of the record that was current on the writing device when
  the edit started (`None` only for an entry's first record). It is part of
  the AEAD AAD and the signed bytes, and it is plaintext, so detection still
  needs no decryption.
- Two records of one entry with the same `base` are a parallel edit. LWW
  still decides the current record; nothing merges in v1.
- The entry shows a lost-version warning when a usable record exists that is
  neither current nor on the current record's `base` chain. No warning while
  the chain is incomplete (a base record not yet received).
- The consequence "Concurrent edits to the same entry lose one side silently"
  becomes: one side still loses, but the loss is **detected and shown**. A
  per-field merge that uses `base` is a later feature; it needs no CRDT
  library.
