# 0008 — Revocation deferred; signed member list with reserved `role` from day one

Status: accepted · Date: 2026-08-23, revised 2026-08-24 (role), 2026-09-20 (Keyhive note), 2026-11-01 (notes for the later design)

## Context
Removing a lost device properly requires key rotation so the removed device
gets nothing new. It is a substantial feature; v1 must decide how much to
build now versus leave room for.

## Options considered
1. Rotate the vault key and drop the peer now.
2. Just stop talking to the removed node id (no rotation).
3. **Out of scope for v1**, but make membership a signed, replicated record
   with a chain of trust back to a genesis record so rotation can be added
   without a format change.
4. (From PearPass "blind peers") reserve a `role: Full | Storage` field so a
   device can later hold `topic_key` but not the vault key and act as a
   ciphertext-only replica.

## Decision
Options 3 + 4. Prior art for the eventual rotation design: Keyhive/BeeKEM
(Ink & Switch, TreeKEM-style group keys, pre-alpha as of 2026-09).

## Consequences
- Records are accepted only from valid members; member records are
  transferred before entry records.
- Leaving a vault is local only; other devices keep a stale roster entry.
- Users are told that revocation = change the passwords, for now.

## Notes for the later design (2026-11-01, no decision)
From the comparison with Anytype any-sync (spec appendix, 2026-11-01):

- Remove-member and the new vault key go in **one** record; the new key is
  sealed to each remaining member. Records name their key with
  `vault_key_gen` (spec §4.4).
- Key chain: the new key encrypts the previous keys, so a member that holds
  the newest key can read history.
- A single roster writer avoids ordering conflicts. any-sync needs a
  consensus node because several admins can change the ACL; its docs say a
  two-member space needs none.
- A seq cutoff in the remove record ("author X, records up to seq S"); peers
  reject X's records above S. Cost: the removed device's offline edits after
  S are lost, which is correct for a lost or stolen device.
