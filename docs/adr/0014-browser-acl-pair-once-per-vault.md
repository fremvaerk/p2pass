# 0014 — Browsers pair once; per-browser vault checkboxes

Status: accepted, extended by ADR 0024 (the ACL covers all connected-app clients: browsers and CLI) · Date: 2026-08-23

## Context
Requirement: "a way to specify which browser has access to which vaults",
with multiple browsers connectable.

## Options considered
1. **Each browser profile pairs once (approval dialog on desktop, gets an id
   + token); Settings → Browsers shows per-browser vault checkboxes.**
2. Per-vault "expose to browsers" toggle — no per-browser granularity.
3. Prompt on every access. Secure, annoying.

## Decision
Option 1, enforced in the desktop process, never in JavaScript. Revoking a
browser deletes its row.

## Consequences
- Profile name is self-reported and used only as a label.
- Leaving a vault clears its ACL entries; rejoining starts with none.

## Note 2026-11-19 — the pairing dialog has the checkboxes
Phase 2a puts the vault checkboxes in the pairing dialog itself ("Connect Chrome?", "Vaults this
browser can use"), with no vault ticked by default; "Allow" creates the client with the ticked
vaults. Settings → Connected apps shows the same checkboxes for each browser later, and
"Remove…" deletes the row. A `Pair` while the desktop is locked answers `Locked`, because the
vault names are encrypted and the dialog could not list them. The ACL is read from the plaintext
`clients` table (schema version 2), so a token check works while locked, and a write checks the
client and its vault in the same transaction as the write.
