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
