# 0019 — Phase order and v1 non-goals (incl. no export/backup)

Status: accepted · Date: 2026-08-23, revised 2026-09-20 (backup decision), revised 2026-10-31 (`Secret` kind in phase 1, CLI in phase 2; ADR 0023, 0024), noted 2026-11-10 (backup node, ADR 0026)

## Context
Six surfaces (core, macOS, extension, iOS, ssh-agent, Android/Linux/Windows)
cannot ship at once; the author must pick the first "usable" milestone.

## Options considered
1. Core + macOS syncing between two Macs first.
2. **Core + macOS + Chrome extension** — the daily-driver use case (author's
   choice).
3. macOS + iOS first, proving cross-device sync before the extension.
4. Extras offered and declined for v1: secure notes, import, history UI.
   Accepted: password generator. (2026-10-31: secure notes partly reversed —
   a `Secret` entry with only `notes` covers a plain secure note, ADR 0023.)
6. (2026-10-31) A terminal CLI for sops and AWS: **read-only CLI as a
   desktop companion in phase 2**, next to the extension (ADR 0024), and a
   `Secret` entry kind in phase 1 to hold the values (ADR 0023).
5. (After review) Encrypted export/backup in v1 vs **defer** — deferred; paired
   devices are the backup, documented as a limitation.

## Decision
Phases: 1 core + net-iroh + macOS (incl. the `Secret` kind) · 2 extension +
native host + CLI + connected-app ACL · 3 iOS · 4 ssh-agent.
Non-goals for v1: sharing with people, revocation/rotation, import, export,
a dedicated secure-note kind (a `Secret` with only notes is allowed), history
UI, Linux/Windows/Android, self-hosted relay tooling, a standalone/headless
CLI.

## Consequences
- Each phase gets its own implementation plan.
- Users with a single device have no safety net until export ships.

## Note 2026-11-10 — the backup node
An always-on Linux machine running the headless backup node (ADR 0026, phase 1.5) is now the
recommended backup: it is a full member that syncs all the time and can restore a new Mac through
an invite. "Paired devices are the backup" still holds; the node is the paired device that stays
on. Encrypted export/backup is still later, and a user with a single device and no node still has
no safety net.

## Note 2026-11-19 — phase 2 splits; the previous password
Phase 2 now has two parts. Phase 2a is the Chrome extension with pairing, popup fill, save and
update on submit and popup search, with the native host and the connected-app ACL (design
`docs/superpowers/specs/2026-11-19-browser-extension-design.md`). Phase 2b is the in-page list,
TOTP, passkeys, copy from the popup, the generator in the popup and the CLI (ADR 0024). The
desktop's Login detail shows one value, the previous password with its change date, as the way
back from a wrong update. This is not the history UI: that UI stays a v1 non-goal, and a later
log compaction must keep this one value.
