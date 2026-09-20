# 0019 — Phase order and v1 non-goals (incl. no export/backup)

Status: accepted · Date: 2026-08-23, revised 2026-09-20 (backup decision)

## Context
Six surfaces (core, macOS, extension, iOS, ssh-agent, Android/Linux/Windows)
cannot ship at once; the author must pick the first "usable" milestone.

## Options considered
1. Core + macOS syncing between two Macs first.
2. **Core + macOS + Chrome extension** — the daily-driver use case (author's
   choice).
3. macOS + iOS first, proving cross-device sync before the extension.
4. Extras offered and declined for v1: secure notes, import, history UI.
   Accepted: password generator.
5. (After review) Encrypted export/backup in v1 vs **defer** — deferred; paired
   devices are the backup, documented as a limitation.

## Decision
Phases: 1 core + net-iroh + macOS · 2 extension + ACL · 3 iOS · 4 ssh-agent.
Non-goals for v1: sharing with people, revocation/rotation, import, export,
secure notes, history UI, Linux/Windows/Android, self-hosted relay tooling.

## Consequences
- Each phase gets its own implementation plan.
- Users with a single device have no safety net until export ships.
