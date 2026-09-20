# 0007 — Per-vault one-time invite + SAS + inviter confirm dialog

Status: accepted · Date: 2026-08-23, revised 2026-08-24 (SAS, hardening), 2026-09-20 (state machine)

## Context
Joining a vault is the moment the vault key crosses the wire. The invite is
displayed as a QR code or string and can be photographed or leaked.

## Options considered
1. **One-time, short-lived invite; key sent only after the joiner proves the
   secret** (vault id + inviter address + 32-byte secret + expiry).
2. **Invite contains the vault key.** No online step; anyone who ever sees it
   can decrypt forever. Rejected.
3. **Long-lived invite requiring approval on an existing device.**
4. Presentation: QR only vs string only vs both (both chosen).
5. Confirmation: automatic on proof, or an explicit **confirm dialog** on the
   inviter — chosen by the author; strengthened to show a **short
   authentication string** derived from the secret *and* the transport
   session (Bramble's insight: a leaked QR is a bearer secret; SAS closes it).
6. Hardening (from Bramble): burn on any failure, expiry by local timer,
   timeout on every await. Commit points and an admission state machine
   (`Pending → Claimed → Admitted → Completed`) added after external review.

## Decision
Options 1 + 4-both + 5-SAS + 6. The inviter commits the member record before
sending the key; a disconnect after admission is reported honestly since
revocation is deferred.

## Consequences
- Join needs both devices online; an existing member's physical presence is
  the trust anchor for the joiner.
- Two invites for the same device produce two member records — harmless.
