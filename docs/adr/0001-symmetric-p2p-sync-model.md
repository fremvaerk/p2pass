# 0001 — Fully symmetric p2p: every device is a full replica

Status: accepted · Date: 2026-08-23

## Context
The brief asks for a "p2p password manager" with vaults shared between
devices "like Pearpass". "p2p" admits several very different sync models with
different networking cost and offline behaviour.

## Options considered
1. **Devices sync directly, every device a full replica** (Pearpass/Hypercore
   style). Offline-first, eventually consistent, hardest networking, no hosted
   component.
2. **LAN-first, optional self-hosted relay later.** Simpler v1; phone on
   cellular does not sync until home.
3. **Desktop is the hub.** Mobile and extension are clients of the desktop.
   Much simpler, but not p2p; mobile cannot sync while the desktop is off.

## Decision
Option 1. Every device holds the full encrypted record log for each vault it
belongs to and can sync with any other member device directly.

## Consequences
- Requires NAT traversal and discovery from day one (→ ADR 0002).
- Requires a merge model that works with concurrent offline edits (→ 0004).
- No single point of failure or honeypot; also no hosted backup (→ 0019).
- Any two member devices online at the same time can sync; an always-on
  device of the user's own naturally acts as the "mailbox" (→ 0008 Storage role).
