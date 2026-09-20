# 0006 — Per-vault random key, wrapped per device by an Argon2id local key

Status: accepted · Date: 2026-08-23

## Context
Master password on every device; vaults synced to some devices but not
others; password changes must not require re-encrypting the world.

## Options considered
1. **Per-vault random key; each device wraps the vault keys it holds with a
   local key = Argon2id(master password, device salt).** Master password may
   differ per device; pairing transfers vault keys over an authenticated
   channel.
2. **One master password derives everything** (root key → vault keys).
   Password change = re-encrypt everywhere; any device can decrypt any vault
   it can fetch.

## Decision
Option 1 (the same two-layer structure PearPass and Bramble use).

## Consequences
- Changing the master password is a local generation switch (rewrap + index
  re-encrypt + biometric cache reset) — nothing is sent to peers.
- Losing all devices loses the vault; no recovery path in v1 (→ 0019).
- A future `Storage` member simply never receives the vault key (→ 0008).
