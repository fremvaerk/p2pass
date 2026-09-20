# 0020 — Crypto primitives, separate X25519 key, canonical CBOR; no post-quantum in v1

Status: accepted · Date: 2026-09-20

## Context
External review found the record, wrapping, and sealing formats
underspecified. Community threads suggested post-quantum keys.

## Options considered
1. Primitives: **Argon2id** (local key), **XChaCha20-Poly1305** (records and
   key wrapping), **Ed25519** (records, membership), **libsodium sealed box**
   (X25519 + XSalsa20-Poly1305) for the vault-key transfer at join,
   **HKDF-SHA256** for subkeys, **BLAKE3** for token hashes. All standard,
   audited, available in Rust.
2. Device encryption key: convert Ed25519→X25519 vs **independent X25519 key
   published in member records**. Conversion is well-known but easy to get
   subtly wrong; a separate key is simpler to reason about.
3. Signed/AAD bytes: ad-hoc concatenation vs **deterministic CBOR (RFC 8949
   §4.2.1) of the header, used as both AAD and signed message**.
4. Post-quantum: hybrid KEM for the join transfer now vs **not in v1**. The
   only asymmetric encryption is the transient sealed box at join; records at
   rest are symmetric. Revisit with key rotation (0008).

## Decision
Options 1 + 2-separate + 3-CBOR + 4-defer. Nonces are 24 random bytes stored
with each record/wrapped key.

## Consequences
- Known-answer tests for every primitive and for canonical encoding.
- Rotation (later) can introduce a hybrid KEM without touching record format.
