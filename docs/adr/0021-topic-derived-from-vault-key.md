# 0021 — Discovery topic derived from a vault-key subkey

Status: accepted · Date: 2026-08-24, revised 2026-09-20, 2026-11-01 (`vault_key_gen` in records)

## Context
Peers find each other by announcing a topic on mDNS/DHT/relay. The topic must
not let rendezvous infrastructure link vaults to users or test guesses.

## Options considered
1. `topic = blake3("p2pass/vault/" || vault_id)`. Hides the raw id, but
   anyone who learns a vault id can compute the topic.
2. **`topic = HMAC(topic_key, "p2pass/topic/v1")` with
   `topic_key = HKDF(vault_key, "p2pass/topic-key/v1")`** (adopted from
   Bramble's `HMAC(groupKey, "signal")`). Non-members cannot compute it.
3. (Fix after review) Where `topic_key` lives: derive on demand (breaks
   locked sync, 0009) vs **store it in the OS keychain next to the device key
   and deliver it explicitly at join**.

## Decision
Options 2 + 3-keychain. `topic_key` is one-way derived, so a future `Storage`
member can hold it without the vault key.

## Consequences
- Joiners rely on the invite's address hints until they receive `topic_key`.
- Topic rotation would follow vault-key rotation automatically.

## Amendment 2026-11-01: records name their vault-key generation
Because "topic rotation would follow vault-key rotation" (Consequences), a
device must know which vault key a record needs. Every record header now
carries `vault_key_gen: u32` (v1 always 0), inside the AEAD AAD and the
signed bytes (spec §4.4; any-sync puts a `readKeyId` in every change). A
record whose `vault_key_gen` names a key the device does not hold is
quarantined with reason `UnknownVaultKey`.
