# 0021 — Discovery topic derived from a vault-key subkey

Status: accepted · Date: 2026-08-24, revised 2026-09-20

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
