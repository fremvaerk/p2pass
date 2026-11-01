# Phase 1A — execution notes (rulings and carry-forward)

Plan: `docs/superpowers/plans/2026-10-31-phase-1a-core-local-vault.md`. Branch: `feat/phase-1a-core-local-vault` (60cf810..7a6954e). Executed 2026-11-01 subagent-driven: 20 tasks (1–19 + header rework Task 10), each with a task review; final whole-branch review "with fixes", one fix wave, scoped re-review clean.

## Rulings made during execution

Each line: what was decided — why — cost if wrong. Copied from the SDD ledger.

- execute in this Orca worktree on a new branch instead of a new Orca worktree + agent — the user chose subagent-driven execution in this session; change work still stays out of main — cost if wrong: branch moves to another worktree, no code impact.
- Pre-flight (T2 → T7): `record_aead` vector uses a fixed opaque plaintext byte string (hex in v1.json); T7 test seals those exact bytes with the fixed nonce (tests AEAD + AAD + sig, not entry encoding) — entry canonicality is covered by codec/schema tests — cost if wrong: one less cross-impl check of entry encoding
- Pre-flight (T7 ↔ T11): T7 creates `crates/core/src/testutil.rs` (`#[cfg(any(test, feature = "testutil"))]`); T11+ extend it — cost if wrong: none
- Pre-flight (T1 deps): use the coherent rand_core-0.6 set: ed25519-dalek 2.x, crypto_box 0.9 (`seal`), chacha20poly1305 0.10, argon2 0.5, hkdf 0.12, hmac 0.12, sha2 0.10, rand 0.8 — cost if wrong: a later dependency upgrade
- Pre-flight (Global: clippy -D warnings each task): temporary `#[allow(dead_code)]` with a `// used by Task N` comment is allowed on not-yet-used pub(crate) items; T18 removes all of them — cost if wrong: none
- Pre-flight (T2 tooling): venv at /tmp/p2pass-vectors-venv (`python3 -m venv … && pip install pynacl cbor2`); README records versions — cost if wrong: none
- Pre-flight (T11): add `#[cfg(test)] async fn wait_for_test(&self) -> Result<()>` that waits on the lock channel — cost if wrong: none
- Task 2: Task 7 dispatch must use flat vector keys record_plaintext/record_ciphertext/record_sig and a test-only seal path over raw plaintext bytes with a fixed nonce (plan text says record_aead) — follows the pre-flight ruling — cost if wrong: none
- Task 4: X25519 secret not zeroized by crypto_box 0.9 SecretKey (plan-mandated field type) — store it as Zeroizing<[u8;32]> in DeviceIdentity and build crypto_box::SecretKey only per call, with a comment on the residual-copy limitation; keep crypto_box 0.9 — spec §4.5 "nothing secret on disk" is unaffected, memory hygiene improves — cost if wrong: short-lived residue in freed memory remains
- Task 4: key newtype raw-byte accessors (as_bytes/from_bytes) become pub(crate) — §3 UIs never see keys — cost if wrong: a later cross-crate user must ask for a narrow API
- Task 5: serde error text may quote decrypted secret values and quarantine.reason is stored on disk in plaintext (§4.5) — schema/codec errors on decrypted plaintext use generic messages (field path/kind only, never values) — cost if wrong: less precise diagnostics
- Task 5: Passkey rp_id gets the 512-byte title limit (it is the Passkey title per §9.7 list column and EntryBody::title); rp_name/user_name stay unbounded (spec silent, avoid false rejects) — cost if wrong: a later limit is a schema change
- Task 5: codec/schema intermediate ciborium::Value trees and byte buffers are zeroized (walk Text/Bytes) before drop — §7 lock/zeroization intent — cost if wrong: small CPU cost
- Task 6: observe(h, now) -> Result does the 1 h drift check itself (defense in depth; spec §4.4 rule unchanged); HlcState drops Copy; add wrong-length Hlc decode test — cost if wrong: none
- Task 6: keep spec §4.4 "counter overflow is an error" (no wall bump, no counter cap); surface to user as spec question SQ25: a member can push counter≈u32::MAX at wall≤now+1h and block local writes until that wall time passes — cost if wrong: up to 1 h write outage under a hostile member (single-user trust model)
- Task 7: seal signature = seal(vault_id, entry_id, seq, hlc, &Entry, &VaultKey, &DeviceIdentity) with author = id.peer_id(); shared pub(crate) seal_raw(header, plaintext, vk, id) for the vector test; open() also rejects an entry whose plaintext entry_id differs from header.entry_id (Error::Schema) — plan left the parameter shape open; header/plaintext id binding prevents record-id swapping — cost if wrong: none
- Task 7: canonical decode rejects map keys that are not integer/text/bytes (p2pass never uses composite keys) and the duplicate-key assert uses a non-asserting encoder — removes the attack shape entirely — cost if wrong: a future format with composite keys must relax this
- Task 8: valid_members takes the vault's genesis PeerId explicitly — valid_members(vault, genesis: &PeerId, records) — because VaultMeta.created_by is encrypted and unreadable while locked (ADR 0009); the genesis author is pinned locally at create/join (Task 9 adds a `vaults(vault_id PK, genesis BLOB NOT NULL)` table; 1B join rejects a chain with ≠ 1 self-signed record) — cost if wrong: one extra column/table
- Task 8: several well-signed self-signed records of the pinned genesis peer are all accepted by valid_members (only the creator's key can make them, so no non-member path); joiners (1B) still reject a chain with ≠ 1 self-signed record — spec §4.2 "only self-signed record" is about other peers — cost if wrong: a creator re-genesis would be tolerated by existing members
- Open decision 2: keep default since user did not pick the alternative — cost if wrong: switch class before 1D ships
- Task 12: state holds Option<Arc<Unlocked>>; with_unlocked clones the Arc under a short read lock and runs f WITHOUT holding the lock (otherwise lock() deadlocks against the barrier test and blocks behind long reads); lock() swaps in None, bumps epoch; key material zeroizes when the last Arc (an in-flight call) drops, and that call's result is discarded as Locked — cost if wrong: keys outlive lock() by the duration of one in-flight call
- Task 12: lock_broadcasts_and_zeroizes uses with_unlocked(..) → Locked instead of search() (search arrives in Task 14) — cost if wrong: none
- Task 12: Core::open must NOT silently create a new identity when devices.peer_id exists but the keychain item is missing or differs — return Error::KeyStore("device identity missing or changed in the keychain") (a new identity would orphan vault membership and seq numbering) — cost if wrong: a user with a lost keychain item must reset p2pass data
- Task 12: if process_on_unlock fails, unlock drops the unlocked state without any Locked broadcast (Unlocked is broadcast only after success) and returns the error — cost if wrong: none
- Task 12: failpoints stay thread-local in 1A (a process-global set would let parallel tests consume each other's armed points); 1B revisits if it needs cross-thread points — cost if wrong: a 1B test cannot arm a point hit on a tokio worker
- Task 12: a wrapped vault key that does not unwrap with the correct password skips that vault (recorded in Unlocked.unreadable_vaults) instead of failing the whole unlock — spec silent; one corrupt row must not lock the user out of every vault — cost if wrong: a corrupted vault is hidden until a later task surfaces unreadable_vaults
- Task 13: accept implementer choices — self member name falls back to device_name; set_allow_relay broadcasts VaultsChanged; members() one row per peer; IndexRow::from_entry mapping (Task 14 may refine) — cost if wrong: small UI/API adjustments
- Task 14: the parallel-edit/lost-version test needs a foreign record before ingest exists (Task 16) — Task 14 adds a test-only seam testutil::insert_foreign_record(core, vault, &Record) (member already valid via testutil::second_member; direct Store::insert_record + in-memory index refresh for that entry); Task 16 adds the end-to-end ingest test — cost if wrong: the seam bypasses ingest validation in that one test
- Task 14: the id/kind coupling (VaultMeta ⇔ entry_id == EntryId::VAULT_META) goes into schema::validate — the single validator for save, ingest and rebuild — so a foreign record breaking it is quarantined too — cost if wrong: none
- Task 14: measure() stays non-validating (UI shows a size while the form is half-filled); only save refuses — cost if wrong: none
- Task 14: CoreEvent::EntriesChanged { vault } (index) is owned by Task 14: save/delete broadcast it after commit — cost if wrong: none
- Task 15: a tombstone carries a minimal body of the same kind (empty strings/collections, false flags, entry_id/folder kept) instead of a full copy — otherwise an entry near 65,536 bytes can never be deleted or moved (base adds bytes); spec §4.4 only requires deleted = true; old versions stay in history — cost if wrong: a peer that shows tombstone contents would show empty fields (none does)
- Task 15: move_to_vault refuses Folder entries (Error::Schema) — §8 "Move to vault…" is an item action; moving a folder would leave its items behind — cost if wrong: none
- Task 16: close the stale-rule gap — records ingested while locked are flagged unprocessed (records.unprocessed column, migration 1 still since nothing shipped); process_on_unlock processes every entry with an unprocessed record (plus stale/missing rows) and clears the flag — an unusable lower-version record must be quarantined, not left to raise a false lost-version warning — cost if wrong: one column
- Task 16: accept Forked{seq} = the fork-point seq for an already-forked author; peer vault rename sends VaultsChanged; rebuild_index without production caller in 1A
- Task 16 (extends ruling 1): every ingested record is flagged unprocessed (locked or unlocked); the processing tx clears it; an Err after commit is documented as "stored, processing deferred to next unlock/ingest"; 1B treats it as a failed session only for backoff — cost if wrong: one retry of processing
- Task 16: accept IngestReport.deferred: Option<Error> for post-commit processing failure (Err always means nothing stored); unlocked ingest processes all unprocessed entries of the vault — cost if wrong: 1B must read deferred
- Task 17: follow §7 order (delete biometric item AFTER commit); §4.1 says "before the new generation is committed" — both are safe because open/unlock reject a cache whose generation ≠ devices.key_generation; surface as spec question SQ38 — cost if wrong: none functionally
- Task 17: keystore.delete error after a committed change is ignored (password did change; next open deletes the stale item); 1D biometric unlock must compare the item generation at unlock time (carry to 1D Task 12) — cost if wrong: a stale item survives until next open, but cannot be used
- Task 18: the symbol set is all 32 ASCII punctuation characters INCLUDING the backtick — the plan string lost it to Markdown inline-code escaping — cost if wrong: one extra symbol
- M8 (narrow pub surface), M4 (unreadable_vaults getter), M7 (event-order doc) deferred to before 1D; seal_to low-order key refusal and Records frame size cap go into 1B — reviewer triage — cost if wrong: wider public API until 1D
- residual — Store::index_rows fails unlock on one malformed vault_id/entry_id column (same class as I2); load-bearing for 1B → first item of plan 1B execution: skip-and-count in index_rows (derived data); wrapped_keys / members / version_vector damage tolerance decided with 1B membership and 1D damage UI — no second fix wave per process — cost if wrong: a disk-damaged index row blocks unlock until fixed

## Carry-forward to plan 1B

- First item: `Store::index_rows` must skip-and-count a malformed row (it can still block unlock, same class as final finding I2).
- `Store::members`, `Store::version_vector` / `contiguous_mark` must tolerate one damaged row when sync uses them; decide with the membership rules.
- Report the `undecodable` count from `Store::records_from`; a damaged row with an intact `record_hash` is never replaced by a good copy (`insert_row` compares the hash).
- Join: refuse a low-order / all-zero `enc_key` before `seal_to`; reject a chain with ≠ 1 self-signed member record and pin the genesis in `vaults`; commit through `commit_writes`, then `add_vault_key`, then ingest the VaultMeta record.
- Leave: needs `remove_vault_key` and must purge the vault's in-memory index rows.
- Cap the size of a `Records` frame (ingest holds the store mutex for a whole batch).
- Read `IngestReport::deferred`; a deferred processing error counts as a failed session for backoff only.
- Backfill must read `quarantine` too (`Store::records_from` already does).
- Failpoints are thread-local; revisit if a test must arm a point hit on a tokio worker.
- Store transactions are DEFERRED; use IMMEDIATE before any second writer connection.

## Carry-forward to plan 1D

- Narrow the public surface before 1D (`pub mod store`, `KeyStore::get/put/delete`, `DeviceIdentity::to_bytes`, `crypto`, `codec`, `record`, `members`) — §3.
- Expose `unreadable_vaults` / damaged-vault diagnostics as a UI warning; `get`/`save` of a damaged entry return `Schema`/`Storage`, not `NotFound`.
- Write down the event-order contract (`QuarantineChanged`/`VaultsChanged` before `Unlocked`; `EntriesChanged` may arrive after `Locked`).
- Biometric unlock must compare the cache item's generation with `devices.key_generation` at unlock time.
- Idle/sleep handlers must not call `lock()` while Locked (a no-op lock cancels an unlock in progress); the UI must handle `Err(Locked)` from `unlock`.
- `entry().list(All)` takes ~85 ms at 10,000 entries (per-row lost-version header query); do not call it on every keystroke. `search` takes ~1 ms.
- `create` holds the store mutex across the Keychain write; revisit if the Keychain is slow.

## New spec questions from execution

- SQ25 (index): HLC counter flood by a member — recorded.
- SQ38 (not yet in the index): §4.1 deletes the biometric item before the new generation is committed, §7 after; the code follows §7 (both are safe through the generation check).
