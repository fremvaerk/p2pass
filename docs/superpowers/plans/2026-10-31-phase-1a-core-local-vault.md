# Phase 1A — Core: Local Vault Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Create the Cargo workspace and `crates/core` with crypto, identity, vault genesis, all entry kinds, signed encrypted records, the SQLite record log + encrypted index, HLC + LWW, ingest + quarantine, and the password unlock / lock / change path — a single-device vault that passes the §12 core tests that need no second device.

**Architecture:** One `Core` handle (`Arc<Inner>`) owns a `rusqlite::Connection` behind a `Mutex`, the `KeyStore`, the HLC, and an `RwLock<Option<Unlocked>>` that holds the local key, vault keys and the in-memory index. Records are the source of truth; the index is derived and rebuildable. Platform code (Keychain) is a variant of a concrete `KeyStore` enum, not a trait.

**Tech Stack:** Rust 1.99.1, rusqlite (bundled), chacha20poly1305 (XChaCha20-Poly1305), argon2, ed25519-dalek, x25519 via crypto_box 0.9 (`seal`), hkdf + hmac + sha2, ciborium + serde + serde_bytes, zeroize, rand, thiserror, tokio (sync only), security-framework (macOS), proptest (dev).

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §3, §4.1–§4.5, §7, §12; ADR 0004, 0006, 0009, 0011, 0020, 0021, 0022, 0023. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md`.

## Global Constraints

- Rust 1.99.1 pinned by `rust-toolchain.toml`; workspace at the repo root, edition 2024, resolver 3.
- `crates/core` is package `p2pass-core`; `license = "GPL-3.0-or-later"` in every `Cargo.toml`.
- "`core` has no UI or iroh dependency. It is unit-testable with an in-memory `Transport`." (§3)
- "Everything security-relevant lives in `core`. UIs … never see keys or ciphertext." (§3)
- "no abstractions beyond `Transport` and the entry-type enum" (§3): platform variants are enum variants.
- "Nothing secret is ever written to disk in plaintext." (§4.5)
- Argon2id: m=64 MiB, t=3, p=4, salt 16 bytes, output 32 bytes on desktop (§4.1). Tests use `KdfParams::TEST`.
- Record ≤ 65,536 bytes as serialized (§4.4). Title / vault / folder name ≤ 512 UTF-8 bytes; `Secret` field name ≤ 128 bytes (§4.3).
- HLC: reject `wall_ms` more than 3,600,000 ms ahead of local now; `counter` overflow is an error (§4.4).
- Record header (§4.4, amended 2026-11-01): `vault_key_gen: u32` (v1 writes 0) and `base: Option<(PeerId, u64)>` are inside the canonical header, so inside the AEAD AAD and the signed bytes; `format` stays 1.
- `records` is unique on `(vault_id, author, seq)` and stores a BLAKE3 `record_hash` of the wire bytes; identical bytes are a silent duplicate, different bytes mark the author forked (§5, amended 2026-11-01).
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass after every task.
- Conventional commits; no AI co-author or "Generated with" line.

## Review Focus

1. **Wrong password, many tries** — `unlock` with a wrong password returns `WrongPassword`, never panics, never changes stored state, works with zero vaults (SQ9). Test: Task 12 `wrong_password_with_zero_vaults`.
2. **Edit an entry until it is just over the limit** — `save` refuses at 65,537 bytes with `TooLarge { size: 65537, limit: 65536 }` and the stored entry is the previous version. Test: Task 14 `save_over_limit_keeps_previous_version`.
3. **Non-ASCII names at the byte limit** — a title of 170 × "ж"+"ab" (342 bytes) passes; a 513-byte title made of multi-byte characters fails; limits count UTF-8 bytes, not chars. Test: Task 5 `name_limits_count_utf8_bytes`.
4. **System clock set backwards between runs** — after a restart with `now` 1 hour earlier, the next stamp is still greater than the last stored one. Test: Task 6 `restart_with_clock_moved_back_stays_monotonic`.
5. **Lock while reading** — a `get` that races `lock()` returns `Locked`, and after lock the in-memory index and keys are zeroized (no entry title is reachable). Test: Task 12 `lock_fails_in_flight_secret_call`.
6. **One device identity on two Macs (Migration Assistant, then both in use)** — a second record with the same `(vault_id, author, seq)` and different bytes marks the author forked, is not stored, and later records from that author are refused. Test: Task 16 `different_bytes_same_seq_marks_author_forked`.
7. **Two devices edit the same entry offline** — after both records arrive, the entry reports a lost version; saving or dismissing clears it until a new lost version appears. Test: Task 14 `parallel_edit_shows_lost_version_until_save_or_dismiss`.

---

## File Structure

```
Cargo.toml                         # workspace
rust-toolchain.toml
crates/core/Cargo.toml
crates/core/src/lib.rs             # re-exports, Error, Result
crates/core/src/ids.rs             # PeerId, VaultId, EntryId, Topic, hex
crates/core/src/crypto.rs          # AEAD, wrap, KDF, HKDF/HMAC, sign, seal, topic
crates/core/src/codec.rs           # canonical CBOR encode / strict decode
crates/core/src/keystore.rs        # KeyStore enum: Memory, Keychain (macOS), InsecureFile (feature)
crates/core/src/identity.rs        # DeviceIdentity (Ed25519 + X25519)
crates/core/src/model.rs           # Entry, EntryBody, per-kind structs
crates/core/src/schema.rs          # validation (strict), name limits
crates/core/src/hlc.rs             # Clock, Hlc
crates/core/src/record.rs          # RecordHeader (+ vault_key_gen, base), Record, seal/verify/open, size limit, record_hash
crates/core/src/members.rs         # MemberRecord, chain validation
crates/core/src/lww.rs             # version order, current-state selection
crates/core/src/store/mod.rs       # Store: SQL access
crates/core/src/store/schema.sql   # tables (§4.5 + SQ5/SQ9 additions)
crates/core/src/index.rs           # encrypted index rows, in-memory index, search
crates/core/src/core.rs            # Core, CoreConfig, LockState, CoreEvent, lock model
crates/core/src/vault.rs           # VaultApi
crates/core/src/entry.rs           # EntryApi, folders, move to vault
crates/core/src/ingest.rs          # record ingest, quarantine, unlock processing
crates/core/src/password.rs        # change_password generation switch
crates/core/src/settings.rs        # SettingsApi
crates/core/src/generator.rs       # password generator
crates/core/src/totp.rs            # RFC 6238
crates/core/src/failpoint.rs       # test-only crash injection
crates/core/src/testutil.rs        # cfg(test | feature "testutil") helpers
crates/core/assets/eff_large_wordlist.txt + EFF-WORDLIST-LICENSE
crates/core/tests/vectors/gen_vectors.py
crates/core/tests/vectors/v1.json
crates/core/tests/local_vault.rs   # phase-1A acceptance
scripts/check.sh                   # test + clippy, the CI command (§12)
```

---

### Task 1: Workspace and crate skeleton with IDs

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `crates/core/Cargo.toml`, `crates/core/src/lib.rs`, `crates/core/src/ids.rs`, `scripts/check.sh`

**Interfaces:**
- Produces: `PeerId([u8;32])`, `VaultId([u8;32])`, `EntryId([u8;16])`, `Topic([u8;32])` with `to_hex()`, `from_hex(&str) -> Result<Self>`, `Display` = lowercase hex, `random()` for `VaultId`/`EntryId`; `EntryId::VAULT_META` = all zeros. `Error`, `Result` (index "Core API"; every variant gets an `#[error(..)]` message).

- [ ] **Step 1: Create the workspace.** Root `Cargo.toml`: `[workspace] members = ["crates/core"]`, `resolver = "3"`, `[workspace.package] edition = "2024"`, `rust-version = "1.99"`, `license = "GPL-3.0-or-later"`. `rust-toolchain.toml`: `channel = "1.99.1"`, components `clippy`, `rustfmt`. `crates/core/Cargo.toml`: `name = "p2pass-core"`, `license.workspace = true`. Add dependencies with `cargo add` (latest stable; if two crates need different `rand_core` majors, choose the versions that share one and write the reason in a comment). `crypto_box` must be a stable `0.9.x` with feature `seal` (crates.io shows `0.10.0-pre.0` as newest; do not use a pre-release). Feature flags: `test-keystore = []`, `testutil = []`.
- [ ] **Step 2: Write the failing test** in `ids.rs`:

```rust
#[test]
fn ids_roundtrip_hex() {
    let v = VaultId([0xab; 32]);
    assert_eq!(v.to_string(), "ab".repeat(32));
    assert_eq!(VaultId::from_hex(&v.to_hex()).unwrap(), v);
    assert!(EntryId::from_hex("AB").is_err());          // wrong length
    assert!(EntryId::from_hex(&"AB".repeat(16)).is_err()); // uppercase refused (§9.7 uses lowercase)
    assert_eq!(EntryId::VAULT_META.0, [0u8; 16]);
    assert_ne!(EntryId::random(), EntryId::random());
}
```

- [ ] **Step 3: Run** `cargo test -p p2pass-core ids_roundtrip_hex` — Expected: FAIL (types missing).
- [ ] **Step 4: Implement** `ids.rs` and `lib.rs` (`Error` enum from the index with `thiserror`; `pub type Result<T>`).
- [ ] **Step 5: Write `scripts/check.sh`**: `set -euo pipefail; cargo fmt --all --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace`.
- [ ] **Step 6: Run** `scripts/check.sh` — Expected: PASS.
- [ ] **Step 7: Commit** `git commit -m "build: cargo workspace and p2pass-core skeleton"`

### Task 2: Independent test vectors

The §12 known-answer tests for p2pass's own constructions (wrap, record AEAD, topic, SAS) need bytes from a second implementation, so a bug in one Rust helper cannot write its own expected value.

**Files:**
- Create: `crates/core/tests/vectors/gen_vectors.py`, `crates/core/tests/vectors/v1.json`, `crates/core/tests/vectors/README.md`

**Interfaces:**
- Produces: `v1.json` with hex fields, read by later tests through `include_str!("../tests/vectors/v1.json")` + `serde_json` (dev-dependency): `wrap`, `record_header_cbor`, `record_aead`, `topic`, `sas`, `proof`, `sealed_box`, `password_check`.

- [ ] **Step 1: Write `gen_vectors.py`** (Python 3, `pip install pynacl cbor2`). Fixed inputs: `local_key = 0x00..1f`, `vault_key = 0x20..3f`, `vault_id = 0x40..5f`, `entry_id = 0x60..6f`, author = Ed25519 public key of seed `0x70..8f`, `seq = 1`, `hlc = (1767225600000, 0)`, `nonce = 0x90..a7`, invite `secret = 0xb0..cf`, `ekm = 0xd0..ef`, `inviter_id`/`joiner_id` = public keys of seeds `0x01..20` / `0x21..40`, sealed-box recipient seed `0x41..60`. It computes, with PyNaCl's libsodium bindings and `cbor2.dumps(..., canonical=True)`:
  - `wrap` = `nonce || crypto_aead_xchacha20poly1305_ietf_encrypt(vault_key, b"p2pass/wrap/v1" + vault_id, nonce, local_key)` (§4.1).
  - `record_header_cbor` = canonical CBOR of `{1: 1, 2: vault_id, 3: entry_id, 4: author, 5: 1, 6: [1767225600000, 0], 7: nonce}` (Task 3 key scheme).
  - `record_aead` = XChaCha20-Poly1305(`vault_key`, `nonce`, plaintext = canonical CBOR of `{"format": 1, "kind": 7, "entry": {...a fixed Secret...}}`, AAD = `record_header_cbor`) and `sig` = Ed25519(author seed, `record_header_cbor || ciphertext`).
  - `topic_key` = HKDF-SHA256(salt = none, ikm = vault_key, info = `b"p2pass/topic-key/v1"`, 32), `topic` = HMAC-SHA256(topic_key, `b"p2pass/topic/v1"`) (SQ10).
  - `proof` = HMAC-SHA256(secret, inviter_id || joiner_id); `sas` = `int.from_bytes(HKDF(salt = inviter_id || joiner_id, ikm = secret || ekm, info = b"p2pass/sas/v1", 8), "big") % 1_000_000` (§6, SQ10).
  - `sealed_box` = `crypto_box_seal(vault_key || topic_key, recipient_pk)` plus the recipient secret key (sealing is random, so the Rust test opens this one, §4.1).
  - `password_check` = wrap of 32 zero bytes with AAD `b"p2pass/check/v1"` and nonce `0x90..a7` (SQ9).
- [ ] **Step 2: Run** `python3 crates/core/tests/vectors/gen_vectors.py > crates/core/tests/vectors/v1.json` — Expected: a JSON file with the eight keys. `README.md` records the command, the pynacl / cbor2 versions, and "never edit by hand".
- [ ] **Step 3: Commit** `git commit -m "test(core): independent crypto and encoding vectors"`

### Task 3: Canonical CBOR codec

**Files:**
- Create: `crates/core/src/codec.rs`

**Interfaces:**
- Produces: `pub fn to_canonical<T: Serialize>(v: &T) -> Result<Vec<u8>>`; `pub fn from_canonical<T: DeserializeOwned>(b: &[u8]) -> Result<T>` (rejects input whose re-encoding differs: `Error::Schema("non-canonical CBOR")`); `pub fn encode_value(v: &ciborium::Value) -> Vec<u8>` (sorts map keys recursively by their encoded bytes, RFC 8949 §4.2.1).
- Key scheme (SQ20): record header and record wrapper are hand-built `Value` maps with integer keys — header `{1: format, 2: vault_id, 3: entry_id, 4: author, 5: seq, 6: [wall_ms, counter], 7: nonce}`, record `{1: header, 2: ciphertext, 3: sig}`, member record `{1: vault_id, 2: member, 3: enc_key, 4: role, 5: added_by, 6: [wall_ms, counter]}` + wrapper `{1: body, 2: sig}`. Entry plaintext uses serde field names (text keys) sorted by `encode_value`. Byte arrays are CBOR byte strings (`serde_bytes`).

- [ ] **Step 1: Write the failing tests**:

```rust
#[test]
fn header_matches_cbor2_canonical() {
    let v = vectors();                               // loads v1.json
    let h = header_value_for_vector();               // builds the Task 2 header as Value
    assert_eq!(hex::encode(encode_value(&h)), v["record_header_cbor"]);
}
#[test]
fn map_keys_sorted_and_minimal_ints() {
    #[derive(Serialize)] struct S { zz: u8, a: u64 }
    let b = to_canonical(&S { zz: 1, a: 23 }).unwrap();
    assert_eq!(hex::encode(b), "a2616117627a7a01"); // {"a": 23, "zz": 1}
}
#[test]
fn non_canonical_input_rejected() {
    // {"zz":1,"a":23} with keys out of order
    let b = hex::decode("a2627a7a01616117").unwrap();
    #[derive(Deserialize)] struct S { #[allow(dead_code)] zz: u8, #[allow(dead_code)] a: u64 }
    assert!(from_canonical::<S>(&b).is_err());
}
```

- [ ] **Step 2: Run** `cargo test -p p2pass-core codec` — Expected: FAIL.
- [ ] **Step 3: Implement** with `ciborium::Value`: serialize to `Value`, sort map entries by `encode_value(key)` bytes, encode with definite lengths.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "feat(core): canonical CBOR codec"`

### Task 4: Crypto primitives and identity

**Files:**
- Create: `crates/core/src/crypto.rs`, `crates/core/src/identity.rs`

**Interfaces:**
- Produces (all keys `Zeroizing`/`ZeroizeOnDrop`):
  - `pub struct LocalKey([u8;32])`, `pub struct VaultKey([u8;32])`, `pub struct TopicKey([u8;32])`
  - `pub fn derive_local_key(password: &str, salt: &[u8;16], p: &KdfParams) -> Result<LocalKey>` (Argon2id v0x13)
  - `pub fn aead_seal(key: &[u8;32], nonce: &[u8;24], pt: &[u8], aad: &[u8]) -> Vec<u8>`; `pub fn aead_open(key, nonce, ct, aad) -> Result<Zeroizing<Vec<u8>>>` (`Error::Crypto` on failure)
  - `pub fn wrap_vault_key(lk: &LocalKey, vault: VaultId, vk: &VaultKey) -> Vec<u8>` (= `nonce(24) || ct`, AAD `"p2pass/wrap/v1" || vault_id`); `pub fn unwrap_vault_key(lk, vault, wrapped: &[u8]) -> Result<VaultKey>`
  - `pub fn password_check(lk: &LocalKey) -> Vec<u8>`; `pub fn verify_password_check(lk, blob: &[u8]) -> bool` (SQ9)
  - `pub fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8;32]`; `pub fn hmac256(key: &[u8], msg: &[u8]) -> [u8;32]`
  - `pub fn topic_key(vk: &VaultKey) -> TopicKey`; `pub fn topic(tk: &TopicKey) -> Topic`
  - `pub fn seal_to(enc_pub: &[u8;32], pt: &[u8]) -> Vec<u8>`; `pub fn open_sealed(enc_secret: &[u8;32], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>`
  - `pub struct DeviceIdentity { signing: ed25519_dalek::SigningKey, enc: crypto_box::SecretKey }` with `generate()`, `peer_id() -> PeerId`, `enc_public() -> [u8;32]`, `sign(&[u8]) -> [u8;64]`, `to_bytes()/from_bytes()` (for the KeyStore); `pub fn verify(peer: &PeerId, msg: &[u8], sig: &[u8;64]) -> Result<()>` (`InvalidSignature`).
  - `KdfParams::DESKTOP = { m_kib: 65_536, t: 3, p: 4 }`, `KdfParams::TEST = { m_kib: 64, t: 1, p: 1 }`.

- [ ] **Step 1: Write the failing KATs.** Copy each published vector from the cited source (the source wins over any value retyped here):

```rust
#[test] fn xchacha20poly1305_kat() { /* draft-irtf-cfrg-xchacha-03 §A.3.1: key 80..9f, nonce 40..57,
    aad 50515253c0c1c2c3c4c5c6c7, "Ladies and Gentlemen of the class of '99: ..." → ct||tag from the draft */ }
#[test] fn argon2id_rfc9106_kat() { /* RFC 9106 §5.3: password 32×01, salt 16×02, secret 8×03, ad 12×04,
    m=32, t=3, p=4, tag 0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659 (argon2 crate with secret+ad) */ }
#[test] fn hkdf_rfc5869_a1_kat() { /* OKM 3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865 */ }
#[test] fn hmac_rfc4231_case2_kat() { /* key "Jefe" → 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843 */ }
#[test] fn ed25519_rfc8032_test1_kat() { /* §7.1 TEST 1: empty message, sig e5564300…7a100b */ }
#[test] fn wrap_matches_vector()      { assert_eq!(hex::encode(wrap_with_nonce_for_test(..)), v["wrap"]); }
#[test] fn topic_matches_vector()     { assert_eq!(hex::encode(topic(&topic_key(&vk)).0), v["topic"]); }
#[test] fn sealed_box_opens_vector()  { assert_eq!(open_sealed(&sk, &ct).unwrap()[..32], vault_key); }
#[test] fn password_check_matches_vector() { /* v["password_check"] */ }
#[test] fn unwrap_with_wrong_vault_id_fails() {
    let w = wrap_vault_key(&lk, VaultId([1;32]), &vk);
    assert!(unwrap_vault_key(&lk, VaultId([2;32]), &w).is_err());
}
#[test] fn identity_roundtrip_and_independent_x25519() {
    let id = DeviceIdentity::generate();
    let back = DeviceIdentity::from_bytes(&id.to_bytes()).unwrap();
    assert_eq!(back.peer_id(), id.peer_id());
    assert_ne!(id.enc_public(), id.peer_id().0); // separate key, not converted (ADR 0020)
}
```

`wrap_with_nonce_for_test` is a `#[cfg(test)]` variant that takes the nonce instead of drawing one.

- [ ] **Step 2: Run** `cargo test -p p2pass-core crypto` — Expected: FAIL.
- [ ] **Step 3: Implement** with `chacha20poly1305::XChaCha20Poly1305`, `argon2::{Argon2, Algorithm::Argon2id, Version::V0x13}`, `hkdf::Hkdf<Sha256>`, `hmac::Hmac<Sha256>`, `ed25519_dalek`, `crypto_box::{PublicKey, SecretKey}` seal / unseal. Nonces from `rand::rngs::OsRng`.
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "feat(core): crypto primitives and device identity (ADR 0020)"`

### Task 5: Entry model and strict schema

**Files:**
- Create: `crates/core/src/model.rs`, `crates/core/src/schema.rs`

**Interfaces:**
- Produces: `Entry`, `EntryBody`, `Kind` (index "Core API"); per-kind structs, all `#[serde(deny_unknown_fields)]`, no `#[serde(default)]` anywhere (SQ7), `Zeroize` on drop:
  - `VaultMeta { name: String, created_by: PeerId, created_at: u64 }`
  - `Folder { name: String }`
  - `Login { title, username, password: String, urls: Vec<String>, totp_secret: Option<String>, notes: String }`
  - `SshKey { title, private_key_pem, public_key, comment: String, confirm_on_use: bool }`
  - `Card { title, holder, number, expiry, cvv, notes: String }`
  - `Identity { title, first_name, middle_name, last_name, company, address_line1, address_line2, city, region, postal_code, country, phone, email, notes: String }` (SQ7)
  - `Passkey { rp_id, rp_name: String, user_handle: Vec<u8>, user_name: String, credential_id: Vec<u8>, private_key: Vec<u8> /* COSE */, created_at: u64 }`
  - `Secret { title: String, fields: Vec<SecretField>, notes: String, confirm_on_use: bool }`, `SecretField { name: String, value: SecretValue, concealed: bool }`, `enum SecretValue { Text(String), Bytes(#[serde(with = "serde_bytes")] Vec<u8>) }`
  - `Kind` as CBOR u8: VaultMeta 0, Folder 1, Login 2, SshKey 3, Card 4, Identity 5, Passkey 6, Secret 7.
  - `pub struct Plaintext { format: u8 /* 1 */, kind: Kind, entry: Entry }` (§4.4); `pub fn encode_plaintext(e: &Entry) -> Result<Zeroizing<Vec<u8>>>`; `pub fn decode_plaintext(b: &[u8]) -> Result<Entry>` = strict decode + `schema::validate`.
  - `pub fn validate(e: &Entry) -> Result<()>` (`Error::Schema(reason)`); `pub const NAME_LIMIT: usize = 512; pub const FIELD_NAME_LIMIT: usize = 128;`
  - `pub fn title(&self) -> &str` on `EntryBody` (Folder → name, VaultMeta → name, Passkey → rp_id).

- [ ] **Step 1: Write the failing tests** (`schema.rs`):

```rust
#[test] fn secret_duplicate_field_name_rejected() { /* fields "key","key" → Err(Schema) */ }
#[test] fn secret_empty_field_name_rejected() {}
#[test] fn secret_with_only_notes_is_valid() {}               // §4.3 secure note
#[test] fn secret_missing_confirm_on_use_is_schema_error() {
    // hand-built CBOR map of a Secret without "confirm_on_use"
    assert!(matches!(decode_plaintext(&bytes), Err(Error::Schema(_))));
}
#[test] fn secret_value_tag_must_be_text_or_bytes() { /* {"Blob": ..} → Err(Schema) */ }
#[test] fn bytes_value_is_cbor_byte_string() { /* encoded value starts with major type 2 */ }
#[test] fn folder_or_vault_meta_with_folder_set_rejected() {}
#[test] fn login_with_folder_pointing_nowhere_is_valid() {}    // dangling folder is not a schema error (§4.3)
#[test] fn unknown_field_rejected_for_every_kind() {}          // SQ7
#[test] fn name_limits_count_utf8_bytes() {
    let ok = "ж".repeat(170) + "ab";        // 342 bytes
    let bad = "ж".repeat(256) + "a";        // 513 bytes
    assert!(validate(&login_titled(&ok)).is_ok());
    assert!(validate(&login_titled(&bad)).is_err());
    assert!(validate(&secret_with_field_name(&"a".repeat(128))).is_ok());
    assert!(validate(&secret_with_field_name(&"a".repeat(129))).is_err());
    assert!(validate(&folder_named(&"a".repeat(513))).is_err());
    assert!(validate(&vault_meta_named(&"a".repeat(513))).is_err());
}
#[test] fn plaintext_roundtrip_all_kinds() { /* one sample per Kind, encode → decode == original */ }
```

- [ ] **Step 2: Run** `cargo test -p p2pass-core schema` — Expected: FAIL.
- [ ] **Step 3: Implement** structs + `validate`. One validator is used for local save, ingest/unlock, and index rebuild (§4.3).
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "feat(core): entry model and strict schema validation"`

### Task 6: HLC

**Files:**
- Create: `crates/core/src/hlc.rs`

**Interfaces:**
- Produces: `Clock` (index), `Clock::now_ms(&self) -> u64`; `#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Hlc { pub wall_ms: u64, pub counter: u32 }`; `pub struct HlcState { last: Hlc }` with `pub fn stamp(&mut self, now: u64) -> Result<Hlc>` (`ClockCounterOverflow` at `u32::MAX`), `pub fn observe(&mut self, h: Hlc)`, `pub fn check_not_ahead(h: Hlc, now: u64) -> Result<()>` (`ClockTooFarAhead` if `h.wall_ms > now + 3_600_000`). Persistence is by the caller (Store, Task 9) after every stamp/observe.
- As built (rulings during execution): `observe(&mut self, h: Hlc, now: u64) -> Result<()>` does the 1 h drift check itself; `HlcState` is `Clone` only (no `Copy`); `Hlc` decodes only a 2-element array.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn stamp_rules() {
    let mut s = HlcState::new(Hlc { wall_ms: 100, counter: 5 });
    assert_eq!(s.stamp(100).unwrap(), Hlc { wall_ms: 100, counter: 6 });
    assert_eq!(s.stamp(90).unwrap(),  Hlc { wall_ms: 100, counter: 7 });  // wall = max(now, last.wall)
    assert_eq!(s.stamp(200).unwrap(), Hlc { wall_ms: 200, counter: 0 });
}
#[test] fn observe_rules() {
    let mut s = HlcState::new(Hlc { wall_ms: 100, counter: 1 });
    s.observe(Hlc { wall_ms: 100, counter: 9 }); assert_eq!(s.last(), Hlc { wall_ms: 100, counter: 9 });
    s.observe(Hlc { wall_ms: 150, counter: 2 }); assert_eq!(s.last(), Hlc { wall_ms: 150, counter: 2 });
    s.observe(Hlc { wall_ms: 120, counter: 99 }); assert_eq!(s.last(), Hlc { wall_ms: 150, counter: 2 });
}
#[test] fn drift_bound_is_exactly_one_hour() {
    assert!(HlcState::check_not_ahead(Hlc { wall_ms: 3_600_000, counter: 0 }, 0).is_ok());
    assert!(matches!(HlcState::check_not_ahead(Hlc { wall_ms: 3_600_001, counter: 0 }, 0), Err(Error::ClockTooFarAhead)));
}
#[test] fn counter_overflow_is_error() {
    let mut s = HlcState::new(Hlc { wall_ms: 100, counter: u32::MAX });
    assert!(matches!(s.stamp(100), Err(Error::ClockCounterOverflow)));
}
#[test] fn restart_with_clock_moved_back_stays_monotonic() {
    let mut s = HlcState::new(Hlc { wall_ms: 0, counter: 0 });
    let a = s.stamp(10_000_000).unwrap();
    let mut restarted = HlcState::new(s.last());           // what Store reloads
    let b = restarted.stamp(10_000_000 - 3_600_000).unwrap();
    assert!(b > a);
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core hlc`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): hybrid logical clock (ADR 0004)"`

### Task 7: Records — seal, verify, open, size limit

**Files:**
- Create: `crates/core/src/record.rs`

**Interfaces:**
- Consumes: `codec`, `crypto`, `model::encode_plaintext`, `hlc::Hlc`.
- Produces:
  - `pub struct RecordHeader { pub format: u8, pub vault_id: VaultId, pub entry_id: EntryId, pub author: PeerId, pub seq: u64, pub hlc: Hlc, pub nonce: [u8;24] }`, `fn canonical(&self) -> Vec<u8>`
  - `pub struct Record { pub header: RecordHeader, pub ciphertext: Vec<u8>, pub sig: [u8;64] }`
  - `pub const RECORD_LIMIT: usize = 65_536;`
  - `pub fn seal(header_without_nonce: …, entry: &Entry, vk: &VaultKey, id: &DeviceIdentity) -> Result<Record>` (draws the nonce, AEAD with AAD = canonical header, signs `canonical(header) || ciphertext`)
  - `impl Record { pub fn to_wire(&self) -> Vec<u8>; pub fn from_wire(b: &[u8]) -> Result<Record>; pub fn verify_sig(&self) -> Result<()>; pub fn open(&self, vk: &VaultKey) -> Result<Entry>; pub fn wire_len(&self) -> usize }`
  - `from_wire` refuses `b.len() > RECORD_LIMIT` with `TooLarge` before decoding; `seal` refuses a result above the limit with `TooLarge { size, limit }`.
  - `pub fn version(&self) -> (u64, u32, PeerId)` = `(hlc.wall_ms, hlc.counter, author)` (§4.4 order).

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn record_matches_vector() { /* fixed nonce path: ciphertext and sig == v1.json record_aead */ }
#[test] fn tamper_header_breaks_sig_and_aead() {
    let mut r = sample_record(); r.header.seq += 1;
    assert!(r.verify_sig().is_err()); assert!(r.open(&vk).is_err());
}
#[test] fn tamper_ciphertext_breaks_sig() {}
#[test] fn record_limit_exact() {
    let r = record_of_wire_size(65_536);     // pads a Secret Bytes field until wire_len == 65_536
    assert_eq!(r.wire_len(), 65_536);
    assert!(Record::from_wire(&r.to_wire()).is_ok());
    let big = record_of_wire_size_unchecked(65_537);   // built bypassing seal's check
    assert!(matches!(Record::from_wire(&big), Err(Error::TooLarge { size: 65_537, limit: 65_536 })));
}
#[test] fn seal_refuses_over_limit() {}
#[test] fn version_order_is_wall_counter_author() {}
```

`record_of_wire_size` searches the padding length (CBOR length heads change size at 256 and 65,536); it lives in `testutil.rs`.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core record`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): signed encrypted records with 64 KiB limit"`

### Task 8: Member records and chain validation

**Files:**
- Create: `crates/core/src/members.rs`

**Interfaces:**
- Produces: `pub enum Role { Full, Storage }` (CBOR u8 0/1; v1 creates only `Full`); `pub struct MemberRecord { pub vault_id: VaultId, pub member: PeerId, pub enc_key: [u8;32], pub role: Role, pub added_by: PeerId, pub hlc: Hlc, pub sig: [u8;64] }`; `MemberRecord::sign(body…, signer: &DeviceIdentity) -> MemberRecord`; `to_wire / from_wire`; `pub fn valid_members(vault: VaultId, records: &[MemberRecord]) -> Vec<&MemberRecord>` (fixed point: start from the genesis record, add any record whose `added_by` is valid and whose signature verifies; repeat until no change).
- As built (ruling during execution): `pub fn valid_members<'a>(vault: VaultId, genesis: &PeerId, records: &'a [MemberRecord]) -> Vec<&'a MemberRecord>` — the genesis author is pinned locally (`vaults` table, Task 9) because `VaultMeta.created_by` is encrypted while locked; plus `valid_peers(..) -> BTreeSet<PeerId>` and `self_signed_count(vault, records) -> usize` (1B join rejects a chain with ≠ 1 self-signed record).
- Genesis rule (§4.2): exactly one self-signed record (`member == added_by`) is the genesis; a vault's genesis is the self-signed record whose `member` equals `VaultMeta.created_by`. Any other self-signed record is invalid.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn chain_validation_order_independent() {
    // genesis G by A; A adds B; B adds C. All permutations → {A, B, C}
    for perm in permutations(&[g, ab, bc]) { assert_eq!(peers(valid_members(v, &perm)), set![A, B, C]); }
}
#[test] fn second_self_signed_record_rejected() { /* C self-signs → C not valid */ }
#[test] fn record_signed_by_non_member_rejected() {}
#[test] fn bad_signature_rejected() {}
#[test] fn record_for_other_vault_ignored() {}
proptest! { #[test] fn validation_is_permutation_invariant(seed in any::<u64>()) { /* random chain of 1..8 members + junk */ } }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core members`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): signed member records and chain validation"`

### Task 9: SQLite store and key store

**Files:**
- Create: `crates/core/src/store/mod.rs`, `crates/core/src/store/schema.sql`, `crates/core/src/keystore.rs`

**Interfaces:**
- Produces `schema.sql` (applied by `PRAGMA user_version` migration 1; WAL mode). Tables (§4.5, plus SQ5/SQ9/SQ22 additions):
  - `devices(id INTEGER PRIMARY KEY CHECK (id = 1), peer_id BLOB, salt BLOB, kdf_m INTEGER, kdf_t INTEGER, kdf_p INTEGER, clock_wall INTEGER, clock_counter INTEGER, key_generation INTEGER, index_generation INTEGER, password_check BLOB)`
  - `wrapped_keys(vault_id BLOB, key_generation INTEGER, wrapped BLOB, PRIMARY KEY (vault_id, key_generation))`
  - `records(vault_id BLOB, entry_id BLOB, author BLOB, seq INTEGER, wall_ms INTEGER, counter INTEGER, wire BLOB, UNIQUE (vault_id, author, seq))` + index on `(vault_id, entry_id)` (SQ22: `seq` is per author per vault)
  - `quarantine(` same columns `, reason TEXT, UNIQUE (vault_id, author, seq))`
  - `members(vault_id BLOB, member BLOB, added_by BLOB, wire BLOB, UNIQUE (vault_id, member, added_by))`
  - `peers(vault_id BLOB, peer_id BLOB, name TEXT, addr_hint BLOB, last_seen INTEGER, backoff_ms INTEGER, next_attempt INTEGER, PRIMARY KEY (vault_id, peer_id))`
  - `entry_index(vault_id BLOB, entry_id BLOB, key_generation INTEGER, index_generation INTEGER, wall_ms INTEGER, counter INTEGER, author BLOB, blob BLOB, PRIMARY KEY (vault_id, entry_id, key_generation, index_generation))`
  - `settings(key TEXT PRIMARY KEY, value TEXT)`; `vault_settings(vault_id BLOB PRIMARY KEY, allow_relay INTEGER NOT NULL DEFAULT 0)` (SQ5)
  - Phase 2 adds `clients` in migration 2; nothing here.
- `pub struct Store { conn: rusqlite::Connection }` with: `open(path) -> Result<Store>`, `tx<R>(&mut self, f: impl FnOnce(&Transaction) -> Result<R>) -> Result<R>`, `insert_record(tx, &Record) -> Result<bool>` (false = duplicate, dropped silently §5), `next_seq(tx, vault, author) -> Result<u64>`, `contiguous_mark(vault, author) -> Result<u64>` (counts `records ∪ quarantine`, SQ11), `version_vector(vault) -> Result<BTreeMap<PeerId, u64>>`, `records_from(vault, author, from_seq) -> Result<Vec<Record>>` (reads `records ∪ quarantine` by `seq`, SQ11), `records_for_entry(vault, entry) -> Result<Vec<Record>>` (highest version first), `load_clock / save_clock`.
- As built: write functions are associated functions taking the transaction (`Store::insert_record(tx, &r)`, `insert_quarantine`, `insert_member`, `insert_vault(tx, vault, genesis)`, `next_seq`, `save_clock`); reads take `&self`; table `vaults(vault_id, genesis)` added. Task 10 changes `insert_record`'s return type to `InsertOutcome`.
- `pub enum KeyStore` (index). Methods: `get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>>`, `put(&self, account: &str, secret: &[u8]) -> Result<()>`, `delete(&self, account: &str) -> Result<()>`. Accounts: `"device-identity"`, `"topic-key/<vault hex>"`, `"biometric-local-key"` (1D replaces the last one's backend with the biometric item). `Keychain { service }` uses `security_framework::passwords::{get_generic_password, set_generic_password, delete_generic_password}` (file-based login keychain). `InsecureFile(dir)` writes one file per account (mode 0600) and exists only with feature `test-keystore`; `p2pass-desktop` must never enable it.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn duplicate_author_seq_is_dropped() { assert!(s.insert_record(&tx, &r).unwrap()); assert!(!s.insert_record(&tx, &r).unwrap()); }
#[test] fn contiguous_mark_with_gaps() { /* insert seq 1,2,4 → 2; insert 3 → 4 */ }
#[test] fn contiguous_mark_counts_quarantine() { /* 1 in records, 2 in quarantine, 3 in records → 3 */ }
#[test] fn records_from_includes_quarantined() { /* same setup: records_from(author, 1) yields seq 1, 2, 3 */ }
#[test] fn seq_is_per_vault() { /* same author, vault A seq 1..3, vault B seq 1 → both marks contiguous */ }
#[test] fn clock_persists() {}
#[test] fn memory_keystore_roundtrip_and_delete() {}
#[cfg(target_os = "macos")] #[test] #[ignore = "touches the login keychain"]
fn keychain_roundtrip() { /* service "dk.fremvaerk.p2pass.test", put/get/delete */ }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core store keystore`; then `cargo test -p p2pass-core keychain_roundtrip -- --ignored` on a Mac (Expected: PASS; macOS may ask for keychain access once).
- [ ] **Step 5: Commit** `git commit -m "feat(core): SQLite record store and key store"`

### Task 10: Header rework — `vault_key_gen`, `base`, `record_hash`, forked authors (added 2026-11-01)

The spec amendment of 2026-11-01 (any-sync review; §4.4, §4.5, §5; ADR 0004, 0012, 0021) changes code that Tasks 2, 7 and 9 already committed. This task reworks it before anything builds on it. The record format stays `format = 1` (nothing has shipped), and the store schema stays migration 1 (no database exists yet).

**Files:**
- Modify: `crates/core/src/record.rs`, `crates/core/src/store/schema.sql`, `crates/core/src/store/mod.rs`, `crates/core/src/store/tests.rs`, `crates/core/src/keystore.rs` (doc comment only), `crates/core/src/testutil.rs`, `crates/core/src/lib.rs`, `crates/core/Cargo.toml` (`blake3 = "1"`)
- Modify: `crates/core/tests/vectors/gen_vectors.py`, then regenerate `crates/core/tests/vectors/v1.json`

**Interfaces:**
- Consumes: Task 3 `codec::int_map`; Task 7 `RecordHeader`, `seal_raw`, `Record::{to_wire, from_wire, verify_sig, open, version, wire_len}`, `map_values`, `as_bytes`, `as_u64`; Task 9 `Store::{insert_record, insert_quarantine, records_from, records_for_entry}`.
- Produces:
  - `RecordHeader` gains `pub vault_key_gen: u32` and `pub base: Option<(PeerId, u64)>`. Canonical header keys (SQ26): `8: vault_key_gen` (uint), `9: base` (CBOR `null`, or the array `[author bstr(32), seq uint]`). Keys 1–7 unchanged. `from_wire` requires exactly keys 1–9 (strict, as now); `vault_key_gen` must fit u32.
  - `pub struct HeaderFields { pub vault_id: VaultId, pub entry_id: EntryId, pub seq: u64, pub hlc: Hlc, pub vault_key_gen: u32, pub base: Option<(PeerId, u64)> }`
  - `pub fn seal(h: HeaderFields, entry: &Entry, vk: &VaultKey, id: &DeviceIdentity) -> Result<Record>` (replaces the 7-argument form; author = `id.peer_id()`, `format = 1`, random nonce).
  - `impl Record { pub fn record_hash(&self) -> [u8; 32] }` = BLAKE3 of `to_wire()`.
  - `schema.sql`: `records` and `quarantine` gain `record_hash BLOB NOT NULL`, `vault_key_gen INTEGER NOT NULL`, `base_author BLOB`, `base_seq INTEGER`; `UNIQUE (vault_id, author, seq)` stays (SQ22). `peers` gains `forked_at_seq INTEGER` (NULL = not forked; SQ30). New table `dismissed_lost(vault_id BLOB, entry_id BLOB, author BLOB, seq INTEGER, PRIMARY KEY (vault_id, entry_id, author, seq))` for Task 14.
  - `pub enum InsertOutcome { Inserted, Duplicate, Conflict { existing_hash: [u8; 32] } }`; `Store::insert_record(tx, &Record) -> Result<InsertOutcome>` and `Store::insert_quarantine(tx, &Record, reason: &str) -> Result<InsertOutcome>` (both look in `records` and `quarantine`).
  - `Store::mark_forked(tx: &Transaction, vault: VaultId, author: PeerId, seq: u64) -> Result<()>` (upsert into `peers`, keeps the lowest `seq`); `Store::forked_authors(&self, vault: VaultId) -> Result<BTreeMap<PeerId, u64>>`.
  - `Error::Forked { author: PeerId, seq: u64 }` (new variant; index "Core API").
  - `keystore.rs` doc comment (SQ33, Open decision 2): the `Keychain` variant uses generic passwords in the file-based login keychain, which has no accessibility classes and is copied by Migration Assistant and restored by Time Machine (the migratable default); `kSecAttrAccessibleAfterFirstUnlock` / `ThisDeviceOnly` exist only in the data-protection keychain. No behaviour change.

- [ ] **Step 1: Extend and re-run the independent vector generator.** In `gen_vectors.py`, add header keys `8: 0` and `9: [inviter_id, 7]` to `record_header_cbor`, add a second header `record_header_cbor_no_base` with `9: None`, and recompute `record_ciphertext` / `record_sig` over the new header. Run `/tmp/p2pass-vectors-venv/bin/python crates/core/tests/vectors/gen_vectors.py > crates/core/tests/vectors/v1.json` (create the venv as in `README.md` if it is gone). **Never edit `v1.json` by hand to match the Rust code**: the vectors are only worth something because a second implementation made them. Expected: `git diff v1.json` changes only the header/record values, the new key, and `sealed_box.ciphertext`.
- [ ] **Step 2: Write the failing tests**:

```rust
// record.rs
#[test] fn record_matches_vector() { /* as before, with base = Some((inviter_id, 7)), vault_key_gen = 0 */ }
#[test] fn header_without_base_matches_vector() { /* canonical() == v["record_header_cbor_no_base"] */ }
#[test] fn tamper_vault_key_gen_or_base_breaks_sig_and_aead() {
    let mut r = sample_record(); r.header.vault_key_gen = 1;
    assert!(matches!(r.verify_sig(), Err(Error::InvalidSignature))); assert!(matches!(r.open(&vk), Err(Error::Crypto)));
    let mut r = sample_record(); r.header.base = None; /* same two asserts */
}
#[test] fn from_wire_requires_keys_8_and_9() { /* header with keys 1–7 only → Err(Schema); base with 3 elements → Err(Schema) */ }
#[test] fn record_hash_is_blake3_of_wire() { assert_eq!(r.record_hash(), *blake3::hash(&r.to_wire()).as_bytes()); }
// store/tests.rs
#[test] fn insert_outcomes() {
    // same record twice → Inserted, Duplicate; other bytes with the same (vault, author, seq) → Conflict{existing_hash}
    // the conflicting record is not stored
}
#[test] fn conflict_detected_against_quarantine_too() {}
#[test] fn mark_forked_keeps_lowest_seq() { /* mark 5 then 3 → forked_authors == {author: 3} */ }
#[test] fn header_columns_stored() { /* vault_key_gen, base_author, base_seq round-trip through records_for_entry */ }
```

Update the existing record and store tests to the new `seal(HeaderFields { .. }, ..)` and `InsertOutcome`; keep every existing assertion.

- [ ] **Step 3: Run** `cargo test -p p2pass-core record store` — Expected: FAIL (new fields and types missing).
- [ ] **Step 4: Implement** the interfaces above.
- [ ] **Step 5: Run** `scripts/check.sh` — Expected: PASS, including the regenerated vector tests.
- [ ] **Step 6: Commit** `git commit -m "feat(core): record header vault_key_gen and base, record_hash fork store"`

### Task 11: LWW current state

**Files:**
- Create: `crates/core/src/lww.rs`

**Interfaces:**
- Produces: `pub fn current<'a>(records: &'a [Record], usable: impl Fn(&Record) -> bool) -> Option<&'a Record>` — highest `version()` among usable records (§4.4 "Current state"); `pub fn merge_heads(a: &HeadMap, b: &HeadMap) -> HeadMap` where `HeadMap = BTreeMap<(VaultId, EntryId), (u64, u32, PeerId)>`, used only to state the merge properties.
- Produces (§4.4 amended 2026-11-01, ADR 0004 amendment), headers only, no decryption:
  - `pub fn parallel_edits(records: &[Record]) -> Vec<Vec<(PeerId, u64)>>` — groups of ≥ 2 records of one entry with the same `base`.
  - `pub enum LostVersions { None, Incomplete, Lost(Vec<(PeerId, u64)>) }`
  - `pub fn lost_versions(records: &[Record], usable: impl Fn(&Record) -> bool) -> LostVersions` — walks the `base` chain from the current record; a usable record that is neither current nor on that chain is lost; `Incomplete` if the chain names a record that is not in `records` (no warning until backfill completes).

- [ ] **Step 1: Write the failing tests**:

```rust
proptest! {
  #[test] fn merge_commutative(a in heads(), b in heads()) { prop_assert_eq!(merge_heads(&a,&b), merge_heads(&b,&a)); }
  #[test] fn merge_associative(a in heads(), b in heads(), c in heads()) { /* (a∪b)∪c == a∪(b∪c) */ }
  #[test] fn merge_idempotent(a in heads()) { prop_assert_eq!(merge_heads(&a,&a), a); }
  #[test] fn any_delivery_order_same_current(recs in records_for_one_entry(), order in shuffles()) { /* store in any order → same current */ }
}
#[test] fn tombstone_wins_unless_concurrent_higher_edit() {
    // delete at (100,0,A); edit at (90,0,B) → deleted. Edit at (101,0,B) → live (undelete, §4.4).
}
#[test] fn unusable_highest_falls_back_to_next() {}
#[test] fn same_base_is_parallel_edit() { /* v1 base v0, v2 base v0 → one group [v1, v2] */ }
#[test] fn lost_version_found_off_the_chain() {
    // A: v1 (base v0). B: v2 (base v0), v3 (base v2). LWW current = v3; base chain v3→v2→v0; v1 is Lost
    assert_eq!(lost_versions(&recs, |_| true), LostVersions::Lost(vec![v1_id]));
}
#[test] fn linear_history_has_no_lost_version() {}
#[test] fn missing_base_record_is_incomplete() {}
#[test] fn unusable_record_is_never_reported_lost() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core lww`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): per-entry LWW selection with property tests"`

### Task 12: Core — open, setup, unlock, lock

**Files:**
- Create: `crates/core/src/core.rs`, `crates/core/src/index.rs`, `crates/core/src/failpoint.rs`
- Modify: `crates/core/src/testutil.rs` (created in Task 7)

**Interfaces:**
- Consumes: Tasks 4, 6, 9, 10.
- Produces: `Core::open`, `peer_id`, `lock_state`, `setup`, `unlock`, `lock`, `events` (index "Core API"); `CoreConfig`, `LockState`, `CoreEvent::{Locked, Unlocked}`.
- `Core::open` creates and stores the `DeviceIdentity` in the KeyStore when missing (before setup, so the transport can bind; §7 lists key creation after the password, and the order has no security effect). It then runs the biometric generation check: a `biometric-local-key` item whose stored generation ≠ `devices.key_generation` is deleted (§7). The item payload is canonical CBOR `{ "generation": u64, "boot_session": u64, "local_key": bstr }` (1D adds the boot check).
- `pub fn transport_secret_key(&self) -> Zeroizing<[u8;32]>` — the Ed25519 seed for a `Transport` implementation only (§3.1 Identity: one key for transport and records). Not used by UI code.
- Lock model: `Inner { state: RwLock<Option<Unlocked>>, epoch: AtomicU64, lock_tx: tokio::sync::watch::Sender<u64> }`. `Unlocked { local_key, vault_keys: HashMap<VaultId, VaultKey>, index: Index }`, all `ZeroizeOnDrop`. `lock()` takes the write lock, drops `Unlocked` (zeroizes), bumps `epoch`, sends on `lock_tx`, broadcasts `CoreEvent::Locked`. `pub(crate) fn with_unlocked<R>(&self, f: impl FnOnce(&Unlocked) -> Result<R>) -> Result<R>` reads `epoch` before and after `f`; if it changed it drops the result and returns `Locked`. Async secret-returning calls `select!` on `lock_rx.changed()` → `Locked` (§7 (b)).
- `index.rs`: `pub struct Index { rows: Vec<IndexRow> }` (plain vector, chosen over in-memory FTS: phase-1 vaults are small; Task 19 measures 10,000 entries), `IndexRow { vault, entry_id, kind, title, username, urls, rp_id, folder, field_names, deleted, version }` with `Zeroizing` strings. Row blob on disk = `aead_seal(local_key, nonce, canonical(row), AAD = "p2pass/index/v1" || vault_id || entry_id)` stored as `nonce || ct`.
- `failpoint.rs`: `#[cfg(any(test, feature = "testutil"))] pub fn arm(name: &'static str)`; `pub(crate) fn hit(name: &str) -> Result<()>` returns `Err(Error::Storage("failpoint"))` once when armed, no-op otherwise and in release builds.

- [ ] **Step 1: Write the failing tests** (`core.rs`, using `testutil::core_in(tempdir)` = `KdfParams::TEST`, `KeyStore::Memory`, `Clock::Manual`):

```rust
#[test] fn fresh_core_needs_setup() { assert_eq!(c.lock_state(), LockState::NeedsSetup); }
#[test] fn setup_then_unlocked_then_reopen_locked() { /* setup → Unlocked; drop; reopen → Locked; unlock → Unlocked */ }
#[test] fn setup_twice_is_error() { assert!(matches!(c.setup("x"), Err(Error::AlreadySetUp))); }
#[test] fn wrong_password_with_zero_vaults() {
    c.setup("right").unwrap(); c.lock();
    for _ in 0..5 { assert!(matches!(c.unlock("wrong"), Err(Error::WrongPassword))); }
    assert_eq!(c.lock_state(), LockState::Locked);
    c.unlock("right").unwrap();
}
#[test] fn kdf_params_stored_next_to_salt() { /* devices row has 16-byte salt and TEST params */ }
#[test] fn peer_id_stable_across_reopen() {}
#[test] fn lock_broadcasts_and_zeroizes() {
    let mut ev = c.events(); c.lock();
    assert!(matches!(ev.try_recv().unwrap(), CoreEvent::Locked));
    assert!(matches!(c.search("a"), Err(Error::Locked)));
}
#[test] fn lock_fails_in_flight_secret_call() {
    // thread A: c.with_unlocked(|u| { barrier.wait(); barrier2.wait(); Ok(u.index.len()) })
    // thread B: after barrier → c.lock() → barrier2
    assert!(matches!(a.join().unwrap(), Err(Error::Locked)));
}
#[tokio::test] async fn lock_cancels_waiting_async_call() { /* c.wait_for_test() pending; lock → Err(Locked) */ }
#[test] fn stale_biometric_generation_deleted_on_open() {
    // put biometric item with generation 7 while devices.key_generation = 0; reopen → item gone
}
```

- [ ] **Step 2: Run** `cargo test -p p2pass-core core::` — Expected: FAIL.
- [ ] **Step 3: Implement** `Core` per the interfaces. `setup` writes salt (16 random bytes), `KdfParams`, `password_check`, `key_generation = 0`, `index_generation = 0`, and broadcasts `Unlocked`. `unlock` = Argon2id → `verify_password_check` → unwrap all `wrapped_keys` of the current generation → decrypt index rows → `ingest::process_on_unlock` (Task 16; a stub that does nothing until then).
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "feat(core): open, setup, unlock and lock with zeroization"`

### Task 13: Vaults — create, list, rename, members, relay setting

**Files:**
- Create: `crates/core/src/vault.rs`, `crates/core/src/settings.rs`

**Interfaces:**
- Consumes: Tasks 7, 8, 9, 10, 12.
- Produces: `VaultApi::{list, create, rename, members, quarantine_count, allow_relay, set_allow_relay}`, `SettingsApi::{auto_lock_minutes, set_auto_lock_minutes}` (index). Also `pub(crate) fn write_entry_record(&self, tx, vault, &Entry) -> Result<Record>` (stamp HLC, persist clock, `next_seq`, seal, size check, insert, update the index row) — the one write path used by Tasks 13–15.
- `create(name)` (§6 Create), in one transaction: random `vault_id`, `vault_key`; `topic_key = crypto::topic_key(vk)`; `Store::insert_vault(tx, vault_id, self)` (pins the genesis author, ruling during Task 8); genesis `MemberRecord { member = added_by = self, role: Full }`; `VaultMeta { name, created_by: self, created_at: now }` record with `entry_id = EntryId::VAULT_META`, `vault_key_gen = 0`, `base = None` (or the current VaultMeta record on rename); `wrapped_keys` row. After commit: `keystore.put("topic-key/<hex>", topic_key)`; broadcast `VaultsChanged`. (Joining the topic is `Node`'s job, 1B.)
- `list` fills `VaultSummary.forked` from `Store::forked_authors(vault)` (empty until Task 16 can mark one).
- `members` returns `members::valid_members(vault, &genesis, &records)` (genesis from `Store::vault_genesis`) with `name` from `peers.name` (SQ4) and `is_self`.
- `write_entry_record` sets `base` = `(author, seq)` of the entry's current record (`None` for a new entry) and `vault_key_gen = 0`; it calls the Task 10 `seal(HeaderFields { .. }, ..)` and `Store::insert_record(tx, &r)`.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn create_vault_lists_with_name() { let v = c.vault().create("Personal").unwrap(); assert_eq!(names(c.vault().list()), ["Personal"]); }
#[test] fn create_requires_unlocked() { c.lock(); assert!(matches!(c.vault().create("x"), Err(Error::Locked))); }
#[test] fn genesis_member_is_self_only() { assert_eq!(c.vault().members(v).unwrap().len(), 1); }
#[test] fn topic_key_stored_in_keystore() { /* keystore.get("topic-key/<hex>") is Some(32 bytes) */ }
#[test] fn rename_writes_new_vault_meta_record() { /* two VaultMeta records; list shows new name */ }
#[test] fn vault_name_limit() { assert!(c.vault().create(&"a".repeat(513)).is_err()); }
#[test] fn relay_toggle_default_off_and_persists() {}
#[test] fn auto_lock_default_15() { assert_eq!(c.settings().auto_lock_minutes().unwrap(), 15); }
#[test] fn vault_list_survives_lock_unlock() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core vault settings`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): vault genesis, list, rename and settings"`

### Task 14: Entries — CRUD, size, search

**Files:**
- Create: `crates/core/src/entry.rs`

**Interfaces:**
- Consumes: Task 13 `write_entry_record`.
- Produces: `EntryApi::{list, get, measure, save, delete}` and `Core::search` (index).
- `save` sets `updated_at = now` (and `created_at` when the entry is new), runs `schema::validate`, refuses `Kind::VaultMeta` (only `VaultApi` writes it), builds the full record and refuses above 65,536 bytes with `TooLarge`. `measure` builds the same record without storing it and returns `wire_len`. `delete` writes a tombstone: the current entry with `deleted = true`. `get` decrypts the current record (not the index) and returns `NotFound` for a tombstone.
- `search(query)`: case-insensitive substring over title, username, urls, rp_id and `Secret` field names in all vaults' index rows; never over values (ADR 0023).
- Lost-version warning (§4.4, §8, SQ27): `EntrySummary.lost_version: bool` is true when `lww::lost_versions` returns `Lost(ids)` and `ids` is not a subset of the entry's dismissed set. `pub fn dismiss_lost_versions(&self, vault: VaultId, entry: EntryId) -> Result<()>` stores the current lost ids in the device-local table `dismissed_lost(vault_id, entry_id, author, seq)` (created in Task 10). `save` of that entry also dismisses the lost ids it saw. A new lost record shows the warning again.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn crud_every_kind() {
    for body in samples_of_every_user_kind() {          // Folder, Login, SshKey, Card, Identity, Passkey, Secret
        let id = c.entry().save(v, &Entry::new(body.clone())).unwrap();
        assert_eq!(c.entry().get(v, id).unwrap().body, body);
        let mut e = c.entry().get(v, id).unwrap(); set_title(&mut e, "edited"); c.entry().save(v, &e).unwrap();
        assert_eq!(c.entry().get(v, id).unwrap().body.title(), "edited");
        c.entry().delete(v, id).unwrap();
        assert!(matches!(c.entry().get(v, id), Err(Error::NotFound)));
    }
}
#[test] fn secret_text_and_bytes_roundtrip() { /* multiline Text + 20 KiB Bytes, byte-identical */ }
#[test] fn save_over_limit_keeps_previous_version() {
    let id = c.entry().save(v, &secret_with_bytes(1_000)).unwrap();
    let mut e = c.entry().get(v, id).unwrap(); grow_to_wire_size(&mut e, 65_537);
    assert!(matches!(c.entry().save(v, &e), Err(Error::TooLarge { size: 65_537, limit: 65_536 })));
    assert_eq!(bytes_len(&c.entry().get(v, id).unwrap()), 1_000);
}
#[test] fn measure_equals_stored_wire_len() {}
#[test] fn save_vault_meta_refused() {}
#[test] fn search_matches_titles_and_field_names_not_values() {
    // Secret "aws-prod" with field "access_key_id" = "AKIAXXXX"
    assert_eq!(hits(c.search("access_key")), ["aws-prod"]);
    assert!(hits(c.search("AKIAXXXX")).is_empty());
}
#[test] fn search_spans_vaults_and_folders() {}
#[test] fn index_blob_on_disk_has_no_plaintext() {
    // save Login titled "CANARY-7f3a"; read the SQLite file bytes; assert no "CANARY-7f3a"
}
#[test] fn save_sets_base_to_current_record() { /* first save base None; second save base == (self, seq of first) */ }
#[test] fn parallel_edit_shows_lost_version_until_save_or_dismiss() {
    // second member writes v2 on the same base as local v1' (testutil::foreign_record with base) →
    // lost_version true; dismiss → false; another foreign record on that base → true again; save → false
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core entry`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): entry CRUD, record size check and search"`

### Task 15: Folders and move to vault

**Files:**
- Modify: `crates/core/src/entry.rs`

**Interfaces:**
- Produces: `EntryApi::{folders, move_to_vault}`; `list(vault, FolderFilter)` with resolution: an entry is in folder F only if `F` is a non-deleted `Folder` in the same vault; otherwise it shows under `NoFolder` (§4.3). Deleting a folder writes one tombstone and rewrites no entries. Saving an entry with `folder = None` clears a dangling id.
- `move_to_vault(from, id, to)`: one SQLite transaction writes a new entry in `to` (fresh `EntryId::random()`, all fields kept incl. Passkey `credential_id` and key, `folder = None`, `base = None`) and a tombstone of `id` in `from` (`base` = the source's current record); `failpoint::hit("move_between_writes")` sits between the two inserts. Peers see the records only after commit (1B pushes after commit).

- [ ] **Step 1: Write the failing tests** (§12 folder and move items):

```rust
#[test] fn deleting_folder_keeps_items_under_no_folder() {}
#[test] fn item_before_its_folder_shows_no_folder_then_folder() {
    // write item with folder = F (F not yet present) → NoFolder; then save Folder F → in F
}
#[test] fn folder_id_from_other_vault_not_resolved() {}
#[test] fn folder_id_pointing_to_login_not_resolved() {}
#[test] fn same_name_folders_both_exist() {}
#[test] fn save_with_no_folder_clears_dangling() {}
#[test] fn move_to_vault_new_entry_id_and_tombstone() {
    let new = c.entry().move_to_vault(a, id, b).unwrap();
    assert_ne!(new, id); assert!(matches!(c.entry().get(a, id), Err(Error::NotFound)));
    assert_eq!(c.entry().get(b, new).unwrap().folder, None);
}
#[test] fn move_to_vault_crash_between_writes_exposes_neither() {
    failpoint::arm("move_between_writes");
    assert!(c.entry().move_to_vault(a, id, b).is_err());
    assert!(c.entry().get(a, id).is_ok()); assert_eq!(c.entry().list(b, FolderFilter::All).unwrap().len(), 0);
}
#[test] fn passkey_move_keeps_credential_id_and_key() {}
```

(The two concurrent cases of §12 — concurrent folder delete + item move, and a higher-stamped source edit after a move — need a second author and are in Task 16.)

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core folder move_to_vault`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): one-level folders and move to vault (ADR 0022)"`

### Task 16: Ingest, quarantine, unlock processing, index generations

**Files:**
- Create: `crates/core/src/ingest.rs`
- Modify: `crates/core/src/core.rs` (call `process_on_unlock`), `crates/core/src/testutil.rs`

**Interfaces:**
- Produces (used by 1B sync):
  - `pub(crate) fn ingest_members(&self, vault: VaultId, recs: Vec<MemberRecord>) -> Result<usize>` — stores records, re-validates the chain (order-independent), returns the number of newly valid members.
  - `pub(crate) fn ingest_records(&self, vault: VaultId, recs: Vec<Record>, checkpoint: bool) -> Result<IngestReport>` — per record: size ≤ limit, author not forked in this vault (`Error::Forked { author, seq }` otherwise), `verify_sig`, author is a valid member now (`UnknownAuthor` otherwise; members via `valid_members(vault, &genesis, ..)`), `hlc.observe(h, now)` (returns `ClockTooFarAhead`) + persist, `Store::insert_record(tx, &r)`: `Inserted` → stored, `Duplicate` (same `record_hash`) → dropped silently, `Conflict` (same `(vault_id, author, seq)`, different hash) → `Store::mark_forked(tx, vault, author, seq)`, emit `CoreEvent::ForkDetected { vault, author }`, and abort the batch with `Error::Forked { author, seq }` (1B sends a `Forked` frame and closes). Any error aborts the batch with that error (the session closes, §5). When unlocked, the touched entries are processed at once (below); when locked, only stored (ADR 0009).
  - `pub struct IngestReport { pub stored: usize, pub duplicates: usize }`
  - `pub(crate) fn process_on_unlock(&self) -> Result<()>` — for every entry whose highest record version is above its index row's version: open records from the highest down; a record whose `vault_key_gen` names a vault-key generation this device does not hold moves to `quarantine` with reason `QuarantineReason::UnknownVaultKey`; a record that fails decrypt or schema moves there with `QuarantineReason::DecryptOrParse`; the first usable one becomes the index row. Broadcasts `QuarantineChanged`.
  - `pub enum QuarantineReason { DecryptOrParse, UnknownVaultKey }` stored as those exact strings in `quarantine.reason` (SQ35; never an error text).
  - `pub(crate) fn rebuild_index(&self) -> Result<()>` — writes all rows tagged `index_generation + 1`, then flips `devices.index_generation` and deletes old rows in one transaction; `failpoint::hit("rebuild_before_flip")` before the flip.
  - `testutil::second_member(core, vault) -> DeviceIdentity` — makes a second identity a valid member (member record signed by `core`'s identity) and returns it; `testutil::foreign_record(id, vault, entry, hlc, seq, &vk) -> Record`; `testutil::vault_key(core, vault) -> VaultKey` (test-only reach-in).

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn unknown_author_rejected() {}
#[test] fn bad_signature_rejected() {}
#[test] fn too_far_ahead_rejected() { /* now + 3_600_001 */ }
#[test] fn ingest_while_locked_then_visible_after_unlock() {}
#[test] fn quarantine_fallback_to_next_usable() {
    // valid record v1; then a member-signed record v2 whose plaintext breaks schema (duplicate field names)
    // after unlock: get() == v1, quarantine_count == 1, QuarantineChanged event
}
#[test] fn quarantine_record_encrypted_under_wrong_key() {}
#[test] fn concurrent_folder_delete_and_item_move_converge_to_no_folder() {}
#[test] fn higher_stamped_source_edit_after_move_leaves_live_copy() {}
#[test] fn interrupted_index_rebuild_is_redone() {
    failpoint::arm("rebuild_before_flip"); assert!(c.rebuild_index_for_test().is_err());
    c.lock(); c.unlock(PW).unwrap();
    assert_eq!(all_titles(&c), expected);              // old generation still consistent
    c.rebuild_index_for_test().unwrap(); assert_eq!(all_titles(&c), expected);
}
#[test] fn hlc_observes_ingested_stamp() { /* ingest (now+10_000, 3) → next local stamp > it */ }
#[test] fn identical_bytes_same_seq_is_silent_duplicate() {}
#[test] fn different_bytes_same_seq_marks_author_forked() {
    // second member signs two different records with seq 1 → first stored; second → Err(Forked{author, seq: 1}),
    // ForkDetected event, Store::forked_authors(vault) == {author: 1}; a later seq-2 record from author → Err(Forked)
}
#[test] fn unknown_vault_key_gen_quarantined_with_own_reason() { /* record with vault_key_gen = 1 → reason "UnknownVaultKey" */ }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core ingest`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): record ingest, quarantine and index generations"`

### Task 17: Master-password change

**Files:**
- Create: `crates/core/src/password.rs`

**Interfaces:**
- Produces: `Core::change_password(old, new)` (§7): (1) derive the new local key with a new salt; (2) in one transaction write `wrapped_keys` and `entry_index` rows tagged `key_generation + 1`, a new `password_check`, the new salt and params, delete the old rows, set `devices.key_generation`; `failpoint::hit("pw_before_commit")` inside, `failpoint::hit("pw_after_commit")` after; (3) `keystore.delete("biometric-local-key")`; (4) nothing in core — the UI offers re-enrolment. Requires `Unlocked` and a correct `old`.

- [ ] **Step 1: Write the failing tests** (crash = failpoint error, then drop `Core` and reopen from the same files and `MemoryKeyStore`):

```rust
#[test] fn change_password_happy_path() { /* new works, old fails, entries intact */ }
#[test] fn crash_before_commit_keeps_old_generation() {
    failpoint::arm("pw_before_commit"); assert!(c.change_password(OLD, NEW).is_err());
    let c = reopen(); assert!(c.unlock(OLD).is_ok()); assert!(matches!(c.unlock(NEW), Err(Error::WrongPassword)));
}
#[test] fn crash_after_commit_stale_biometric_cache_rejected() {
    put_biometric_item(&ks, generation = 0);
    failpoint::arm("pw_after_commit"); let _ = c.change_password(OLD, NEW);
    let c = reopen(); assert!(ks.get("biometric-local-key").unwrap().is_none()); assert!(c.unlock(NEW).is_ok());
}
#[test] fn biometric_item_deleted_on_success() {}
#[test] fn wrong_old_password_changes_nothing() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core password`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): master-password change as a generation switch"`

### Task 18: Password generator and TOTP

**Files:**
- Create: `crates/core/src/generator.rs`, `crates/core/src/totp.rs`, `crates/core/assets/eff_large_wordlist.txt`, `crates/core/assets/EFF-WORDLIST-LICENSE`

**Interfaces:**
- Produces: `generator::{Mode, generate}`, `totp::code` (index). Generator uses `OsRng` with rejection sampling (no modulo bias), guarantees at least one character from each selected charset, refuses `length < 4` or `> 128`, `words < 3` or `> 20`, and no charset selected (`Error::Schema`). Symbols: `!"#$%&'()*+,-./:;<=>?@[\]^_{|}~`. Word list: EFF large list (7,776 words), `include_str!` (SQ14). TOTP: RFC 6238 SHA-1, 6 digits, 30 s; accepts a bare base32 secret (spaces and lowercase allowed) or an `otpauth://totp/...?secret=...&digits=&period=&algorithm=` URI (SHA1/SHA256/SHA512, 6 or 8 digits).

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn rfc6238_sha1_vectors() {
    // secret ASCII "12345678901234567890" = base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, 8 digits
    for (t, want) in [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")] {
        assert_eq!(totp::code("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8", t).unwrap().0, want);
    }
}
#[test] fn totp_seconds_left() { assert_eq!(totp::code(S, 59).unwrap().1, 1); }
#[test] fn generator_length_and_charsets() { /* 1000 runs: len exact, every selected set present, no others */ }
#[test] fn generator_rejects_no_charset_and_bad_length() {}
#[test] fn passphrase_words_from_list() { /* 6 words, separator "-", each in the list */ }
#[test] fn wordlist_has_7776_unique_words() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core generator totp`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): password generator and TOTP"`

### Task 19: Phase-1A acceptance — single-device vault end to end

**Files:**
- Create: `crates/core/tests/local_vault.rs`

**Interfaces:**
- Consumes: the public API only (no `testutil` reach-ins except `KeyStore::Memory`).

- [ ] **Step 1: Write the test** `single_device_vault_end_to_end`: setup → create "Personal" and "Work" → one entry of every user kind incl. a `Secret` with a multiline text field and a 20 KiB bytes field, a folder "Dev" with two entries → lock → `search` is `Locked` → reopen the `Core` from disk → unlock → every entry equal to what was saved → folder view correct → change password → unlock with new password → move one entry to "Work" → delete folder "Dev" → its entries under `NoFolder`.
- [ ] **Step 2: Write** `#[test] #[ignore = "timing"] fn search_10k_entries_under_50ms()` — 10,000 Logins, `search("acct-9999")` in release mode; prints the time. This records the §4.5 index decision (plain vector).
- [ ] **Step 3: Run** `scripts/check.sh` and `cargo test --release -p p2pass-core search_10k -- --ignored --nocapture` — Expected: all PASS; the timing line is below 50 ms on an M-series Mac. If it is not, note the number in the commit message and keep the vector (the decision can change later without a format change).
- [ ] **Step 4: Commit** `git commit -m "test(core): phase 1a single-device acceptance"`

---

## Self-review notes (for the executor)

- §12 core items covered here: KATs (Tasks 2–4, 7, regenerated in 10), signing (7), membership chain (8), HLC (6), header rework + fork store (10), LWW properties + parallel edits (11), folders (15, 16), move to vault (15, 16), quarantine incl. `UnknownVaultKey` (16), fork detection (16), lock zeroization + in-flight cancel (12), password-change crash points (17), index generations (16), `Secret` schema (5), record limit 65,536 / 65,537 (7). The sync items and "two 40 KiB records in one `Records` frame" are in 1B.
- Renumbered 2026-11-01: the old Tasks 10–18 are now Tasks 11–19; Task 10 is new (any-sync review). Tasks 1–9 were already executed when the amendment came.
- §4.5 `clients` table: phase 2.
