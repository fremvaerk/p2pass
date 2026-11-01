# Phase 1B — Core: Sync and Pairing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the `Transport` / `Stream` traits, a deterministic in-memory transport, the sync protocol (§5), the `Node` scheduler with relay pause / opt-in, and vault invite / join / leave (§6) to `crates/core`, so two in-process cores pair with SAS and converge.

**Architecture:** `Node<T: Transport>` wraps a `Core` and an `Arc<T>`. It runs an accept loop and a scheduler on the caller's tokio runtime. Each vault session is one `Stream` with length-prefixed canonical CBOR frames. Pairing runs on the same ALPN; the first frame decides between sync and join (SQ6). All logic is written against the traits; `MemTransport` simulates paths, partitions and cut streams.

**Tech Stack:** as 1A, plus tokio (`rt`, `macros`, `time`, `io-util`, `sync`; dev: `test-util`), futures, data-encoding (base32).

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §3.1, §5, §6, §12; ADR 0002, 0003, 0007, 0008, 0009, 0012, 0021. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md` (sections "`Transport` / `Stream`", "`Node` and invites"). Pre-flight against the 1A code (main e112d32): this plan already contains its rulings; the task briefs use this file only.

## Global Constraints

- Rust 1.99.1; `license = "GPL-3.0-or-later"`; conventional commits without AI co-author lines.
- "`core` has no UI or iroh dependency. It is unit-testable with an in-memory `Transport`." (§3)
- No abstraction beyond `Transport` and the entry-type enum (§3). `MemTransport` is behind feature `mem-transport` (and `cfg(test)`), never in a release build of the desktop.
- Frame: u32 little-endian length prefix, ≤ 262,144 bytes (256 KiB) per frame, deterministic CBOR (§5). Record ≤ 65,536 bytes (§4.4).
- Message types: `Hello`, `Members`, `VersionVector`, `Records{items, checkpoint: bool}`, `Done`, `Forked{author, seq}` (§5, amended 2026-11-01) + `JoinRequest`, `JoinAccepted`, `JoinRejected`, `JoinAck` (§6).
- §5 amendments (2026-11-01, any-sync review): a forked author is left out of the `Done` comparison; own-author rule after a restore; `VersionVector` re-sent after 5 minutes without traffic; the checkpoint is optional for the sender and the receiver must converge by backfill alone.
- Any malformed frame, oversize frame, invalid signature, or unknown author closes the stream and counts as a failed session (§5).
- Backoff per peer: 1 s → 5 min, jittered, reset on success, stored in `peers` (§5).
- Invite: single use, burned on any failure, 10 min by a local timer, confirm dialog timeout 2 min, every network await ≤ 30 s (§6, SQ19).
- SAS: 6 digits = `HKDF(salt = inviter_id || joiner_id, ikm = secret || ekm, info = "p2pass/sas/v1")` first 8 bytes BE `mod 10^6`; `ekm` = 32 bytes of `export_keying_material("p2pass/sas/v1", vault_id)` (§6, SQ10).
- Cargo (Task 1): `tokio` gains feature `io-util`; add `futures = "0.3"`; add `[dev-dependencies] tokio = { version = "1.54.1", features = ["test-util", "macros", "rt"] }` (paused-clock tests).
- Cargo (Task 6): add `data-encoding = "2"`; `BASE32_NOPAD` decodes upper case only, so `Invite::decode` upper-cases its input first.
- Cargo (Task 7): no new dependency for the constant-time proof compare (`hmac::Mac::verify_slice` in `crypto::verify_hmac256`).
- Features (Task 2): `mem-transport = []` and `testutil = ["mem-transport"]`; `mem.rs` uses no `tokio` `test-util` API (the feature build has no dev-dependencies).
- `scripts/check.sh` (Task 2): after the existing lines add `cargo clippy -p p2pass-core --all-targets --features mem-transport -- -D warnings` and `cargo test -p p2pass-core --features mem-transport`.
- Test target (Task 9): `[[test]] name = "two_cores"` with `required-features = ["mem-transport"]`; without it `cargo test --workspace` cannot build `tests/two_cores.rs`.
- Byte encoding: serde encodes a plain `[u8; N]` as a CBOR array. Byte fields use `serde_bytes::ByteArray<32>` or `#[serde(with = "serde_bytes")]` (CBOR bstr).
- 1A `#[allow(dead_code)]` placeholders: the task that first uses the item removes the allow (`ingest_members`, `ingest_records` Task 4; `TopicKey::from_bytes` Task 5; `Core::lock_watch` Task 6; `DeviceIdentity::open_sealed` Task 7).
- `Core::store()` is a std `Mutex` guard: never hold it across an `.await`.
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass after every task; from Task 2 on, `scripts/check.sh` (with its feature lines) passes too.

## Review Focus

1. **A photographed QR used by a second device** — the first `JoinRequest` claims the invite; a second one gets `JoinRejected`, and the two sessions show different codes. Test: Task 7 `second_joiner_rejected_and_codes_differ`.
2. **Laptop lid closed in the middle of a first sync** — the joiner's checkpoint stops half-way; the next session completes by backfill with no duplicates and the same final state. Test: Task 4 `interrupted_checkpoint_then_backfill_converges`.
3. **A device that left the vault (or never joined) dials in** — a `Hello` for a topic the responder does not hold, or from a peer that is not a valid member, gets no member records and no records. Test: Task 5 `non_member_hello_gets_nothing`.
4. **Hole-punch lost during a session** — a `DirectOnly` session whose path becomes relayed stops at once, status becomes `Paused` naming that device, and turning on "Allow relayed sync" on both devices resumes it. Test: Task 5 `path_change_to_relay_pauses_then_opt_in_resumes`.
5. **Inviter locks or walks away during the confirm dialog** — after 2 minutes, or on lock, the joiner gets `JoinRejected`, the invite is burned, and `JoinConfirmClosed` closes the dialog. Test: Task 7 `confirm_timeout_and_lock_reject_and_burn`.
6. **Mac restored from an older Time Machine backup** — the peer holds more of my own records than I do; I backfill them first, my next `seq` moves above the peer's mark, and local writes to that vault are refused until the session ends. Test: Task 4 `own_author_rule_after_restore`.
7. **Same device identity running on two Macs** — the receiver sends `Forked`, closes the stream, shows the fork warning, and the vault is not stuck in "syncing" (forked author left out of `Done`). Test: Task 4 `forked_author_reported_and_excluded_from_done`.

---

## File Structure

```
crates/core/src/transport.rs        # traits, PeerId/Topic re-export, AddrHint, errors, io error mapping
crates/core/src/transport/mem.rs    # MemNetwork, MemTransport, MemStream (feature mem-transport)
crates/core/src/wire.rs             # Msg, frame read/write
crates/core/src/sync/mod.rs
crates/core/src/sync/session.rs     # one vault session over one Stream
crates/core/src/sync/manager.rs     # scheduler, backoff, status, accept dispatch
crates/core/src/node.rs             # Node<T>, InviteApi, InviteTicket, leave
crates/core/src/invite.rs           # Invite payload, inviter state machine
crates/core/src/join.rs             # join protocol, SAS, proof
crates/core/tests/two_cores.rs      # phase-1B acceptance
```

Existing files that 1B edits (each task lists its own): `lib.rs`, `core.rs`, `vault.rs`, `entry.rs` (only if a caller signature must change), `ingest.rs`, `password.rs`, `index.rs`, `crypto.rs`, `identity.rs`, `store/mod.rs`, `store/tests.rs`, `testutil.rs`, `Cargo.toml`, `scripts/check.sh`.

---

### Task 0: Store damaged-row tolerance (1A carry-forward)

Why first: the 1A notes name `Store::index_rows` "first item of plan 1B execution" (one damaged index row fails unlock), and sync makes `members` and `version_vector` load-bearing. The index is derived data: a skipped row is written again by `process_on_unlock` (the entry has records but no in-memory row). A skipped member is unknown until a peer sends it again (`Members` goes out in every session). Every count is reported, never silent.

**Files:**
- Modify: `crates/core/src/store/mod.rs`, `crates/core/src/store/tests.rs`
- Modify (callers): `crates/core/src/core.rs` (`unlock`, :422 and the `index_skipped` counter :438), `crates/core/src/password.rs` (`change_password_counting`, :89), `crates/core/src/ingest.rs` (`ingest_members` :166/:173, `ingest_records` :211), `crates/core/src/vault.rs` (`VaultApi::members`, :358)
- Modify (existing tests, add `.0`): `store/tests.rs` (`version_vector_has_one_mark_per_author`, the `members` assertions, `index_rows_by_generations`), `ingest.rs` (`index_rows(..)` at :893, :898, :1089), `password.rs` (:194, :486), `vault.rs` (`members`/`index_rows` at :485, :629, :660, :719, :768), `entry.rs` (:1250). Find all with `grep -rnE "index_rows|\.members\(|version_vector\(" crates/core/src`.

**Interfaces:**
- Produces (the second element is the number of skipped rows, as in `records_from`):

```rust
// store/mod.rs
pub fn index_rows(&self, key_generation: u64, index_generation: u64)
    -> Result<(Vec<(VaultId, EntryId, Vec<u8>)>, usize)>;   // skips a row whose vault_id or entry_id column has the wrong length
pub fn members(&self, vault: VaultId) -> Result<(Vec<MemberRecord>, usize)>;   // skips a wire that MemberRecord::from_wire rejects
pub fn version_vector(&self, vault: VaultId) -> Result<(BTreeMap<PeerId, u64>, usize)>;   // skips an author column that is not 32 bytes
```

- `contiguous_mark` reads no id column and stays as it is.
- Caller changes: `unlock` starts `index_skipped` at the skipped count (`let (rows, damaged) = store.index_rows(..)?;` then `let mut index_skipped = damaged;`), so `Unlocked.index_skipped` covers both kinds of damage. `change_password_counting` adds the count to the `skipped` it returns (the damaged row has the old generation tag and is deleted with the others). `ingest_members`, `ingest_records` and `VaultApi::members` use `store.members(vault)?.0` and ignore the count.
- Deferred, not in this task: a damaged member row keeps its `(vault, member, added_by)` slot, so `INSERT OR IGNORE` blocks a good copy (same class as the `record_hash` note in 1A). It is only counted.

- [ ] **Step 1: Write the failing tests** (in `store/tests.rs`, damage made with `s.conn.execute(..)` as in `records_from_skips_and_counts_undecodable_rows`; the first three also fail to compile until the signatures change):

```rust
#[test] fn index_rows_skips_and_counts_a_malformed_vault_id() {
    // put_index_row e1 "r1" and e2 "r2" at (0, 0), then
    // UPDATE entry_index SET vault_id = x'00' WHERE entry_id = ?e2
    let (rows, skipped) = s.index_rows(0, 0).unwrap();
    assert_eq!((rows, skipped), (vec![(v, e1, b"r1".to_vec())], 1));
}
#[test] fn index_rows_skips_and_counts_a_malformed_entry_id() {
    // UPDATE entry_index SET entry_id = x'00' WHERE blob = x'7232'   -- row "r2"
    assert_eq!(s.index_rows(0, 0).unwrap(), (vec![(v, e1, b"r1".to_vec())], 1));
}
#[test] fn members_skips_and_counts_an_undecodable_wire() {
    // members m_a (genesis) and m_b stored; UPDATE members SET wire = x'00' WHERE member = ?b
    assert_eq!(s.members(v).unwrap(), (vec![m_a], 1));
}
#[test] fn version_vector_skips_and_counts_a_malformed_author() {
    // rec(1), rec(2) by author(); rec_by(.. other, seq 1 ..); UPDATE records SET author = x'00' WHERE author = ?other
    assert_eq!(s.version_vector(v).unwrap(), (BTreeMap::from([(author(), 2)]), 1));
}
```

and, one level up (in `ingest.rs` next to `index_row_that_does_not_decrypt_is_written_again_on_unlock`, damage through `rusqlite::Connection::open(dir.join("p2pass.db"))`; in `password.rs` next to `password_change_skips_index_rows_that_do_not_open`):

```rust
#[test] fn index_row_with_malformed_id_is_skipped_counted_and_written_again_on_unlock() {
    // save "kept"; lock; UPDATE entry_index SET vault_id = x'00' WHERE entry_id = ?kept  (the VaultMeta row stays good); unlock → Ok
    // with_unlocked: u.index_skipped == 1; titles(All) == ["kept"]
    // The damaged row has another primary key, so process_on_unlock adds a new good row and the damaged one stays until
    // change_password or rebuild_index deletes the old generation: index_skipped is 1 again on every reopen.
}
#[test] fn password_change_counts_a_malformed_index_row_as_skipped() {
    // one row with vault_id = x'00' → change_password_counting == 1; the new password unlocks
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core -- store:: ingest:: password::` then `cargo test -p p2pass-core`.
- [ ] **Step 5: Commit** `git commit -m "fix(core): store skips and counts damaged index, member and vector rows"`

### Task 1: `Transport` and `Stream` traits

**Files:**
- Create: `crates/core/src/transport.rs`
- Modify: `crates/core/src/lib.rs` (`pub mod transport;`, root re-exports of every transport item, `Error::Transport`), `crates/core/Cargo.toml` (tokio `io-util`, `futures = "0.3"`, dev-dependency `tokio` with `test-util`, `macros`, `rt`)

**Interfaces:**
- Produces: exactly the index section "`Transport` / `Stream`", plus
  - `PeerId` and `Topic` stay defined in `ids.rs` (`id_type!`: bstr serde, `Display`, `to_hex`/`from_hex`). `transport.rs` has `pub use crate::ids::{PeerId, Topic};` and defines `AddrHint`, `PathPolicy`, `PathKind`, `TransportEvent`, `TransportError`, `TResult`, `Transport`, `Stream`, `io_error`, `classify`.
  - `AddrHint` serializes as a CBOR byte string: `#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)] pub struct AddrHint(#[serde(with = "serde_bytes")] pub Vec<u8>);`
  - `pub fn io_error(e: TransportError) -> std::io::Error` (wraps with `ErrorKind::Other`)
  - `pub fn classify(e: &std::io::Error) -> TransportError` (downcasts; `UnexpectedEof`/`BrokenPipe`/`ConnectionReset` → `Closed`; else `Other`)
  - `lib.rs`: `pub mod transport;` and `pub use transport::{AddrHint, PathKind, PathPolicy, Stream, TResult, Transport, TransportError, TransportEvent, classify, io_error};` (`PeerId` and `Topic` are already re-exported from `ids`). 1C imports `p2pass_core::{PeerId, AddrHint, Transport, TransportError, TResult, PathPolicy, PathKind, TransportEvent, Stream, io_error, classify}` from the root.
  - `Error::Transport(#[from] TransportError)` in `lib.rs` (`#[error("transport: {0}")]`; replaces the comment "Transport(TransportError) added in plan 1B"), so `?` converts a `TransportError`.
- Task 1 does not declare `mod mem` (Task 2 creates the file).

- [ ] **Step 1: Write the failing test**:

```rust
#[test] fn relay_only_survives_io_roundtrip() {
    assert_eq!(classify(&io_error(TransportError::RelayOnly)), TransportError::RelayOnly);
    assert_eq!(classify(&std::io::Error::from(std::io::ErrorKind::UnexpectedEof)), TransportError::Closed);
}
#[test] fn addr_hint_is_a_cbor_byte_string() {
    assert_eq!(codec::to_canonical(&AddrHint(vec![1, 2, 3])).unwrap(), [0x43, 1, 2, 3]);
}
#[test] fn transport_error_converts_into_error() {
    assert!(matches!(Error::from(TransportError::Closed), Error::Transport(TransportError::Closed)));
}
fn _object_safe(_: Box<dyn Stream>) {}                     // compile-time check
fn _generic<T: Transport>(t: std::sync::Arc<T>) { let _ = t.local_peer_id(); }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core transport::`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): Transport and Stream traits (ADR 0003)"`

### Task 2: In-memory transport

**Files:**
- Create: `crates/core/src/transport/mem.rs`
- Modify: `crates/core/src/transport.rs` (`#[cfg(any(test, feature = "mem-transport"))] pub mod mem;`), `crates/core/Cargo.toml` (`mem-transport = []`; `testutil = ["mem-transport"]`), `scripts/check.sh` (the two feature lines of Global Constraints, after the existing lines)

**Interfaces:**
- Produces (feature `mem-transport`, also on under `cfg(test)`; all `pub` under `p2pass_core::transport::mem`, the Task 9 test uses them):

```rust
pub struct MemNetwork { /* Arc<Mutex<NetState>> */ }
impl MemNetwork {
    pub fn new() -> MemNetwork;
    pub fn transport(&self, peer: PeerId) -> std::sync::Arc<MemTransport>;
    pub fn set_path(&self, a: PeerId, b: PeerId, path: PathKind);     // default Direct; applies to open streams
    pub fn set_reachable(&self, a: PeerId, b: PeerId, up: bool);      // false: connect → Unreachable, open streams fail Closed
    pub fn cut_after_bytes(&self, a: PeerId, b: PeerId, n: usize);    // next stream a↔b fails Closed after n bytes
    pub fn set_lan_blocked(&self, peer: PeerId, blocked: bool);       // peer's events() yields TransportEvent::LanBlocked { blocked }
}
pub struct MemTransport; // impl Transport
pub struct MemStream;    // impl Stream
```

- Behaviour: `connect` returns `Unreachable` when a↔b is down, `RelayOnly` when the path is `Relayed` and the policy is `DirectOnly`. A stream is a `tokio::io::duplex(64 * 1024)` pair wrapped in `MemStream`, which checks the shared link state on every poll: down → `Closed`; `Relayed` while opened under `DirectOnly` → `RelayOnly` (via `io_error`). The accepting end has no policy and reports the current `path()`. Each connection draws a random 32-byte `conn_secret`; `export_keying_material(label, ctx, out)` = HKDF-SHA256(salt none, ikm `conn_secret`, info `label || 0x00 || ctx`) on both ends. `addr_hints()` = `vec![AddrHint(peer.0.to_vec())]`. `events()` yields `PeerSeen { peer, topic: Some(t) }` when two transports share a joined topic, `PathChanged` on `set_path`, `ConnectionLost` on `set_reachable(false)`, `LanBlocked` on `set_lan_blocked`. `events()` is `futures::stream::unfold` over a `tokio::sync::broadcast::Receiver<TransportEvent>` (a `Lagged` receive skips to the next item; `Closed` ends the stream); there is no `tokio-stream`.

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn connect_accept_echo() {}
#[tokio::test] async fn ekm_equal_on_both_ends_and_differs_per_connection() {}
#[tokio::test] async fn direct_only_refuses_relayed_path() { net.set_path(a, b, PathKind::Relayed); assert_eq!(ta.connect(b, None, PathPolicy::DirectOnly).await.err(), Some(TransportError::RelayOnly)); }
#[tokio::test] async fn allow_relay_connects_on_relayed_path() {}
#[tokio::test] async fn path_change_breaks_direct_only_stream() { /* write ok; set_path Relayed; next write → classify == RelayOnly */ }
#[tokio::test] async fn partition_breaks_stream_and_connect() {}
#[tokio::test] async fn cut_after_bytes() {}
#[tokio::test] async fn peer_seen_on_shared_topic() {}
#[tokio::test] async fn lan_blocked_event_reaches_only_that_peer() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport mem::`, then `cargo clippy -p p2pass-core --all-targets --features mem-transport -- -D warnings`.
- [ ] **Step 5: Commit** `git commit -m "test(core): deterministic in-memory transport"`

### Task 3: Wire frames and messages

**Files:**
- Create: `crates/core/src/wire.rs`
- Modify: `crates/core/src/lib.rs` (`pub mod wire;`, 1C uses `p2pass_core::wire`)

**Interfaces:**
- Produces:

```rust
pub const FRAME_LIMIT: usize = 262_144;
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)] // externally tagged, canonical CBOR via codec
pub enum Msg {
    Hello { vaults: Vec<Topic>, device_name: String },             // exactly one topic per stream (SQ6)
    Members { records: Vec<ByteBuf> },                             // MemberRecord::to_wire
    VersionVector { vector: Vec<(PeerId, u64)> },                  // sorted by PeerId
    Records { items: Vec<ByteBuf>, checkpoint: bool },             // Record::to_wire
    Done { vector: Vec<(PeerId, u64)> },
    JoinRequest { vault_id: VaultId, proof: ByteArray<32>, enc_key: ByteArray<32>, device_name: String }, // serde_bytes::{ByteBuf, ByteArray}: CBOR bstr
    JoinAccepted { members: Vec<ByteBuf>, vault_meta_record: ByteBuf, sealed: ByteBuf },
    JoinRejected,
    JoinAck,
    Forked { author: PeerId, seq: u64 },                           // sent before closing (§5, SQ28)
}
pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, m: &Msg) -> Result<()>;   // refuses > FRAME_LIMIT; an IO error → Error::Transport(classify(..))
pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<Msg>;              // checks length before allocating; Error::Schema from the codec → Error::Protocol(..); an IO error → Error::Transport(classify(..))
pub fn pack_records(recs: &[Record], checkpoint: bool) -> Vec<Msg>;   // greedy batches, each frame ≤ FRAME_LIMIT; every frame carries `checkpoint`
```

- `device_name` ≤ 512 bytes. A decoded `Records` item longer than 65,536 bytes → `TooLarge` (§4.4: the peer is disconnected).

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn roundtrip_every_msg() {}
#[tokio::test] async fn oversize_length_prefix_rejected_without_alloc() { /* prefix 262_145 → Err, no read of body */ }
#[tokio::test] async fn malformed_cbor_rejected() {}
#[tokio::test] async fn unknown_message_tag_rejected() {}
#[tokio::test] async fn decode_error_is_protocol_and_io_error_is_transport() {
    /* malformed body → Err(Error::Protocol(_)); a reader that fails UnexpectedEof → Err(Error::Transport(TransportError::Closed)) */
}
#[test] fn join_request_proof_and_enc_key_are_cbor_byte_strings() { /* encoded bytes hold 0x58 0x20 (bstr, 32), not 0x98 0x20 (array) */ }
#[tokio::test] async fn records_frame_with_two_40k_records_accepted() {
    let recs = vec![record_of_wire_size(40 * 1024), record_of_wire_size(40 * 1024)];
    let frames = pack_records(&recs, false); assert_eq!(frames.len(), 1); /* write → read → 2 items */
}
#[tokio::test] async fn record_of_65537_bytes_in_frame_rejected() {}
#[test] fn pack_records_splits_at_frame_limit() { /* 10 × 60 KiB, checkpoint = true → ≥ 3 frames, each encoded ≤ FRAME_LIMIT, each Records { checkpoint: true } */ }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core wire`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): sync wire frames and messages"`

### Task 4: Vault sync session

**Files:**
- Create: `crates/core/src/sync/mod.rs`, `crates/core/src/sync/session.rs`
- Modify: `crates/core/src/lib.rs` (`mod sync;`, `Error::OwnHistoryBehind`), `crates/core/src/core.rs` (`local_writes` channel and write-block counters in `Inner`, `Core::{local_writes, block_writes, checkpoint_records}`, `WriteBlock`), `crates/core/src/vault.rs` (`write_entry_record_with`, `commit_writes`, `Core::install_vault`), `crates/core/src/store/mod.rs` (`Store::checkpoint_records`), `crates/core/src/store/tests.rs`, `crates/core/src/ingest.rs` (remove `#[allow(dead_code)]` from `ingest_members` and `ingest_records`), `crates/core/src/testutil.rs` (`paired_cores`), `crates/core/src/entry.rs` only if a caller signature must change

**Interfaces:**
- Consumes (real 1A signatures): Task 0 and Task 3;

```rust
Core::ingest_members(&self, vault: VaultId, recs: Vec<MemberRecord>) -> Result<usize>                      // ingest.rs:157; newly valid peers
Core::ingest_records(&self, vault: VaultId, recs: Vec<Record>, checkpoint: bool) -> Result<IngestReport>    // ingest.rs:202; Err = nothing stored
pub struct IngestReport { stored: usize, duplicates: usize, deferred: Option<Error> }                      // ingest.rs:78
Store::version_vector(&self, vault: VaultId) -> Result<(BTreeMap<PeerId, u64>, usize)>                     // Task 0; wire form Vec<(PeerId, u64)> in map order
Store::records_from(&self, vault: VaultId, author: PeerId, from_seq: u64) -> Result<(Vec<Record>, usize)>  // store/mod.rs:358; (records, undecodable); records ∪ quarantine, by seq
Store::contiguous_mark(&self, vault: VaultId, author: PeerId) -> Result<u64>
Store::forked_authors(&self, vault: VaultId) -> Result<BTreeMap<PeerId, u64>>                              // author → lowest fork seq
Store::mark_forked(tx: &Transaction, vault: VaultId, author: PeerId, seq: u64) -> Result<()>
```

- Produces:

```rust
pub(crate) struct SessionOutcome { pub complete: bool, pub degraded: bool }
/// `degraded`: an `IngestReport.deferred` was `Some`, or `records_from` / `checkpoint_records`
/// reported `undecodable > 0`, during the session. The session goes on; Task 5 counts
/// `!complete || degraded` as a failure for backoff only.
pub(crate) struct SessionOpts { pub send_checkpoint: bool /* default true */, pub recheck_after: std::time::Duration /* 5 min */ }
/// Runs one vault session (algorithm below) after Hello was exchanged. Returns when the stream ends.
/// `path` starts at `stream.path()` (read before the split) and is updated by the manager from
/// `TransportEvent::PathChanged` for this peer; `tokio::io::split` consumes the stream, so the
/// session cannot call `path()` itself. Both ends run the same code (no initiator/responder side).
pub(crate) async fn run_session(core: &Core, stream: Box<dyn Stream>, vault: VaultId,
    policy: PathPolicy, path: tokio::sync::watch::Receiver<PathKind>,
    opts: SessionOpts, on_complete: impl FnOnce() + Send) -> Result<SessionOutcome>;

// on Core
/// Every record created by a local write, sent after the commit (broadcast, capacity = EVENT_CAPACITY).
pub(crate) fn local_writes(&self) -> tokio::sync::broadcast::Receiver<(VaultId, Record)>;
/// RAII: writes to `vault` return `Error::OwnHistoryBehind` while at least one guard lives. Guards are counted.
pub(crate) fn block_writes(&self, vault: VaultId) -> WriteBlock;
pub(crate) struct WriteBlock { /* Core clone + VaultId; Drop decrements the vault's counter */ }
/// Highest version per entry over records ∪ quarantine, wire form, works while locked; `.1` = undecodable rows.
pub(crate) fn checkpoint_records(&self, vault: VaultId) -> Result<(Vec<Record>, usize)>;
/// The one joiner/test commit, order fixed by the 1A carry-forward (process_entries skips a vault without a key):
/// 1. `commit_writes`: `Store::insert_vault` (false = row exists, fine), wrapped vault key (`crypto::wrap_vault_key` + `Store::put_wrapped_key`, REPLACE), `Store::insert_member` for each of `members`; no index rows.
/// 2. `Unlocked::add_vault_key`.  3. `keystore().put(topic_key_account(vault), topic_key.as_bytes())`.
/// 4. `ingest_records(vault, vec![vault_meta], false)`.
/// Needs `Unlocked` (`with_unlocked`); `Err(Locked)` otherwise.
pub(crate) fn install_vault(&self, vault: VaultId, genesis: PeerId, vault_key: Box<VaultKey>,
    topic_key: &TopicKey, members: Vec<MemberRecord>, vault_meta: Record) -> Result<()>;

// store/mod.rs
pub fn checkpoint_records(&self, vault: VaultId) -> Result<(Vec<Record>, usize)>;   // header columns only (entry_id, wall_ms, counter, author, wire); per entry the row with the highest (wall_ms, counter, author)

// lib.rs
Error::OwnHistoryBehind   // #[error("your other devices have newer records of this device; try again in a moment")]

// testutil.rs
pub fn paired_cores(dir_a: &std::path::Path, dir_b: &std::path::Path) -> (Core, Core, VaultId);
```

- Local writes (§5 step 7 source). `write_entry_record_with` (vault.rs:112) is the only function that creates a record; `save`, `delete`, `rename`, `move_to_vault` and `VaultApi::create` all pass through it and through `commit_writes` (vault.rs:158), so no caller signature changes. `write_entry_record_with` pushes `(vault, record.clone())` into a per-`Core` buffer (a leaf `Mutex<Vec<_>>` used only under the store mutex that `commit_writes` holds). `commit_writes` clears the buffer before `store.tx(f)`; only after a successful commit it drains the buffer and sends each pair on `local_writes`. On `Err` it drops the buffer and sends nothing.
- Write block. `write_entry_record_with` starts with the block check and returns `Err(Error::OwnHistoryBehind)` for a blocked vault. That covers `save`, `delete`, `rename` and `move_to_vault` (the check runs for both vaults). Own next `seq` needs no extra code: `Store::next_seq` = max over records ∪ quarantine + 1, so ingesting my own records raises it.
- `paired_cores`: both cores opened with `core_in` (one dir each) and `setup` with one fixed test password (`setup` leaves a core unlocked). A creates the vault, signs a `MemberRecord` for B (`MemberRecord::sign(.., a.identity())`) and `ingest_members` it. B calls `install_vault` with A's member chain, `testutil::vault_key`, `crypto::topic_key` and A's `VaultMeta` record from `records_for_entry(vault, EntryId::VAULT_META)`.
- Session algorithm (both sides symmetric, reader and writer halves via `tokio::io::split`):
  1. Send `Members` (all member records of the vault); on receipt `ingest_members` before anything else.
  2. Send own `VersionVector`; receive the peer's.
  3. If the peer's vector is empty and `opts.send_checkpoint`: send `checkpoint_records` as `Records { checkpoint: true }` via `pack_records(recs, true)` (optional for the sender, §5 amended).
  3a. Own-author rule (§5 amended): if the peer's mark for **my own** author is higher than mine, take `let _block = core.block_writes(vault)` (SQ34; it ends when `run_session` returns, with or without success) and ingest my own records first. If the peer's `Done` mark for my author is above what it backfilled → protocol error (close; failed session).
  4. Backfill: for each author in own vector, send `records_from(vault, author, peer_mark + 1)` in `seq` order (`pack_records(recs, false)`); a nonzero `undecodable` sets `degraded`.
  5. Send `Done { vector }` with `vector` = pointwise max of own and peer vector at that moment (SQ23).
  6. On the peer's `Done`: after every earlier frame is ingested, the session is **complete** when the peer's `Done.vector` == own `Done.vector` == own current vector, comparing only authors that are not in `Store::forked_authors(vault)` (SQ29). Call `on_complete`.
  7. Live phase (SQ13): forward `local_writes` for this vault as `Records { checkpoint: false }`; ingest received `Records`. On `RecvError::Lagged` re-send `VersionVector` (the step 8 path) instead of failing. Ends on stream close or error.
  8. Re-check (SQ36): after `opts.recheck_after` with no frame sent or received, send `VersionVector` again; a peer receiving one compares it with its own and backfills the difference. Allowed after `Done`.
  - Forked authors (SQ40): on both sides an author in `Store::forked_authors(vault)` is left out of the outgoing `VersionVector` and `Done` vectors and out of backfill, is ignored in the peer's vectors, and its records are dropped from an incoming `Records` batch BEFORE `ingest_records` (ingest.rs:236 rejects the whole batch otherwise). Read `forked_authors` again for every batch.
  - Fork (SQ28): when `ingest_records` returns `Error::Forked { author, seq }` (it has already marked the author forked and emitted `CoreEvent::ForkDetected`), send `Forked { author, seq }`, then close; the session is not complete. A received `Forked { author, seq }` makes the receiver call `Store::mark_forked` in its own transaction and emit `CoreEvent::ForkDetected`; records already held stay. The next session completes.
  - With `policy == DirectOnly`, check `*path.borrow()` before each frame read and write and `select!` on `path.changed()` while waiting; `Relayed` → return `Err(Transport(RelayOnly))`.
  - Every `IngestReport` with `deferred == Some(_)` sets `degraded`. Other ingest errors (`UnknownAuthor`, `InvalidSignature`, `TooLarge`, `ClockTooFarAhead`, malformed frame) end the session with that error.

- [ ] **Step 1: Write the failing tests** (two `Core`s from `paired_cores`, a `MemNetwork`, `run_session` on both ends of one stream). The helpers live in the test module of `sync/session.rs`, not in `testutil`: `sync_once(net: &MemNetwork, a: &Core, b: &Core) -> Result<(SessionOutcome, SessionOutcome)>` (one stream from `net`, `run_session` on both ends, joined); `state(core: &Core) -> BTreeMap<EntryId, Entry>` over all vaults; `dup_count(core: &Core) -> usize` (rows beyond the first per `(vault, author, seq)` in `records_from` over `version_vector`; expected 0, the UNIQUE constraint):

```rust
#[tokio::test] async fn version_vector_exchange_and_backfill_both_ways() {}
#[tokio::test] async fn fresh_joiner_gets_checkpoint_then_backfill() { /* B empty; after session B has every entry; contiguous marks equal A's */ }
#[tokio::test] async fn interrupted_checkpoint_then_backfill_converges() {
    net.cut_after_bytes(a.peer_id(), b.peer_id(), 20_000);   // session 1 dies mid-checkpoint
    let _ = sync_once(&net, &a, &b).await;                   // error expected
    let (oa, ob) = sync_once(&net, &a, &b).await.unwrap();   // session 2
    assert!(oa.complete && ob.complete); assert_eq!(state(&a), state(&b)); assert_eq!(dup_count(&b), 0);
}
#[tokio::test] async fn duplicate_delivery_is_idempotent() {}
#[tokio::test] async fn quarantined_record_is_forwarded_and_mark_advances() {
    // A holds seq 1,2,4 in records and 3 in quarantine; B empty → after one session B's mark for A == 4 (SQ11)
}
#[tokio::test] async fn out_of_order_records_do_not_advance_mark_until_gap_filled() {}
#[tokio::test] async fn concurrent_edits_converge_to_same_winner() { /* both edit entry X offline; sync; get() equal on both */ }
#[tokio::test] async fn live_push_after_done() { /* session open; A saves; B sees it without a new session */ }
#[tokio::test] async fn lagged_local_writes_resend_version_vector() { /* more than EVENT_CAPACITY writes while the session task is not polled → B still ends equal */ }
#[tokio::test] async fn receiver_converges_by_backfill_only_when_sender_skips_checkpoint() { /* opts.send_checkpoint = false; fresh B ends equal */ }
#[tokio::test(start_paused = true)] async fn recheck_after_five_idle_minutes_backfills_a_lost_push() {
    // drop one live Records frame (cut the push), advance 5 min → VersionVector re-sent → B gets the record
}
#[tokio::test] async fn own_author_rule_after_restore() {
    // A's store copied at seq 3, A writes to seq 5, store rolled back to the copy (restore);
    // session with B: A receives its own 4..5 first, save() during the session → Err(OwnHistoryBehind),
    // after the session A's next seq == 6
}
#[tokio::test] async fn peer_claiming_more_of_my_records_than_it_sends_is_protocol_error() {}
#[tokio::test] async fn forked_author_reported_and_excluded_from_done() {
    // C's identity cloned onto C' ; both write seq 1 with different bytes; B gets C's, then C' sends its seq 1 →
    // B sends Forked{C,1}, closes; both sides mark C forked; next session completes (forked author ignored in Done)
}
#[tokio::test] async fn forked_author_records_are_dropped_before_ingest_in_the_next_session() {
    // after the Forked session: vectors and backfill omit C; a hand-written Records frame with C's seq 2 sent to B is
    // dropped (no Err(Forked), ingest never sees it, B's mark for C stays 1); the session still completes
}
#[tokio::test] async fn degraded_when_ingest_defers_processing() {
    // failpoint::arm("process_entries"); sync_once → ob.degraded && ob.complete && !oa.degraded
}
#[tokio::test] async fn degraded_when_backfill_row_is_undecodable() {
    // damage A's seq 2 of 3 (rusqlite::Connection::open(dir.join("p2pass.db")): UPDATE records SET wire = x'00' WHERE seq = 2)
    // → oa.degraded, !ob.complete (B's mark for A stays 1)
}
#[tokio::test] async fn unknown_author_closes_session() {}
#[tokio::test] async fn invalid_signature_closes_session() {}
#[tokio::test] async fn locked_device_syncs_and_indexes_on_unlock() { /* B locked during session; after unlock get() works (ADR 0009) */ }
#[tokio::test] async fn direct_only_session_stops_on_relayed_path() {}
```

and the supporting tests in their own modules:

```rust
#[test] fn write_block_refuses_save_delete_rename_and_move_to_vault_in_both_vaults() {}
#[test] fn write_block_guards_are_counted_and_release_on_drop() { /* two guards; drop one → still refused; drop the other → save() works */ }
#[test] fn local_writes_publish_every_record_after_commit() { /* save → one (vault, record); move_to_vault → two, one per vault */ }
#[test] fn local_writes_send_nothing_on_rollback() { /* failpoint::arm("move_after_tombstone"); move_to_vault is Err; try_recv() == Empty */ }
#[test] fn install_vault_makes_the_vault_listed_and_readable_after_it_returns() {}
#[test] fn install_vault_tolerates_an_existing_vaults_row() {}
// store/tests.rs
#[test] fn checkpoint_records_pick_highest_version_per_entry_over_records_and_quarantine() {}
#[test] fn checkpoint_records_count_undecodable_rows() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport sync::session`, then `cargo test -p p2pass-core --features mem-transport`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): vault sync session (ADR 0012)"`

### Task 5: `Node` — scheduler, accept dispatch, status, relay policy

**Files:**
- Create: `crates/core/src/sync/manager.rs`, `crates/core/src/node.rs`
- Modify: `crates/core/src/core.rs` (`SyncStatus`, `CoreEvent::{SyncStatus, LanBlocked}`, `Core::vault_topics`), `crates/core/src/lib.rs` (`mod node; pub use node::Node;`, re-export `SyncStatus`), `crates/core/src/vault.rs` (`topic_key_account` becomes `pub(crate)`), `crates/core/src/store/mod.rs` (peer accessors), `crates/core/src/store/tests.rs`, `crates/core/src/crypto.rs` (remove `#[allow(dead_code)]` from `TopicKey::from_bytes`). `store/schema.sql` stays: the `peers` columns suffice and there is no `failures` column. `transport/mem.rs` stays: `set_lan_blocked` is Task 2.

**Interfaces:**
- Consumes: Task 4, 1A `VaultApi::{allow_relay, members}`, `KeyStore::get`, `Store::vault_ids`.
- Produces: `Node::{start, core, sync_status, sync_now, lan_blocked, shutdown}` (index); `SyncStatus` and `CoreEvent::{SyncStatus { vault, status }, LanBlocked { blocked }}` in `core.rs` (index types, `Clone` + `Debug`);

```rust
// core.rs
/// Store::vault_ids + keystore.get(topic_key_account(vault)) + TopicKey::from_bytes + crypto::topic. Works while locked.
pub(crate) fn vault_topics(&self) -> Result<Vec<(VaultId, Topic)>>;
// store/mod.rs (peers table, schema.sql:79-90)
pub struct PeerRow { pub peer: PeerId, pub name: Option<String>, pub addr_hint: Option<Vec<u8>>,
                     pub last_seen: Option<u64>, pub backoff_ms: u64, pub next_attempt_ms: u64 }   // NULL backoff / next_attempt read as 0
/// INSERT .. ON CONFLICT(vault_id, peer_id) DO UPDATE: `None` keeps the stored name / addr_hint
/// (COALESCE), sets last_seen = now_ms; never touches forked_at_seq or the backoff columns.
pub fn upsert_peer_seen(tx: &Transaction, vault: VaultId, peer: PeerId,
    name: Option<&str>, addr_hint: Option<&[u8]>, now_ms: u64) -> Result<()>;
/// Same upsert shape; sets backoff_ms (un-jittered base) and next_attempt (wall ms); never touches forked_at_seq.
pub fn set_peer_backoff(tx: &Transaction, vault: VaultId, peer: PeerId, backoff_ms: u64, next_attempt_ms: u64) -> Result<()>;
pub fn peer_rows(&self, vault: VaultId) -> Result<Vec<PeerRow>>;
```

- Accept loop: read the first frame with a 30 s timeout. `JoinRequest` → until Task 7, answer `JoinRejected` and close (Task 7 replaces this branch with `join::handle_join_request`). `Hello { vaults: [t], device_name }` → find the vault whose topic is `t` in `Core::vault_topics()` (works while locked). Reply `Hello { vaults: [] }` and close if: no such vault; `stream.peer()` is not a valid member of it; or the vault's own policy is `DirectOnly` and `stream.path()` is `Relayed` (SQ39: the same frame in all three cases, so there is no oracle; in the relay case the responder also marks that member relay-only in manager memory). Otherwise `Store::upsert_peer_seen` with `device_name` (SQ4), reply `Hello`, create a `watch` channel seeded with `stream.path()` that the manager updates from `TransportEvent::PathChanged` for this peer, and `run_session`. The dialing side does the same. A dialer that holds the peer as a valid member and gets `Hello { vaults: [] }` over a stream whose `path()` is `Relayed` marks that peer relay-only (SQ39). A relay refusal is not a failure for backoff.
- Scheduler: for every `(vault, topic)` in `vault_topics()`, `transport.join_topic(topic)` on start. Dial each valid member ≠ self that has no open session, is not relay-only, and whose due time has passed, with the `peers.addr_hint` and the vault's policy (`AllowRelay` if `allow_relay`). Triggers (§5): start, `CoreEvent::Unlocked`, `TransportEvent::*`, a local write for a vault with no open session, `sync_now`, `CoreEvent::VaultsChanged` (this is what `set_allow_relay` emits). A relay-only mark is cleared by `VaultsChanged`, by `PathChanged { path: Direct }` or `PeerSeen` for that peer, and by a session with it that starts. A `Lagged` receive on `core.events()` rescans all vaults.
- Backoff: due times are `tokio::time::Instant` in manager memory. `delay = min(300_000, 1_000 × 2^failures) ms × uniform(0.5, 1.0)`. A failure is a connect error other than `RelayOnly`, or a session with `!complete || degraded`; success is a complete session. Persist after each attempt with `set_peer_backoff(tx, vault, peer, backoff_ms, next_attempt_ms)`: `backoff_ms` = the un-jittered base (0 after success), `next_attempt_ms` = wall ms from the core `Clock`. The next base is `min(300_000, max(1_000, 2 × backoff_ms))`, so failures are derived from `backoff_ms`. `Node::start` reads `peer_rows` and converts `next_attempt_ms` to an `Instant` relative to now. Relay-only state is manager memory only.
- Status per vault (`SyncStatus`, index): `Paused { relay_only }` if any member is relay-only under `DirectOnly`; else `Syncing` while any session is before completion; else `InSync` if every member reachable now has completed a session; else `NoPeers`. Emit `CoreEvent::SyncStatus` on change. The fork warning is separate state: `VaultSummary.forked: Vec<MemberInfo>` (from `Store::forked_authors`) and `CoreEvent::ForkDetected { vault, author }`; a forked author does not keep a vault in `Syncing`.
- LAN blocked (1C): the manager forwards `TransportEvent::LanBlocked { blocked }` as `CoreEvent::LanBlocked { blocked }` and keeps the last value in `Node::lan_blocked() -> bool`.

- [ ] **Step 1: Write the failing tests** (`tokio::time::pause()` where timing matters):

```rust
#[tokio::test] async fn two_nodes_sync_on_start() {}
#[tokio::test] async fn partition_then_heal_converges() {}
#[tokio::test(start_paused = true)] async fn backoff_grows_jittered_and_resets() {
    // unreachable peer: attempt delays d1..d10 satisfy 0.5×base ≤ d ≤ base, base = min(300 s, 1 s × 2^n); success resets to ~1 s.
    // Only tokio time advances; the core Clock::Manual stays still.
}
#[tokio::test(start_paused = true)] async fn persisted_backoff_survives_restart() {
    // peers row: backoff_ms = 8_000, next_attempt = now + 5_000 ms; Node::start → no dial before 5 s of tokio time, then one dial
}
#[tokio::test(start_paused = true)] async fn degraded_session_counts_as_a_backoff_failure() { /* failpoint::arm("process_entries") on the receiver: complete but degraded → backoff_ms doubles */ }
#[tokio::test] async fn non_member_hello_gets_nothing() { /* stranger dials with the right topic; receives Hello{vaults: []}, no Members */ }
#[tokio::test] async fn relay_only_peer_pauses_vault() { /* set_path Relayed; status Paused{relay_only: [B]} */ }
#[tokio::test] async fn relay_refusal_seen_by_opted_in_dialer_as_paused() {
    // A allow_relay = true, B false, path Relayed: A's dial reads Hello{vaults: []} on a Relayed stream →
    // A: Paused{relay_only: [B]}; B: Paused{relay_only: [A]}
}
#[tokio::test] async fn relay_refusal_frame_equals_non_member_frame() { /* byte-equal Hello{vaults: []} for stranger and for relay refusal */ }
#[tokio::test] async fn opt_in_on_one_side_only_stays_paused() {}          // SQ5: both must allow
#[tokio::test] async fn path_change_to_relay_pauses_then_opt_in_resumes() {}
#[tokio::test] async fn in_sync_only_after_complete_session_with_every_reachable_peer() {}
#[tokio::test] async fn lan_blocked_event_forwarded() {}
#[tokio::test] async fn sync_continues_while_locked() {}
#[tokio::test] async fn join_request_gets_join_rejected_until_task_7() {}   // Task 7 deletes this test
```

and in their own modules:

```rust
// core.rs
#[test] fn vault_topics_lists_every_vault_topic_while_locked() {}
// store/tests.rs
#[test] fn upsert_peer_seen_never_clears_fork_mark_backoff_or_stored_name() {}
#[test] fn set_peer_backoff_roundtrips_through_peer_rows_and_keeps_fork_mark() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport -- node:: sync::manager::`, then `cargo test -p p2pass-core --features mem-transport` (store and core tests).
- [ ] **Step 5: Commit** `git commit -m "feat(core): sync scheduler, status and relay policy (ADR 0002)"`

### Task 6: Invite payload and inviter state

**Files:**
- Create: `crates/core/src/invite.rs`
- Modify: `crates/core/src/node.rs` (`Node::invite()`, `InviteApi`, `InviteTicket`, pending-invite map), `crates/core/src/lib.rs` (`mod invite;`, re-exports), `crates/core/Cargo.toml` (`data-encoding = "2"`), `crates/core/src/core.rs` (remove `#[allow(dead_code)]` from `lock_watch`)

**Interfaces:**
- Produces:

```rust
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Invite { pub vault_id: VaultId, pub inviter: PeerId, pub addr_hints: Vec<AddrHint>,   // AddrHint: CBOR bstr (Task 1)
                    pub secret: serde_bytes::ByteArray<32>, pub expires_at: u64 }                // §6
impl Invite { pub fn encode(&self) -> String;  /* "P2PASS1:" + base32 (RFC 4648, no padding) of canonical CBOR (SQ18) */
              pub fn decode(s: &str) -> Result<Invite>; /* trims whitespace, upper-cases the input before BASE32_NOPAD: case-insensitive */ }
pub(crate) enum InviteState { Pending, Claimed, Admitted, Completed, Burned }
pub(crate) struct PendingInvite { secret: Zeroizing<[u8;32]>, vault: VaultId, state: InviteState, deadline: tokio::time::Instant }
// node.rs
impl<T: Transport> Node<T> { pub fn invite(&self) -> InviteApi<'_, T>; }
impl<T: Transport> InviteApi<'_, T> {
    pub fn create(&self, vault: VaultId) -> Result<InviteTicket>;   // §3 invite.create()
    pub fn cancel(&self, ticket: &InviteTicket);
}
pub struct InviteTicket { pub code: String /* "P2PASS1:" + base32 */, pub expires_at: u64 }
```

(`InviteApi::{confirm, accept}` arrive in Task 7.)

- `InviteApi::create(vault)` needs `Unlocked` (`Err(Locked)` otherwise); draws `secret`; `inviter` = `core.peer_id()`, `addr_hints` = `transport.addr_hints()`; `expires_at = now + 600_000` (advisory); local deadline = `Instant::now() + 600 s` (§6). At most one pending invite per vault: a new one replaces (burns) the old. `cancel(ticket)` burns it (finds the vault by decoding `ticket.code`). The secret lives only in `Node` memory and is zeroized on burn and on `lock()`: a `Node` task watches `Core::lock_watch()` (subscribe first, then check `lock_state()`) and burns every pending invite on each change.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn encode_decode_roundtrip_and_prefix() {}
#[test] fn decode_accepts_lower_case_and_surrounding_whitespace() {}
#[test] fn decode_rejects_garbage_and_wrong_prefix() {}
#[test] fn encoded_invite_fits_qr_alphanumeric() { /* chars ⊂ [0-9A-Z:] and len < 1000 with 3 hints */ }
#[test] fn secret_and_addr_hints_encode_as_cbor_byte_strings() {}
#[tokio::test(start_paused = true)] async fn expiry_by_local_timer_ignores_payload_time() {
    // payload expires_at far in the future; advance 601 s → invite gone
}
#[tokio::test] async fn new_invite_burns_previous_for_same_vault() {}
#[tokio::test] async fn cancel_burns_the_pending_invite() {}
#[tokio::test] async fn create_needs_unlocked() {}
#[tokio::test] async fn lock_burns_pending_invites() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core invite`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): vault invite payload and inviter state"`

### Task 7: Join protocol with SAS

**Files:**
- Create: `crates/core/src/join.rs`
- Modify: `crates/core/src/node.rs` (`InviteApi::{accept, confirm}`), `crates/core/src/sync/manager.rs` (dispatch), `crates/core/src/core.rs` (`Sas`, `JoinRequestId`, `CoreEvent::{JoinConfirm, JoinConfirmClosed, JoinAdmittedNoAck}`), `crates/core/src/lib.rs` (`mod join;`, re-exports of those types), `crates/core/src/crypto.rs` (`seal_to`, `verify_hmac256`), `crates/core/src/identity.rs` (remove `#[allow(dead_code)]` from `open_sealed`)

**Interfaces:**
- Consumes: Tasks 3, 4, 5, 6; 1A `crypto::{hmac256, hkdf32, topic_key, topic}`, `core.identity().open_sealed(ct)` (the X25519 secret is private to `DeviceIdentity`, so `crypto::open_sealed` is not reachable), `members::{self_signed_count, valid_members}`, `Record::{verify_sig, open}`, `Core::install_vault` (Task 4), `Store::upsert_peer_seen` (Task 5).
- Produces: `InviteApi::{accept, confirm}`, `JoinSession::{sas, vault_id, finish}`, `Sas` (Display `"123 456"`), `JoinRequestId`, events `JoinConfirm`, `JoinConfirmClosed`, `JoinAdmittedNoAck` (index); `pub fn proof(secret, inviter: PeerId, joiner: PeerId) -> [u8;32]`; `pub fn sas(secret, ekm: &[u8;32], inviter, joiner) -> Sas`;

```rust
// crypto.rs
/// Refuses a small-order or all-zero `enc_pub` with `Error::Crypto` (the all-zero key and the points of libsodium's small-order blocklist), before sealing.
pub fn seal_to(enc_pub: &[u8; 32], pt: &[u8]) -> Result<Vec<u8>>;
/// Constant time (`hmac::Mac::verify_slice`).
pub fn verify_hmac256(key: &[u8], msg: &[u8], tag: &[u8; 32]) -> bool;
```

  The two existing test callers of `seal_to` (`crypto.rs` `seal_to_round_trips_and_is_recipient_bound`, `identity.rs` `open_sealed_method_opens_box_for_enc_public`) get `.unwrap()`.
- Joiner (`accept(code)`, needs `Unlocked`): decode → `connect(inviter, first hint, DirectOnly)` (§3.1: a vault not yet on the joiner uses the default policy) → send `JoinRequest { vault_id, proof, enc_key: core.identity().enc_public(), device_name }` → SAS from `ekm` → return `JoinSession`. `finish()`: wait ≤ 2 min 30 s for `JoinAccepted`/`JoinRejected`; validate: `members::self_signed_count(vault, chain) == 1` (that record's `member` is the genesis author), every member record valid by `valid_members(vault, &genesis, chain)` **and** the inviter is in the valid set (§4.2); `core.identity().open_sealed(sealed)` → `vault_key || topic_key`; `crypto::topic_key(&vault_key).as_bytes() == topic_key.as_bytes()` (`TopicKey` has no `PartialEq`); `vault_meta_record` verifies, its author is a member, it opens; then `Core::install_vault(vault, genesis, vault_key, &topic_key, chain, vault_meta_record)` (the 1A-mandated commit order, Task 4); send `JoinAck`; `join_topic`; schedule sync. Any failure → `Err(JoinRejected)` (transport errors keep their own `Transport(..)` error so the UI can say "reachable only via relay").
- Inviter (`handle_join_request`): look up the vault's pending invite; under a mutex move `Pending → Claimed` (else `JoinRejected`); expired, wrong vault, or proof mismatch (`crypto::verify_hmac256(secret, inviter_id || joiner_id, &proof)`) → burn + `JoinRejected` + close. Derive SAS; emit `JoinConfirm { request, device_name, vault_name, sas }`; wait ≤ 2 min for `confirm(request, allow)`, racing `lock` and stream close. Decline / timeout / lock / close → burn, `JoinRejected`, `JoinConfirmClosed`. Allow → first `crypto::seal_to(enc_key, vault_key || topic_key)`; an `Err` (low-order or all-zero `enc_key`) → burn + `JoinRejected` (the same wire frame as every other cause), nothing stored. Then one transaction: member record `{ member: joiner, enc_key, role: Full, added_by: self }` + state `Admitted`; then send `JoinAccepted { members: full chain, vault_meta_record: current VaultMeta record, sealed }`; wait ≤ 30 s for `JoinAck` → `Completed`; otherwise emit `JoinAdmittedNoAck { device_name, vault_name }` (§6 step 6). Store `device_name` in `peers.name` (`Store::upsert_peer_seen`).

- [ ] **Step 1: Write the failing tests** (two `Node`s on a `MemNetwork`; a helper task answers `JoinConfirm` events):

```rust
#[test] fn proof_and_sas_match_vectors() { /* proof: hex_field("proof"); sas: vectors()["sas"].as_u64() == Some(231254); vectors exist, do not regenerate v1.json */ }
#[test] fn verify_hmac256_accepts_the_vector_proof_and_rejects_a_flipped_bit() {}
#[test] fn seal_to_refuses_all_zero_and_small_order_keys() { /* all-zero key and one order-8 point from libsodium's blocklist → Err(Error::Crypto); a normal key still round-trips */ }
#[tokio::test] async fn join_happy_path_codes_match() {
    let t = a.invite().create(v).unwrap();
    let js = b.invite().accept(&t.code).await.unwrap();
    let CoreEvent::JoinConfirm { request, sas, .. } = next_join_confirm(&a).await;
    assert_eq!(sas, js.sas()); a.invite().confirm(request, true);
    assert_eq!(js.finish().await.unwrap(), v);
    eventually(|| b.core().vault().list().unwrap().len() == 1).await;
}
#[tokio::test] async fn wrong_proof_rejected_and_burned() {}
#[tokio::test] async fn second_joiner_rejected_and_codes_differ() {}
#[tokio::test] async fn decline_rejects_and_burns() {}
#[tokio::test(start_paused = true)] async fn confirm_timeout_and_lock_reject_and_burn() {}
#[tokio::test(start_paused = true)] async fn expired_invite_rejected() {}
#[tokio::test] async fn rejection_is_identical_for_all_causes() { /* wrong proof, burned, expired → same Err(JoinRejected), same wire frame */ }
#[tokio::test] async fn low_order_enc_key_rejected_and_burned() {
    // raw JoinRequest frame with an all-zero enc_key, and one with an order-8 point; inviter confirms Allow →
    // JoinRejected on the wire, invite burned, no member row for the joiner
}
#[tokio::test] async fn chain_without_inviter_rejected_by_joiner() {}
#[tokio::test] async fn chain_with_two_self_signed_records_rejected_by_joiner() {}
#[tokio::test] async fn drop_after_admit_emits_no_ack_event_and_membership_stands() {}
#[tokio::test] async fn rejoin_of_a_member_is_harmless() {
    // B is already a member; a new invite from the same inviter A → join succeeds;
    // still exactly one member row per (member, added_by) (UNIQUE + INSERT OR IGNORE); vault content intact;
    // install_vault tolerated the existing vaults row (insert_vault → false)
}
#[tokio::test] async fn joiner_on_relay_only_path_gets_relay_only() {}
```

Task 7 also deletes `join_request_gets_join_rejected_until_task_7` from Task 5.

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport join`, then `cargo test -p p2pass-core --features mem-transport` (crypto and identity tests).
- [ ] **Step 5: Commit** `git commit -m "feat(core): join protocol with SAS confirm (ADR 0007)"`

### Task 8: Leave

**Files:**
- Modify: `crates/core/src/node.rs`, `crates/core/src/store/mod.rs`, `crates/core/src/core.rs` (`Unlocked::remove_vault_key`), `crates/core/src/index.rs` (`Index::remove_vault`), `crates/core/src/vault.rs` (`Core::leave_vault`, the local part of Leave)

**Interfaces:**
- Produces: `Node::leave(vault)` (index). Needs `Unlocked`. Local part:

```rust
// store/mod.rs
pub fn delete_vault(tx: &Transaction, vault: VaultId) -> Result<()>;   // wrapped_keys, records, quarantine, entry_index, members, peers, vault_settings, dismissed_lost AND vaults rows
// core.rs
impl Unlocked { pub(crate) fn remove_vault_key(&self, vault: VaultId); }
// index.rs
impl Index { pub(crate) fn remove_vault(&mut self, vault: VaultId); }   // in-memory purge of the vault's rows
// vault.rs
impl Core { pub(crate) fn leave_vault(&self, vault: VaultId) -> Result<()>; }
```

  `Core::leave_vault`: one transaction (`Store::delete_vault`; phase 2 adds the connected-app ACL rows here); then `Unlocked::remove_vault_key`, `Index::remove_vault`, `keystore.delete(topic_key_account(vault))`, `VaultsChanged`. `Node::leave` closes the vault's open sessions, calls `leave_vault`, then `transport.leave_topic` (§6 Leave). The `vaults` row goes too: otherwise `known()` still passes and a rejoin's `insert_vault` returns false.

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn leave_removes_every_row_and_topic_key() { /* count rows per table (wrapped_keys, records, quarantine, entry_index, members, peers, vault_settings, vaults, dismissed_lost) for the vault == 0; topic-key item gone */ }
#[tokio::test] async fn leave_purges_vault_key_and_index_rows_in_memory() { /* vault().list() and search() no longer show the vault; get() → NotFound */ }
#[tokio::test] async fn left_device_exchanges_nothing() { /* A still lists B; A dials; B answers Hello{vaults: []}; no Records */ }
#[tokio::test] async fn other_vaults_untouched_by_leave() {}
#[tokio::test] async fn rejoin_after_leave_works() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport leave`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): leave a vault"`

### Task 9: Phase-1B acceptance — two cores pair and converge

**Files:**
- Create: `crates/core/tests/two_cores.rs`
- Modify: `crates/core/Cargo.toml` (`[[test]] name = "two_cores"`, `required-features = ["mem-transport"]`)

**Interfaces:**
- Consumes: public API + `p2pass_core::transport::mem::MemNetwork` only (no `testutil`: `Core::open`, `MemoryKeyStore`, `KdfParams::TEST`, `Clock::manual` are public). `scripts/check.sh` already runs the feature build (Task 2).

- [ ] **Step 1: Write the test** `two_cores_pair_and_converge`: A sets up, creates "Shared" with one entry of every user kind (incl. a `Secret` with text and 20 KiB bytes fields and a folder); B sets up; invite → accept → codes equal → confirm → finish; B lists "Shared" with every entry equal to A's. Then B edits a Login, A deletes the Card, both edit the Secret offline (partition), heal → both `get()` the same Secret; `SyncStatus` is `InSync` on both. Then `set_path(a, b, Relayed)` → both `Paused`; `set_allow_relay(true)` on A only → still `Paused` on both (B refuses the relayed stream with `Hello{vaults: []}`, A's dial reads it as a relay refusal, SQ39); on B too → `InSync` and a new edit crosses. Then A and B edit one Login offline and heal → both report `lost_version` on it (§4.4 amended). Finally B leaves; A's edits no longer reach B.
- [ ] **Step 2: Run** `scripts/check.sh` (it now includes the feature lines from Task 2) and `cargo test -p p2pass-core --features mem-transport --test two_cores` — Expected: PASS.
- [ ] **Step 3: Commit** `git commit -m "test(core): phase 1b two-core pairing and sync acceptance"`

---

## Spec questions added by this plan

- **SQ23 (§5 step 6)** "Complete when both `Done` vectors are equal": a side may send `Done` before it has received the peer's records, so the raw vectors can differ although the final states are equal. Plans send `Done.vector` = pointwise max of own and peer vector, and call a session complete when both `Done` vectors are equal **and** equal the local vector after all earlier frames are ingested. (Copied into the index.)
- **SQ39 (§5, ADR 0002)** Relay refusal: a responder whose vault policy is `DirectOnly` and whose stream path is `Relayed` replies `Hello { vaults: [] }` (the frame a non-member gets) and closes. A dialer that holds the peer as a valid member and reads that reply over a relayed path marks the peer relay-only and shows `Paused`. No new message type (the §5 message list stays fixed). Cost: on a relayed path a dialer cannot tell "removed member" from "relay refused" until a direct path appears. (Copied into the index.)
- **SQ40 (§5)** Records of a forked author are not exchanged any more, also below the fork `seq`: the author is left out of `VersionVector`, `Done` and backfill, and its records in an incoming `Records` batch are dropped before ingest (ingest rejects a whole batch that holds one). A third device may miss the forked author's pre-fork records that no peer holds yet. (Copied into the index.)
