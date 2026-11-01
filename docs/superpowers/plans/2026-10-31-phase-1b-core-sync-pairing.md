# Phase 1B — Core: Sync and Pairing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the `Transport` / `Stream` traits, a deterministic in-memory transport, the sync protocol (§5), the `Node` scheduler with relay pause / opt-in, and vault invite / join / leave (§6) to `crates/core`, so two in-process cores pair with SAS and converge.

**Architecture:** `Node<T: Transport>` wraps a `Core` and an `Arc<T>`. It runs an accept loop and a scheduler on the caller's tokio runtime. Each vault session is one `Stream` with length-prefixed canonical CBOR frames. Pairing runs on the same ALPN; the first frame decides between sync and join (SQ6). All logic is written against the traits; `MemTransport` simulates paths, partitions and cut streams.

**Tech Stack:** as 1A, plus tokio (`rt`, `macros`, `time`, `io-util`, `sync`), futures, data-encoding (base32).

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §3.1, §5, §6, §12; ADR 0002, 0003, 0007, 0008, 0009, 0012, 0021. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md` (sections "`Transport` / `Stream`", "`Node` and invites").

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
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass after every task.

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
crates/core/src/transport.rs        # traits, ids, errors, io error mapping
crates/core/src/transport/mem.rs    # MemNetwork, MemTransport, MemStream (feature mem-transport)
crates/core/src/wire.rs             # Msg, frame read/write
crates/core/src/sync/mod.rs
crates/core/src/sync/session.rs     # one vault session over one Stream
crates/core/src/sync/manager.rs     # scheduler, backoff, status, accept dispatch
crates/core/src/node.rs             # Node<T>, leave
crates/core/src/invite.rs           # Invite payload, InviteTicket, inviter state machine
crates/core/src/join.rs             # join protocol, SAS, proof
crates/core/tests/two_cores.rs      # phase-1B acceptance
```

---

### Task 1: `Transport` and `Stream` traits

**Files:**
- Create: `crates/core/src/transport.rs`
- Modify: `crates/core/src/lib.rs` (move `PeerId`/`Topic` re-exports to `transport`), `crates/core/Cargo.toml` (tokio `io-util`, futures)

**Interfaces:**
- Produces: exactly the index section "`Transport` / `Stream`", plus
  - `pub fn io_error(e: TransportError) -> std::io::Error` (wraps with `ErrorKind::Other`)
  - `pub fn classify(e: &std::io::Error) -> TransportError` (downcasts; `UnexpectedEof`/`BrokenPipe`/`ConnectionReset` → `Closed`; else `Other`)
  - `impl From<TransportError> for Error` (`Error::Transport`).

- [ ] **Step 1: Write the failing test**:

```rust
#[test] fn relay_only_survives_io_roundtrip() {
    assert_eq!(classify(&io_error(TransportError::RelayOnly)), TransportError::RelayOnly);
    assert_eq!(classify(&std::io::Error::from(std::io::ErrorKind::UnexpectedEof)), TransportError::Closed);
}
fn _object_safe(_: Box<dyn Stream>) {}                     // compile-time check
fn _generic<T: Transport>(t: std::sync::Arc<T>) { let _ = t.local_peer_id(); }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core transport::`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): Transport and Stream traits (ADR 0003)"`

### Task 2: In-memory transport

**Files:**
- Create: `crates/core/src/transport/mem.rs`

**Interfaces:**
- Produces (feature `mem-transport`, also on under `cfg(test)`):

```rust
pub struct MemNetwork { /* Arc<Mutex<NetState>> */ }
impl MemNetwork {
    pub fn new() -> MemNetwork;
    pub fn transport(&self, peer: PeerId) -> std::sync::Arc<MemTransport>;
    pub fn set_path(&self, a: PeerId, b: PeerId, path: PathKind);     // default Direct; applies to open streams
    pub fn set_reachable(&self, a: PeerId, b: PeerId, up: bool);      // false: connect → Unreachable, open streams fail Closed
    pub fn cut_after_bytes(&self, a: PeerId, b: PeerId, n: usize);    // next stream a↔b fails Closed after n bytes
}
pub struct MemTransport; // impl Transport
```

- Behaviour: `connect` returns `Unreachable` when a↔b is down, `RelayOnly` when the path is `Relayed` and the policy is `DirectOnly`. A stream is a `tokio::io::duplex(64 * 1024)` pair wrapped in `MemStream`, which checks the shared link state on every poll: down → `Closed`; `Relayed` while opened under `DirectOnly` → `RelayOnly` (via `io_error`). The accepting end has no policy and reports the current `path()`. Each connection draws a random 32-byte `conn_secret`; `export_keying_material(label, ctx, out)` = HKDF-SHA256(salt none, ikm `conn_secret`, info `label || 0x00 || ctx`) on both ends. `addr_hints()` = `vec![AddrHint(peer.0.to_vec())]`. `events()` yields `PeerSeen { peer, topic: Some(t) }` when two transports share a joined topic, `PathChanged` on `set_path`, `ConnectionLost` on `set_reachable(false)`.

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
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport mem::`.
- [ ] **Step 5: Commit** `git commit -m "test(core): deterministic in-memory transport"`

### Task 3: Wire frames and messages

**Files:**
- Create: `crates/core/src/wire.rs`

**Interfaces:**
- Produces:

```rust
pub const FRAME_LIMIT: usize = 262_144;
#[derive(Serialize, Deserialize)] // externally tagged, canonical CBOR via codec
pub enum Msg {
    Hello { vaults: Vec<Topic>, device_name: String },             // exactly one topic per stream (SQ6)
    Members { records: Vec<ByteBuf> },                             // MemberRecord::to_wire
    VersionVector { vector: Vec<(PeerId, u64)> },                  // sorted by PeerId
    Records { items: Vec<ByteBuf>, checkpoint: bool },             // Record::to_wire
    Done { vector: Vec<(PeerId, u64)> },
    JoinRequest { vault_id: VaultId, proof: [u8; 32], enc_key: [u8; 32], device_name: String },
    JoinAccepted { members: Vec<ByteBuf>, vault_meta_record: ByteBuf, sealed: ByteBuf },
    JoinRejected,
    JoinAck,
    Forked { author: PeerId, seq: u64 },                           // sent before closing (§5, SQ28)
}
pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, m: &Msg) -> Result<()>;   // refuses > FRAME_LIMIT
pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<Msg>;              // checks length before allocating
pub fn pack_records(recs: &[Record]) -> Vec<Msg>;   // greedy batches, each frame ≤ FRAME_LIMIT
```

- `device_name` ≤ 512 bytes. A decoded `Records` item longer than 65,536 bytes → `TooLarge` (§4.4: the peer is disconnected).

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn roundtrip_every_msg() {}
#[tokio::test] async fn oversize_length_prefix_rejected_without_alloc() { /* prefix 262_145 → Err, no read of body */ }
#[tokio::test] async fn malformed_cbor_rejected() {}
#[tokio::test] async fn unknown_message_tag_rejected() {}
#[tokio::test] async fn records_frame_with_two_40k_records_accepted() {
    let recs = vec![record_of_wire_size(40 * 1024), record_of_wire_size(40 * 1024)];
    let frames = pack_records(&recs); assert_eq!(frames.len(), 1); /* write → read → 2 items */
}
#[tokio::test] async fn record_of_65537_bytes_in_frame_rejected() {}
#[test] fn pack_records_splits_at_frame_limit() { /* 10 × 60 KiB → ≥ 3 frames, each encoded ≤ FRAME_LIMIT */ }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core wire`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): sync wire frames and messages"`

### Task 4: Vault sync session

**Files:**
- Create: `crates/core/src/sync/mod.rs`, `crates/core/src/sync/session.rs`
- Modify: `crates/core/src/core.rs` (local-write channel), `crates/core/src/testutil.rs`

**Interfaces:**
- Consumes: 1A `ingest_members`, `ingest_records`, `Store::{version_vector, records_from, contiguous_mark}`; Task 3.
- Produces:

```rust
pub(crate) enum Side { Initiator, Responder }
pub(crate) struct SessionOutcome { pub complete: bool }
/// Runs steps 2–7 of §5 for one vault after Hello was exchanged. Returns when the stream ends.
/// `path` starts at `stream.path()` (read before the split) and is updated by the manager from
/// `TransportEvent::PathChanged` for this peer; `tokio::io::split` consumes the stream, so the
/// session cannot call `path()` itself.
pub(crate) async fn run_session(core: &Core, stream: Box<dyn Stream>, vault: VaultId,
    policy: PathPolicy, path: tokio::sync::watch::Receiver<PathKind>,
    opts: SessionOpts, on_complete: impl FnOnce() + Send) -> Result<SessionOutcome>;
pub(crate) struct SessionOpts { pub send_checkpoint: bool /* default true */, pub recheck_after: std::time::Duration /* 5 min */ }
/// Local writes, sent after commit (1A write path and move_to_vault publish here).
pub(crate) fn local_writes(&self) -> tokio::sync::broadcast::Receiver<(VaultId, Record)>; // on Core
pub(crate) fn checkpoint_records(&self, vault: VaultId) -> Result<Vec<Record>>; // highest version per entry over records ∪ quarantine, works while locked
```

- Session algorithm (both sides symmetric, reader and writer halves via `tokio::io::split`):
  1. Send `Members` (all member records of the vault); on receipt `ingest_members` before anything else.
  2. Send own `VersionVector`; receive the peer's.
  3. If the peer's vector is empty and `opts.send_checkpoint`: send `checkpoint_records` as `Records { checkpoint: true }` (optional for the sender, §5 amended).
  3a. Own-author rule (§5 amended): if the peer's mark for **my own** author is higher than mine, set the vault's write block (`Core::block_writes(vault)`; `EntryApi::save`/`delete` and `VaultApi::rename` return `Error::OwnHistoryBehind` meanwhile, SQ34), ingest my own records first, then raise my next `seq` above the peer's mark. The block ends when this session ends, with or without success. If the peer's `Done` mark for my author is above what it backfilled → protocol error (close; failed session).
  4. Backfill: for each author in own vector, send `records_from(author, peer_mark + 1)` in `seq` order (`pack_records`).
  5. Send `Done { vector }` with `vector` = pointwise max of own and peer vector at that moment (SQ23).
  6. On the peer's `Done`: after every earlier frame is ingested, the session is **complete** when the peer's `Done.vector` == own `Done.vector` == own current vector, comparing only authors that are not in `Store::forked_authors(vault)` (SQ29). Call `on_complete`.
  7. Live phase (SQ13): forward `local_writes` for this vault as `Records { checkpoint: false }`; ingest received `Records`. Ends on stream close or error.
  8. Re-check (SQ36): after `opts.recheck_after` with no frame sent or received, send `VersionVector` again; a peer receiving one compares it with its own and backfills the difference. Allowed after `Done`.
  - Fork (SQ28): when `ingest_records` returns `Error::Forked { author, seq }`, send `Forked { author, seq }`, then close. A received `Forked { author, seq }` makes the receiver mark that author forked too (`Store::mark_forked`) and emit `CoreEvent::ForkDetected`; records already held stay.
  - With `policy == DirectOnly`, check `*path.borrow()` before each frame read and write and `select!` on `path.changed()` while waiting; `Relayed` → return `Err(Transport(RelayOnly))`.
  - Ingest errors (`UnknownAuthor`, `InvalidSignature`, `TooLarge`, `ClockTooFarAhead`, malformed frame) end the session with that error.
- `testutil::paired_cores(net) -> (Core, Core, VaultId)` — two unlocked cores sharing one vault without the join protocol (A creates; B gets the member record signed by A and the wrapped vault key + topic key). Used until Task 7 exists, and by tests that are not about joining.

- [ ] **Step 1: Write the failing tests** (two `Core`s, a `MemNetwork`, `run_session` on both ends of one stream):

```rust
#[tokio::test] async fn version_vector_exchange_and_backfill_both_ways() {}
#[tokio::test] async fn fresh_joiner_gets_checkpoint_then_backfill() { /* B empty; after session B has every entry; contiguous marks equal A's */ }
#[tokio::test] async fn interrupted_checkpoint_then_backfill_converges() {
    net.cut_after_bytes(a, b, 20_000);                  // session 1 dies mid-checkpoint
    let _ = sync_once(&a, &b).await;                    // error expected
    let out = sync_once(&a, &b).await.unwrap();         // session 2
    assert!(out.complete); assert_eq!(state(&a), state(&b)); assert_eq!(dup_count(&b), 0);
}
#[tokio::test] async fn duplicate_delivery_is_idempotent() {}
#[tokio::test] async fn quarantined_record_is_forwarded_and_mark_advances() {
    // A holds seq 1,2,4 in records and 3 in quarantine; B empty → after one session B's mark for A == 4 (SQ11)
}
#[tokio::test] async fn out_of_order_records_do_not_advance_mark_until_gap_filled() {}
#[tokio::test] async fn concurrent_edits_converge_to_same_winner() { /* both edit entry X offline; sync; get() equal on both */ }
#[tokio::test] async fn live_push_after_done() { /* session open; A saves; B sees it without a new session */ }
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
#[tokio::test] async fn unknown_author_closes_session() {}
#[tokio::test] async fn invalid_signature_closes_session() {}
#[tokio::test] async fn locked_device_syncs_and_indexes_on_unlock() { /* B locked during session; after unlock get() works (ADR 0009) */ }
#[tokio::test] async fn direct_only_session_stops_on_relayed_path() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport sync::session`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): vault sync session (ADR 0012)"`

### Task 5: `Node` — scheduler, accept dispatch, status, relay policy

**Files:**
- Create: `crates/core/src/sync/manager.rs`, `crates/core/src/node.rs`

**Interfaces:**
- Consumes: Task 4, 1A `VaultApi::{allow_relay, members}`, `KeyStore` topic keys.
- Produces: `Node::{start, core, sync_status, sync_now, shutdown}` (index); `CoreEvent::SyncStatus`.
- Accept loop: read the first frame with a 30 s timeout. `JoinRequest` → `join::handle_join_request` (Task 7). `Hello { vaults: [t], device_name }` → find the vault whose topic is `t` (topics come from the KeyStore, so this works while locked); if none, or `stream.peer()` is not a valid member of it, reply `Hello { vaults: [] }` and close. Otherwise store `device_name` in `peers.name` (SQ4), check `stream.path()` against the vault's own policy (`Relayed` + not allowed → mark the peer relay-only and close, SQ5), reply `Hello`, create a `watch` channel seeded with `stream.path()` that the manager updates from `TransportEvent::PathChanged` for this peer, and `run_session`. The dialing side does the same.
- Scheduler: for every vault with a topic key, `transport.join_topic(topic)` on start. Dial each valid member ≠ self that has no open session and whose `next_attempt` has passed, with the `peers.addr_hint` and the vault's policy (`AllowRelay` if `allow_relay`). Triggers (§5): start, `CoreEvent::Unlocked`, `TransportEvent::*`, a local write for a vault with no open session, `sync_now`, `set_allow_relay`. Backoff: `delay = min(300_000, 1_000 × 2^failures) ms × uniform(0.5, 1.0)`; failure = connect error or a session that ends without being complete; reset on a complete session.
- Status per vault (`SyncStatus`, index): `Paused { relay_only }` if any member is relay-only under `DirectOnly`; else `Syncing` while any session is before completion; else `InSync` if every member reachable now has completed a session; else `NoPeers`. Emit `SyncStatus` on change. The fork warning is separate state: `VaultSummary.forked: Vec<MemberInfo>` (from `Store::forked_authors`) and `CoreEvent::ForkDetected { vault, author }`; a forked author does not keep a vault in `Syncing`.
- LAN blocked (1C): the manager forwards `TransportEvent::LanBlocked { blocked }` as `CoreEvent::LanBlocked { blocked }` and keeps the last value in `Node::lan_blocked() -> bool`. `MemTransport` gets `MemNetwork::set_lan_blocked(peer, bool)` for tests.

- [ ] **Step 1: Write the failing tests** (`tokio::time::pause()` where timing matters):

```rust
#[tokio::test] async fn two_nodes_sync_on_start() {}
#[tokio::test] async fn partition_then_heal_converges() {}
#[tokio::test(start_paused = true)] async fn backoff_grows_jittered_and_resets() {
    // unreachable peer: attempt delays d1..d10 satisfy 0.5×base ≤ d ≤ base, base = min(300 s, 1 s × 2^n); success resets to ~1 s
}
#[tokio::test] async fn non_member_hello_gets_nothing() { /* stranger dials with the right topic; receives Hello{vaults: []}, no Members */ }
#[tokio::test] async fn relay_only_peer_pauses_vault() { /* set_path Relayed; status Paused{relay_only: [B]} */ }
#[tokio::test] async fn opt_in_on_one_side_only_stays_paused() {}          // SQ5: both must allow
#[tokio::test] async fn path_change_to_relay_pauses_then_opt_in_resumes() {}
#[tokio::test] async fn in_sync_only_after_complete_session_with_every_reachable_peer() {}
#[tokio::test] async fn lan_blocked_event_forwarded() {}
#[tokio::test] async fn sync_continues_while_locked() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport node sync::manager`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): sync scheduler, status and relay policy (ADR 0002)"`

### Task 6: Invite payload and inviter state

**Files:**
- Create: `crates/core/src/invite.rs`

**Interfaces:**
- Produces:

```rust
pub struct Invite { pub vault_id: VaultId, pub inviter: PeerId, pub addr_hints: Vec<AddrHint>,
                    pub secret: [u8; 32], pub expires_at: u64 }          // §6
impl Invite { pub fn encode(&self) -> String;  /* "P2PASS1:" + base32 (RFC 4648, no padding) of canonical CBOR (SQ18) */
              pub fn decode(s: &str) -> Result<Invite>; /* trims whitespace, case-insensitive base32 */ }
pub(crate) enum InviteState { Pending, Claimed, Admitted, Completed, Burned }
pub(crate) struct PendingInvite { secret: Zeroizing<[u8;32]>, vault: VaultId, state: InviteState, deadline: tokio::time::Instant }
```

- `InviteApi::create(vault)` needs `Unlocked`; draws `secret`; `expires_at = now + 600_000` (advisory); local deadline = `Instant::now() + 600 s` (§6). At most one pending invite per vault: a new one replaces (burns) the old. `cancel(ticket)` burns it. The secret lives only in `Node` memory and is zeroized on burn and on `lock()`.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn encode_decode_roundtrip_and_prefix() {}
#[test] fn decode_rejects_garbage_and_wrong_prefix() {}
#[test] fn encoded_invite_fits_qr_alphanumeric() { /* chars ⊂ [0-9A-Z:] and len < 1000 with 3 hints */ }
#[tokio::test(start_paused = true)] async fn expiry_by_local_timer_ignores_payload_time() {
    // payload expires_at far in the future; advance 601 s → invite gone
}
#[tokio::test] async fn new_invite_burns_previous_for_same_vault() {}
#[tokio::test] async fn lock_burns_pending_invites() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core invite`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): vault invite payload and inviter state"`

### Task 7: Join protocol with SAS

**Files:**
- Create: `crates/core/src/join.rs`
- Modify: `crates/core/src/node.rs` (`InviteApi::{accept, confirm}`), `crates/core/src/sync/manager.rs` (dispatch)

**Interfaces:**
- Consumes: Tasks 3, 5, 6; 1A `crypto::{hmac256, hkdf32, seal_to, open_sealed, topic_key}`, `members::valid_members`, `Record::verify_sig/open`.
- Produces: `InviteApi::{accept, confirm}`, `JoinSession::{sas, vault_id, finish}`, `Sas` (Display `"123 456"`), `JoinRequestId`, events `JoinConfirm`, `JoinConfirmClosed`, `JoinAdmittedNoAck` (index); `pub fn proof(secret, inviter: PeerId, joiner: PeerId) -> [u8;32]`; `pub fn sas(secret, ekm: &[u8;32], inviter, joiner) -> Sas`.
- Joiner (`accept(code)`, needs `Unlocked`): decode → `connect(inviter, first hint, DirectOnly)` (§3.1: a vault not yet on the joiner uses the default policy) → send `JoinRequest { vault_id, proof, enc_key, device_name }` → SAS from `ekm` → return `JoinSession`. `finish()`: wait ≤ 2 min 30 s for `JoinAccepted`/`JoinRejected`; validate: `members::self_signed_count(vault, chain) == 1` (that record's `member` is the genesis author), every member record valid by `valid_members(vault, &genesis, chain)` **and** the inviter is in the valid set (§4.2); `open_sealed` → `vault_key || topic_key`; `topic_key == crypto::topic_key(vault_key)`; `vault_meta_record` verifies, its author is a member, it opens; then one transaction: `Store::insert_vault(tx, vault, genesis)` (pins the genesis), wrapped key, member records, VaultMeta record; `keystore.put(topic)`; send `JoinAck`; `join_topic`; schedule sync. Any failure → `Err(JoinRejected)` (transport errors keep their own `Transport(..)` error so the UI can say "reachable only via relay").
- Inviter (`handle_join_request`): look up the vault's pending invite; under a mutex move `Pending → Claimed` (else `JoinRejected`); expired, wrong vault, or proof mismatch (constant-time compare) → burn + `JoinRejected` + close. Derive SAS; emit `JoinConfirm { request, device_name, vault_name, sas }`; wait ≤ 2 min for `confirm(request, allow)`, racing `lock` and stream close. Decline / timeout / lock / close → burn, `JoinRejected`, `JoinConfirmClosed`. Allow → one transaction: member record `{ member: joiner, enc_key, role: Full, added_by: self }` + state `Admitted`; then send `JoinAccepted { members: full chain, vault_meta_record: current VaultMeta record, sealed: seal_to(enc_key, vault_key || topic_key) }`; wait ≤ 30 s for `JoinAck` → `Completed`; otherwise emit `JoinAdmittedNoAck { device_name, vault_name }` (§6 step 6). Store `device_name` in `peers.name`.

- [ ] **Step 1: Write the failing tests** (two `Node`s on a `MemNetwork`; a helper task answers `JoinConfirm` events):

```rust
#[test] fn proof_and_sas_match_vectors() { /* v1.json "proof" and "sas" */ }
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
#[tokio::test] async fn chain_without_inviter_rejected_by_joiner() {}
#[tokio::test] async fn chain_with_two_self_signed_records_rejected_by_joiner() {}
#[tokio::test] async fn drop_after_admit_emits_no_ack_event_and_membership_stands() {}
#[tokio::test] async fn rejoin_creates_second_member_record_harmlessly() {}
#[tokio::test] async fn joiner_on_relay_only_path_gets_relay_only() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport join`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): join protocol with SAS confirm (ADR 0007)"`

### Task 8: Leave

**Files:**
- Modify: `crates/core/src/node.rs`, `crates/core/src/store/mod.rs`

**Interfaces:**
- Produces: `Node::leave(vault)` (index). One transaction deletes the vault's `wrapped_keys`, `records`, `quarantine`, `entry_index`, `members`, `peers`, `vault_settings` rows (phase 2 adds the connected-app ACL rows here); then `keystore.delete("topic-key/<hex>")`, `leave_topic`, close the vault's open sessions, emit `VaultsChanged` (§6 Leave). Needs `Unlocked`.

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn leave_removes_every_row_and_topic_key() { /* count rows per table for the vault == 0 */ }
#[tokio::test] async fn left_device_exchanges_nothing() { /* A still lists B; A dials; B answers Hello{vaults: []}; no Records */ }
#[tokio::test] async fn other_vaults_untouched_by_leave() {}
#[tokio::test] async fn rejoin_after_leave_works() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-core --features mem-transport leave`.
- [ ] **Step 5: Commit** `git commit -m "feat(core): leave a vault"`

### Task 9: Phase-1B acceptance — two cores pair and converge

**Files:**
- Create: `crates/core/tests/two_cores.rs`

**Interfaces:**
- Consumes: public API + `MemNetwork` only.

- [ ] **Step 1: Write the test** `two_cores_pair_and_converge`: A sets up, creates "Shared" with one entry of every user kind (incl. a `Secret` with text and 20 KiB bytes fields and a folder); B sets up; invite → accept → codes equal → confirm → finish; B lists "Shared" with every entry equal to A's. Then B edits a Login, A deletes the Card, both edit the Secret offline (partition), heal → both `get()` the same Secret; `SyncStatus` is `InSync` on both. Then `set_path(a, b, Relayed)` → both `Paused`; `set_allow_relay(true)` on A only → still `Paused`; on B too → `InSync` and a new edit crosses. Then A and B edit one Login offline and heal → both report `lost_version` on it (§4.4 amended). Finally B leaves; A's edits no longer reach B.
- [ ] **Step 2: Run** `scripts/check.sh` with `cargo test -p p2pass-core --features mem-transport --test two_cores` — Expected: PASS.
- [ ] **Step 3: Commit** `git commit -m "test(core): phase 1b two-core pairing and sync acceptance"`

---

## Spec question added by this plan

- **SQ23 (§5 step 6)** "Complete when both `Done` vectors are equal": a side may send `Done` before it has received the peer's records, so the raw vectors can differ although the final states are equal. Plans send `Done.vector` = pointwise max of own and peer vector, and call a session complete when both `Done` vectors are equal **and** equal the local vector after all earlier frames are ingested. (Copied into the index.)
