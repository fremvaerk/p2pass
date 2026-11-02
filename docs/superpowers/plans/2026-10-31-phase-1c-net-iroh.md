# Phase 1C — net-iroh Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement `Transport` / `Stream` on iroh 1.4 in `crates/net-iroh` — direct and LAN paths, `DirectOnly` enforcement with relay-only detection, `AllowRelay` opt-in — and prove that two processes pair and sync over real iroh.

**Architecture:** `IrohTransport` owns one `iroh::Endpoint` whose secret key is the device's Ed25519 key, so `EndpointId == PeerId` (§3.1). Every `connect` opens one QUIC connection with ALPN `p2pass/sync/1` and one bidirectional stream. A per-connection watcher follows iroh's selected path and turns a relayed path under `DirectOnly` into `RelayOnly`. Discovery: pkarr/DNS (internet) and mDNS (LAN), both keyed by endpoint id; topics are short tags in the discovery user data (SQ3).

**Tech Stack:** iroh 1.4.x (`Endpoint`, `Connection::paths()` / `path_events()`, `RelayMode`, feature `test-utils` in dev), iroh-mdns-address-lookup 0.6.x, tokio, `p2pass-core`.

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §2 (Reachability, Networking), §2.1, §2.2, §3.1, §12 (net-iroh); ADR 0002, 0003, 0021. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md`.

## Global Constraints

- Rust 1.99.1; package `p2pass-net-iroh`, `license = "GPL-3.0-or-later"`; conventional commits without AI co-author lines.
- `p2pass-core` must not depend on iroh; only this crate does (§3, ADR 0003).
- QUIC ALPN `b"p2pass/sync/1"`; mDNS discovery on; DNS/pkarr + relay discovery on (§3.1).
- Application data crosses a relay only for a vault with "Allow relayed sync" on (§2, ADR 0002); `RelayMode::Disabled` stays a configuration option (§2.2).
- The transport exposes no key material except `export_keying_material` (ADR 0003).
- Remote-input limits (§3.1 amended 2026-11-01, SQ31): at most 2 relay URLs and 8 direct addresses per peer from any invite, hint or discovery record (the rest is dropped); at most 4 in-flight inbound connections per source IP address.
- macOS Local Network permission (§3.1 amended, SQ32): a denial is detected and reported as `TransportEvent::LanBlocked { blocked: true }`; internet paths keep working. Command-line tools run from Terminal are allowed automatically (Apple TN3179, "macOS considerations"), so the tests in this plan do not prove the signed app — 1D Task 13 does.
- Network-dependent tests that need multicast or the public internet are `#[ignore = "network"]` and listed in the manual checklist; everything else runs on localhost in `cargo test`.
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass after every task.

## Review Focus

1. **Hole punching takes a few seconds** — iroh often starts on the relay path and upgrades to direct; `DirectOnly` must wait for the upgrade window instead of failing on the first relayed path, and must send no application data before the path is direct. Test: Task 4 `direct_only_waits_for_upgrade`.
2. **UDP blocked (strict corporate network)** — only a relay path exists; `connect(.., DirectOnly)` returns `RelayOnly` within the window, and the vault shows `Paused`. Test: Task 6 `relay_only_refused_under_direct_only`.
3. **App restart** — the endpoint id stays the device `PeerId`, so peers that stored it can dial again. Test: Task 2 `endpoint_id_equals_peer_id_across_restart`.
4. **Invite with stale address hints** (the inviter's IP changed) — `connect` falls back to lookup by endpoint id. Test: Task 5 `stale_hint_falls_back_to_lookup`.
5. **Same Wi-Fi, no internet** — mDNS alone finds the peer and sync runs. Test: Task 5 `mdns_discovers_without_hints` (`#[ignore = "network"]`, manual checklist item L1).
6. **A crafted invite or discovery record with hundreds of addresses** — only 2 relay URLs and 8 direct addresses are used. Test: Task 2 `hint_caps_relay_and_direct_addresses`.
7. **A LAN host opens many connections at once** — the fifth in-flight inbound connection from one source address is refused; others still connect. Test: Task 4 `inbound_limit_per_source`.

---

## File Structure

```
crates/net-iroh/Cargo.toml
crates/net-iroh/src/lib.rs          # IrohTransport, IrohConfig
crates/net-iroh/src/stream.rs       # IrohStream
crates/net-iroh/src/path.rs         # path policy state machine (pure) + watcher task
crates/net-iroh/src/discovery.rs    # topic tags, mDNS events
crates/net-iroh/src/lan.rs          # macOS Local Network denial probe (SQ32)
crates/net-iroh/src/hints.rs        # AddrHint <-> EndpointAddr
crates/net-iroh/src/bin/p2pass-node.rs   # dev-only two-process harness (feature dev-node)
crates/net-iroh/tests/localhost.rs
crates/net-iroh/tests/relay.rs
crates/net-iroh/tests/two_process.rs
scripts/block-udp.sh                # pf anchor on/off for manual relay-only checks
docs/testing/net-iroh-manual.md     # manual checklist L1–L4
```

---

### Task 0: 1B carry-forward — forked author prefix exchange (SQ40) and `Forked` validity check (SQ41)

Implements the 2026-11-02 SQ40/SQ41 decisions (index; spec §5 "Forked author", "Common prefix", "`Forked` validity"). Core only, no net-iroh code; it runs first so Task 1 compares this plan with the final core. Why: as built in 1B a forked author's records are dropped everywhere (vector, checkpoint, backfill, incoming) and `ingest_records` refuses every record of that author, so a device that joins after the fork never receives the entries whose latest version the forked author wrote before the clone. The new rule treats a forked author with lowest fork `seq` `s` as if its log ended at `s − 1`. No public API changes, so Task 1 needs no signature fix from this task.

**Files:**
- Modify: `crates/core/src/ingest.rs` (fork guard in `ingest_records`; the doc comments at the top of the file and on `ingest_records`)
- Modify: `crates/core/src/store/mod.rs` (`checkpoint_records` query filter)
- Modify: `crates/core/src/sync/session.rs` (`comparable`, `vector`, `on_first_vector`, `on_recheck`, `backfill`, `on_records`, `on_done`, `on_forked`; a new `cap_forked`; the `(SQ40)` comments)
- Tests: `crates/core/src/ingest.rs`, `crates/core/src/store/tests.rs`, `crates/core/src/sync/session.rs` (next to the `forked_vault` fixture). `node.rs` and `manager.rs` do not change.

**Interfaces:**
- Consumes (unchanged): `Store::forked_authors(&self, vault) -> Result<BTreeMap<PeerId, u64>>` (lowest fork `seq` per author); `Store::mark_forked(tx, vault, author, seq)` keeps the lowest `seq` (`MIN`); `Core::checkpoint_records(&self, vault: VaultId) -> Result<(Vec<Record>, usize)>`; `Store::records_from(&self, vault, author, from_seq) -> Result<(Vec<Record>, usize)>`; `Store::members(&self, vault) -> Result<(Vec<MemberRecord>, usize)>`; `Store::vault_genesis(&self, vault) -> Result<Option<PeerId>>`; `members::valid_peers(vault, &genesis, &records) -> BTreeSet<PeerId>`.
- Current (1B) and new:

```rust
// ingest.rs, ingest_records, today: every record of a forked author is refused.
if let Some(&seq) = forked.get(&h.author) {
    return Err(Error::Forked { author: h.author, seq });
}
// new: only the records at or above the fork seq; the error still carries the fork seq.
if let Some(&fork_seq) = forked.get(&h.author)
    && h.seq >= fork_seq
{
    return Err(Error::Forked { author: h.author, seq: fork_seq });
}
// A record below fork_seq goes on to the signature, membership and insert checks. A hash
// conflict there takes the existing collision path (mark_forked keeps the lowest seq).

// session.rs, today
fn comparable(v: &Vector, forked: &BTreeMap<PeerId, u64>) -> Vector;   // drops zero marks and forked authors
fn vector(&mut self) -> Result<Vector>;                                // drops forked authors
fn on_forked(&mut self, author: PeerId, seq: u64) -> Error;            // marks, broadcasts ForkDetected, returns Error::Forked
// session.rs, new
/// Caps the mark of each forked author at `fork_seq - 1`; a forked author with `fork_seq <= 1`
/// (an empty prefix) is removed. Marks of other authors stay.
fn cap_forked(v: &mut Vector, forked: &BTreeMap<PeerId, u64>);
fn comparable(v: &Vector, skip: &BTreeSet<PeerId>) -> Vector;          // drops zero marks and `skip` authors
fn vector(&mut self) -> Result<Vector>;                                // forked authors capped by `cap_forked`
fn on_forked(&mut self, author: PeerId, seq: u64) -> Error;            // same signature; the validity check comes first

// store/mod.rs: signature unchanged. The query reads the fork marks itself (as
// `forked_authors` does): both halves of the `heads` UNION ALL (records, quarantine) `LEFT JOIN`
// `peers` on (vault_id, author) (an author without a `peers` row, the own author too, stays) and keep a row only when `peers.forked_at_seq IS NULL OR
// row.seq < peers.forked_at_seq`, so the per-entry winner is chosen among the records the
// receiver accepts.
pub fn checkpoint_records(&self, vault: VaultId) -> Result<(Vec<Record>, usize)>;
```

- Per-function behaviour in `session.rs` (`forked` = `self.forked()?`):
  - `vector()`: `cap_forked(&mut vector, &forked)` instead of `retain(!forked)`. Zero marks stay for authors that are not removed.
  - `on_first_vector` and `on_recheck`: `cap_forked(&mut peer, &forked)` instead of the `filter(!forked)`. Then `backfill` starts a forked author at `min(peer mark, s − 1) + 1` and `ask` in `on_recheck` compares capped marks, so a peer that holds more of the forked author than the prefix does not make this side ask on every re-check.
  - `on_first_vector`, checkpoint: delete the `.filter(|r| !forked.contains_key(..))` after `checkpoint_records` (the query already excludes `seq ≥ s`; the post-filter would drop a whole entry whose winner is a forked record).
  - `backfill`: after `records_from`, keep a record of a forked author only when `r.header.seq < s` (`forked.get(&author).is_none_or(|&s| r.header.seq < s)`). The author list comes from `vector()`, so a forked author with an empty prefix is not visited.
  - `on_records`: `records.retain(|r| forked.get(&r.header.author).is_none_or(|&s| r.header.seq < s))`; the ingest error path (`Forked` frame, flush, end) stays.
  - Own author forked (`forked.contains_key(&self.me)`): keep today's effect, now explicit. `own_author_rule` and the `on_recheck` claim check (`peer.get(&self.me) > own_mark`) are skipped (before, the stripped peer vector made them no-ops); `on_done` already skips its claim check; `push_local` still suppresses own pushes. Without this skip a forked own author would block its own writes or end sessions with a false protocol error.
  - `on_done`: authors are compared without `skip = forked authors ∪ omitted`, where `omitted` = authors `a` with `sent_done[a] > 0`, no mark (or 0) in `peer_done`, and `sent_done[a] <= peer_first[a]`. `peer_first` is the peer's first `VersionVector` after `cap_forked`; store it in `on_first_vector`. A correct peer's `Done` holds every author of either vector unless it treats that author as forked, so an omission means "forked at the peer". The rule is needed because `Done` leaves forked authors out (kept): a device that does not know of the fork (D below) holds the prefix, so its own `Done` holds the author, the forking peer's does not, and without `omitted` D's session would never complete. The last condition keeps the warning sign for a device that holds more of the author than the peer offered: the original device C holds X at seq 4 and B's vector says 3, so C is not complete and stays "syncing" (as in 1B) instead of showing "in sync" while B drops its records. `sent_done`, `peer_done` and the own vector all go through `comparable(.., &skip)`; no mark changes.
  - `on_forked(author, seq)`: before anything is marked, return `protocol("Forked for an author that is not a valid member")` when `author` is not in `valid_peers(vault, &genesis, &members)` (genesis from `vault_genesis`, members from `members(vault)?.0`, as `ingest_records` does), and `protocol("Forked with a seq outside 1..=i64::MAX")` when `seq == 0 || seq > MAX_SEQ`. Nothing is marked and no `ForkDetected` goes out in these cases. A store error stays what it is. A valid frame behaves as today.
- Known cost (accepted): a device that does not know of the fork and holds the author's records at or above `s` sends them again on each re-check answer; the forking peer drops them before ingest. Its session with the forking peer never completes (as in 1B) until that device meets the conflicting record and shows the fork warning.

- [ ] **Step 1: Write the failing tests**

`ingest.rs` (fixture `fixture()`, `theirs(&f, &login(..), seq, wall_ms, base)`, author `f.other`):

```rust
#[test] fn ingest_accepts_a_forked_authors_records_below_the_fork_seq() {
    // ingest a1 (seq 1) and a3 (seq 3); a different-bytes b3 (seq 3) → Err(Forked { seq: 3 }),
    // forked_authors == {author: 3}.
    // a2 (seq 2, new) → Ok, counts (1, 0), no second ForkDetected; a1 again → Ok, counts (0, 1);
    // titles show a1, a2, a3; store.contiguous_mark(author) == 3.
}
#[test] fn ingest_refuses_at_and_above_the_fork_seq() {
    // same fork at 3. A new record at seq 3 and one at seq 4 → Err(Forked { author, seq: 3 })
    // (the fork seq, not the record's seq), nothing stored, drain(&mut ev).is_empty().
    // A batch [new seq 2, seq 4] → Err(Forked { seq: 3 }) and the seq-2 record is not stored (whole
    // batch rolled back). forked_authors still {author: 3}.
}
```

`store/tests.rs`:

```rust
#[test] fn checkpoint_picks_the_highest_record_the_receiver_accepts() {
    // author C forked at 3. Entry E: C seq 1 (older) and C seq 3 (newer) → the checkpoint holds
    // seq 1. Entry F: only C seq 4 → absent. Entry G: author A seq 1, and a quarantined C seq 5 with a
    // higher version → A seq 1 wins. Without the fork mark the same data gives C seq 3, C seq 4, C seq 5.
}
```

`session.rs` (extend the fixture: `forked_vault_with_prefix(n)` does what `forked_vault` does, with a fifth directory for D, after C saved the entries e1..en and then an edit of e1 — the prefix is C seq 1..=n+1 and the fork is at seq n+2; `forked_vault()` stays the zero-prefix case so its tests do not change):

```rust
#[test] fn cap_forked_caps_marks_and_removes_a_fork_at_one() {
    // v = {A: 5, C: 9, E: 4}, forked = {C: 4, E: 1} → {A: 5, C: 3}.
}

#[tokio::test] async fn forked_author_prefix_reaches_a_device_that_joins_after_the_fork() {
    // Nodes (MemNetwork): A creates the vault, B and D are members, C's identity runs on C and C'.
    // forked_vault_with_prefix(2): 1. C saves e1 (C seq 1), e2 (seq 2), then an edit of e1 (seq 3).
    //    The records go to C' (a clone holds the same state):
    //    c2.ingest_records(vault, c.store().records_from(vault, C, 1).0, false).
    // 2. A live B↔C' session gives B C's seq 1..=3. C saves X (seq 4); sync_once(B, C) gives B X.
    //    C' saves Y (seq 4, other bytes) on the live session → B answers Forked; both mark C at 4.
    // 3. D is set up (setup(PAIRED_PASSWORD)), add_peer_member(&a, &d, vault), install_from(&a, &d, vault).
    //    Run B↔D with start(&net, &b, &d, Setup::default()), taps() and finish() to read the frames.
    // Assert: both outcomes complete (also D, which does not know of the fork); a second
    //   B↔D session completes too.
    // D holds e1 (edit applied) and e2; D holds neither X nor Y; mark(D, C) == 3;
    //   d.store().forked_authors(vault) is empty.
    // Frames from B: its VersionVector holds (C, 3); every Records item of C has seq ≤ 3 (the
    //   checkpoint carries seq 2 and 3, the backfill seq 1); B's Done has no entry for C.
    // B still holds X (records already held stay); mark(B, C) == 4 but B's vector says 3.
    // sync_once(B, C') also completes with the same vector rule on both sides.
    // sync_once(B, C): B's outcome is complete, C's is not (it holds X at seq 4, above B's mark 3):
    //   the omitted-author rule must not hide the fork from the original device.
}

#[tokio::test] async fn conflict_below_the_fork_seq_lowers_it() {
    // forked_vault_with_prefix(2): B and C' hold C seq 1..=3 and have C forked at 4.
    // Half 1: a hand-driven C' (start_raw(&f.net, C, &f.b, vault); opening, members_of(&f.c2), the
    //   opening vector, then records_msg of foreign_record(C identity, seq 2, other bytes))
    //   → B's session ends Err(Error::Forked { author: C, seq: 2 }); the raw side reads
    //   Msg::Forked { author: C, seq: 2 }; b.store().forked_authors == {C: 2}; one ForkDetected.
    // Half 2: a hand-driven B (start_raw(&f.net, B's id, &f.c2, vault)) sends Msg::Forked { author:
    //   C, seq: 2 } after the opening → c2's session ends Err(Error::Forked { seq: 2 });
    //   c2.store().forked_authors == {C: 2} (it was 4).
}

#[tokio::test] async fn forked_frame_for_a_non_member_or_bad_seq_is_protocol_error() {
    // paired_cores(A, B); for each frame a new start_raw(&net, A's id, &b, vault) session, the opening
    // as in unknown_author_closes_session, then the frame; the session returns Err(Error::Protocol(_)),
    // b.store().forked_authors(vault) is empty, no ForkDetected event:
    //   Forked { author: identity_n(0x5a).peer_id(), seq: 1 }        // not a member
    //   Forked { author: <member record stored but not valid>, seq: 1 } // signed by a stranger
    //   Forked { author: A, seq: 0 }
    //   Forked { author: A, seq: i64::MAX as u64 + 1 }
    // Controls, in this order, each in a new session → Err(Error::Forked { .. }): seq i64::MAX as u64
    // gives forked_authors == {A: i64::MAX as u64}; then seq 1 gives {A: 1} (the lowest wins).
}
```

Existing fork tests stay green with no assertion change: `forked_author_reported_and_excluded_from_done` and `forked_author_records_are_dropped_before_ingest_in_the_next_session` fork at seq 1 (empty prefix, so the author is left out of every vector, as their assertions say); `different_bytes_same_seq_marks_author_forked` refuses a seq-2 record at fork seq 1; `list_reports_forked_authors` and the `store/tests.rs` fork tests do not touch the changed code. If one fails, change only an assertion that encodes "no record of a forked author is exchanged" and say so in the commit body.

- [ ] **Step 2: Run (FAIL)** `cargo test -p p2pass-core --features mem-transport fork`. Expected: `ingest_accepts_a_forked_authors_records_below_the_fork_seq`, `checkpoint_picks_the_highest_record_the_receiver_accepts`, `forked_author_prefix_reaches_a_device_that_joins_after_the_fork`, `conflict_below_the_fork_seq_lowers_it` and `forked_frame_for_a_non_member_or_bad_seq_is_protocol_error` fail (the last: the stranger is marked forked); `cap_forked_...` does not compile yet; `ingest_refuses_at_and_above_the_fork_seq` passes before and after (regression guard).
- [ ] **Step 3: Implement** the changes under **Interfaces**; update the `(SQ40)` comments in `session.rs` and the fork wording in `ingest.rs` ("author not forked here" → "record below the author's fork seq").
- [ ] **Step 4: Run (PASS)** `cargo test -p p2pass-core --features mem-transport fork`, then `scripts/check.sh` (fmt, clippy `-D warnings`, `cargo test --workspace`, and the `mem-transport` run).
- [ ] **Step 5: Commit** `git commit -m "fix(core): exchange a forked author's common prefix and check Forked frames"`

### Task 1: Re-check this plan's Interfaces against the real core API

Read `docs/superpowers/plans/2026-11-02-phase-1b-execution-notes.md` → Carry-forward to plan 1C first; fold each item into the owning 1C task.

**Files:**
- Modify: this plan file, and `docs/superpowers/plans/2026-10-31-phase-1-index.md` if a signature moved.

- [ ] **Step 1:** Read `crates/core/src/transport.rs`, `node.rs`, `core.rs` (`transport_secret_key`), `lib.rs` exports, and `Cargo.toml` features (`mem-transport`, `test-keystore`, `testutil`).
- [ ] **Step 2:** Compare with every **Interfaces** block below and with the index. List differences (name, parameter, return type, error case).
- [ ] **Step 3:** Fix this plan (and the index) to match the code, or — if the code is wrong against the spec — stop and report to the user. Do not write net-iroh code in this task.
- [ ] **Step 4:** Read docs.rs for iroh 1.4 and iroh-mdns-address-lookup 0.6 and confirm these names, or fix them in this plan: `Endpoint::builder`, `presets::{N0, Minimal, N0DisableRelay}`, `Builder::{secret_key, alpns, relay_mode, address_lookup, clear_ip_transports, bind_addr}`, `Endpoint::{connect, accept, addr, id, set_user_data_for_address_lookup, close}`, `Connection::{open_bi, accept_bi, remote_id, paths, path_events, export_keying_material(output, label, context), close}`, `Path::{is_relay, is_ip, is_selected}`, `PathEvent::{Opened, Closed, Selected, Lagged}`, `RelayMode::{Disabled, Default, Custom}`, `test_utils::{run_relay_server, DnsPkarrServer}`, `MdnsAddressLookup::{builder, subscribe}`, and the maximum `UserData` length (the plan assumes 245 bytes; fix Task 5 if it differs).
- [ ] **Step 5: Commit** `git commit -m "docs(plan): align phase 1c interfaces with core"` (only if something changed).

### Task 2: Crate, endpoint, identity, address hints

**Files:**
- Create: `crates/net-iroh/Cargo.toml`, `crates/net-iroh/src/lib.rs`, `crates/net-iroh/src/hints.rs`, `crates/net-iroh/tests/localhost.rs`
- Modify: root `Cargo.toml` (`members += "crates/net-iroh"`)

**Interfaces:**
- Consumes: `p2pass_core::{Core, PeerId, AddrHint, Transport, TransportError, TResult}`; `Core::transport_secret_key()`.
- Produces:

```rust
pub const ALPN: &[u8] = b"p2pass/sync/1";
pub enum RelayChoice { Default, Disabled, Custom(Vec<iroh::RelayUrl>) }
pub struct IrohConfig {
    pub relay: RelayChoice,           // desktop: Default
    pub mdns: bool,                   // desktop: true
    pub pkarr_dns: bool,              // desktop: true
    pub bind_port: Option<u16>,       // None = ephemeral
    pub direct_upgrade_window: std::time::Duration, // default 10 s (Task 4)
}
impl Default for IrohConfig { /* desktop values: Default relays, mdns and pkarr_dns on, ephemeral port, 10 s */ }
pub struct IrohTransport { /* Endpoint, state */ }
impl IrohTransport {
    pub async fn bind(secret: zeroize::Zeroizing<[u8; 32]>, cfg: IrohConfig) -> anyhow::Result<std::sync::Arc<IrohTransport>>;
    pub async fn close(&self);
}
// hints.rs
pub fn encode_hint(addr: &iroh::EndpointAddr) -> AddrHint;      // ciborium of EndpointAddr's serde form
pub fn decode_hint(h: &AddrHint) -> Option<iroh::EndpointAddr>;  // None for garbage, never panics; keeps ≤ 2 relay URLs, ≤ 8 direct addrs
pub fn cap_addr(addr: iroh::EndpointAddr) -> iroh::EndpointAddr;  // same caps, also applied to discovery results (Task 5)
pub const MAX_RELAY_URLS: usize = 2; pub const MAX_DIRECT_ADDRS: usize = 8; pub const MAX_INBOUND_PER_SOURCE: usize = 4;
```

- `addr_hints()` returns one hint: the endpoint's current `EndpointAddr` (relay URL + at most 4 direct addresses).

- [ ] **Step 1: Write the failing tests** (`tests/localhost.rs`, `RelayChoice::Disabled`, `mdns: false`, `pkarr_dns: false`):

```rust
#[tokio::test] async fn endpoint_id_equals_peer_id_across_restart() {
    let (core, _d) = core_in_tempdir();                       // p2pass-core testutil, InsecureFile keystore
    let t1 = IrohTransport::bind(core.transport_secret_key(), local_cfg()).await.unwrap();
    assert_eq!(t1.local_peer_id(), core.peer_id()); t1.close().await;
    let t2 = IrohTransport::bind(reopen(&core).transport_secret_key(), local_cfg()).await.unwrap();
    assert_eq!(t2.local_peer_id(), core.peer_id());
}
#[tokio::test] async fn connect_accept_echo_with_hint() {}
#[test] fn hint_roundtrip_and_garbage() { assert!(decode_hint(&AddrHint(vec![1, 2, 3])).is_none()); }
#[test] fn hint_caps_relay_and_direct_addresses() { /* hint with 5 relay URLs and 300 direct addrs → 2 and 8 */ }
#[tokio::test] async fn wrong_alpn_is_refused() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh --test localhost`.
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): endpoint bound to the device key"`

### Task 3: `IrohStream`

**Files:**
- Create: `crates/net-iroh/src/stream.rs`

**Interfaces:**
- Produces: `pub struct IrohStream { conn: iroh::endpoint::Connection, send: SendStream, recv: RecvStream, path: Arc<PathState> }` implementing `p2pass_core::Stream` and tokio `AsyncRead`/`AsyncWrite` (delegate to iroh's streams; if they do not implement the tokio traits in 1.4, implement `poll_read`/`poll_write` over their `read`/`write` futures). Before each poll it checks `PathState` (Task 4) and returns `io_error(RelayOnly)` when the policy is violated. `export_keying_material(label, context, out)` calls `conn.export_keying_material(out, label.as_bytes(), context)` — note iroh's argument order `(output, label, context)`. Dropping the stream closes the connection with application code 0.

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn ekm_matches_on_both_ends() {}
#[tokio::test] async fn ekm_differs_between_connections() {}
#[tokio::test] async fn large_frames_cross_intact() { /* 10 × 256 KiB frames via p2pass_core::wire */ }
#[tokio::test] async fn peer_is_remote_endpoint_id() {}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh stream`.
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): QUIC stream with TLS exporter"`

### Task 4: Path policy enforcement

**Files:**
- Create: `crates/net-iroh/src/path.rs`
- Modify: `crates/net-iroh/src/lib.rs` (`connect`, `accept`)

**Interfaces:**
- Produces:

```rust
pub(crate) struct PathState { policy: Option<PathPolicy> /* None on the accepting side */, selected: AtomicU8 /* Direct | Relayed | None */, violated: AtomicBool }
pub(crate) enum PathAction { Continue, Violate }
/// Pure transition used by the watcher; unit-tested without a network.
pub(crate) fn on_event(policy: Option<PathPolicy>, selected_is_relay: bool) -> PathAction;
```

- `connect(peer, hint, policy)`: dial (`hint` decoded, else by id via lookup), check ALPN. `AllowRelay` → open the bi stream now. `DirectOnly` → wait up to `direct_upgrade_window` for a selected path with `is_ip()`; none → close the connection, return `RelayOnly`. No bi stream is opened, so no application data is sent before the path is direct. Then spawn a watcher on `path_events()`: on `Selected` of a relay path under `DirectOnly`, set `violated` and close the connection (→ next read/write `RelayOnly`); emit `TransportEvent::PathChanged`.
- `accept()`: refuse an incoming connection when 4 handshakes from the same source IP are already in flight (`MAX_INBOUND_PER_SOURCE`, SQ31; the counter drops when a handshake completes or fails); accept the connection, `accept_bi`, return `(remote_id, stream)` with `policy: None`; `path()` reports the selected path (core checks it against the vault's own policy, SQ5).

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn policy_table() {
    assert!(matches!(on_event(Some(PathPolicy::DirectOnly), true), PathAction::Violate));
    assert!(matches!(on_event(Some(PathPolicy::DirectOnly), false), PathAction::Continue));
    assert!(matches!(on_event(Some(PathPolicy::AllowRelay), true), PathAction::Continue));
    assert!(matches!(on_event(None, true), PathAction::Continue));
}
#[tokio::test] async fn direct_only_waits_for_upgrade() {
    // local relay (test-utils run_relay_server) + both endpoints with IP transports on localhost,
    // connect via relay-only hint (relay URL, no direct addrs) → Ok, path() == Direct
}
#[tokio::test] async fn accepted_stream_reports_path() {}
#[tokio::test] async fn inbound_limit_per_source() { /* 5 parallel dials from one socket address that stall the handshake → 5th refused; a 6th after one completes succeeds */ }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh path`.
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): DirectOnly path enforcement (ADR 0002)"`

### Task 5: Discovery, topics and events

**Files:**
- Create: `crates/net-iroh/src/discovery.rs`, `crates/net-iroh/src/lan.rs`
- Modify: `crates/net-iroh/src/lib.rs`

**Interfaces:**
- Produces: `join_topic` / `leave_topic` keep a set of topics and publish `user_data = "t=" + comma-joined first 4 bytes of each topic in lowercase hex` via `Endpoint::set_user_data_for_address_lookup` (≤ 245 bytes: `2 + 27 × 8 + 26 = 244`, so at most 27 tags; more vaults → the extra tags are left out and those vaults rely on dialing members by id, SQ3). `events()`: a new `tokio::sync::broadcast` subscription mapped to `TransportEvent` — `PeerSeen { peer, topic }` from mDNS `subscribe()` events (topic = our joined topic whose tag is in the peer's user data, else `None`), `PathChanged` from Task 4 watchers, `ConnectionLost { peer }` when no open connection to that peer remains (count open connections per peer): core ends every session slot of the peer, for all vaults, so never send it for a local close or for the application close of one stream.
- With `mdns: true`, register `MdnsAddressLookup` (advertise on); with `pkarr_dns: true`, the N0 pkarr publish + DNS lookup services. Every discovered `EndpointAddr` passes through `cap_addr`.
- LAN-blocked detection (SQ32), new file `crates/net-iroh/src/lan.rs`: `pub(crate) enum LanState { Unknown, Allowed, Denied }`; `pub(crate) enum Probe { #[cfg(target_os = "macos")] Network, #[cfg(test)] Fake(LanState) }`; `pub(crate) async fn probe(p: &Probe) -> LanState`. The macOS probe uses the Network framework C API (`nw_connection` to the mDNS group `224.0.0.251:5353` over UDP, `nw_path_get_unsatisfied_reason` == `nw_path_unsatisfied_reason_local_network_denied` → `Denied`, Apple TN3179 "Local network privacy and Network framework"). Run it at bind and every 60 s while mDNS is on; emit `TransportEvent::LanBlocked { blocked }` on change. The `TransportEvent` enum in `crates/core/src/transport.rs` gains `LanBlocked { blocked: bool }` (index).

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn user_data_fits_and_truncates() { /* 30 topics → ≤ 245 bytes, 27 tags */ }
#[test] fn discovery_results_are_capped() { /* cap_addr applied to a discovered EndpointAddr with 20 addrs → 8 */ }
#[test] fn lan_denied_maps_to_lan_blocked_event() { /* lan::Probe::Fake(Denied) → TransportEvent::LanBlocked{blocked: true}; Allowed → false */ }
#[cfg(target_os = "macos")] #[test] #[ignore = "needs a signed app with Local Network denied"] fn lan_probe_reports_denied() {}
#[tokio::test] async fn stale_hint_falls_back_to_lookup() {
    // test_utils::DnsPkarrServer; A publishes; B gets a hint with a dead port → connect by id succeeds
}
#[tokio::test] #[ignore = "network"] async fn mdns_discovers_without_hints() { /* PeerSeen with our topic within 10 s */ }
#[tokio::test] async fn one_closed_stream_is_not_connection_lost() { /* two vaults with one peer; the peer ends one session → the other session stays open, no ConnectionLost */ }
#[tokio::test] async fn node_sync_over_iroh_localhost() {
    // two p2pass_core::Node<IrohTransport> on localhost, relay Disabled, paired via invite → entries converge
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh` (then `-- --ignored mdns` on a Mac with multicast).
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): mDNS and pkarr discovery with topic tags (ADR 0021)"`

### Task 6: Relay-only tests (§12 net-iroh)

**Files:**
- Create: `crates/net-iroh/tests/relay.rs`, `scripts/block-udp.sh`

**Interfaces:**
- Consumes: `iroh::test_utils::run_relay_server` (dev-dependency `iroh` with feature `test-utils`), `p2pass_core::Node`.

- [ ] **Step 1: Write the failing tests.** Setup: local relay; endpoint B built with `clear_ip_transports()` so only a relayed path exists; both use `RelayChoice::Custom(local relay)`. A small TCP proxy between B and the relay records every forwarded byte.

```rust
#[tokio::test] async fn relay_only_refused_under_direct_only() {
    assert_eq!(a.connect(b_id, Some(b_hint), PathPolicy::DirectOnly).await.err(), Some(TransportError::RelayOnly));
}
#[tokio::test] async fn nodes_pause_then_sync_after_opt_in_on_both() {
    // paired Nodes; status Paused{relay_only:[B]}; set_allow_relay on A and B; new Login syncs; status InSync
}
#[tokio::test] async fn relay_sees_only_ciphertext() {
    // Login titled "CANARY-5b1e" with password "CANARY-PW-77" synced via relay; proxy bytes contain neither.
    // The relay link is TLS, so this proves only "no plaintext side channel"; the test doc says so.
}
```

- [ ] **Step 2: Run** `cargo test -p p2pass-net-iroh --test relay` — Expected: FAIL, then implement fixes, then PASS.
- [ ] **Step 3: Write `scripts/block-udp.sh on|off`** — loads / flushes a pf anchor `p2pass-test` with `block drop out quick proto udp from any to any port != 53` (needs `sudo`; prints the commands it runs). Used by manual check L3.
- [ ] **Step 4: Commit** `git commit -m "test(net-iroh): relay-only pause and opt-in (§12)"`

### Task 7: Two processes — harness and acceptance

**Files:**
- Create: `crates/net-iroh/src/bin/p2pass-node.rs` (`required-features = ["dev-node"]`), `crates/net-iroh/tests/two_process.rs`, `docs/testing/net-iroh-manual.md`

**Interfaces:**
- Consumes: public `Core` / `Node` API; `KeyStore::InsecureFile` (feature `p2pass-core/test-keystore`, enabled only by `dev-node`).
- Produces: a dev tool, not a product binary:

```
p2pass-node --dir DIR [--relay default|disabled] [--password PW] <command>
  init                         set up the device
  create-vault NAME            prints the vault id
  invite VAULT_ID [--yes]      prints the code, then "SAS 123 456"; --yes allows the first JoinConfirm
  join CODE                    prints "SAS 123 456", then "joined <vault id>"
  put-login VAULT_ID TITLE PW
  list VAULT_ID                prints "title<TAB>username" lines
  allow-relay VAULT_ID on|off  sets the vault's "Allow relayed sync"
  serve [--seconds N]          runs the Node, prints "status <vault> <SyncStatus>" on change
```

`dev-dependencies`: `p2pass-core = { path = "../core", features = ["testutil", "test-keystore", "mem-transport"] }`.

- [ ] **Step 1: Write the failing test** `two_processes_pair_and_sync` (`#[cfg(feature = "dev-node")]`, binary from `env!("CARGO_BIN_EXE_p2pass-node")`, `--relay disabled`): A `init`, `create-vault Shared`, `invite --yes` (background); B `init`, `join CODE` → both print the same SAS; B `serve`; A `put-login … "GitHub" pw1`; within 20 s B `list` shows `GitHub`.
- [ ] **Step 2: Run** `cargo test -p p2pass-net-iroh --features dev-node --test two_process` — Expected: FAIL, implement the binary, then PASS.
- [ ] **Step 3: Write `docs/testing/net-iroh-manual.md`** with exact commands and expected output for: **L1** two Macs on one LAN, router uplink unplugged, `--relay disabled` → sync via mDNS; **L2** two Macs on different networks (one on a phone hotspot), `--relay default` → `status … InSync`, and `RUST_LOG=iroh=debug` shows a selected direct path; **L3** same as L2 with `scripts/block-udp.sh on` on one Mac → `status … Paused`, then `set_allow_relay` via `p2pass-node allow-relay VAULT_ID` on both → `InSync`; **L4** kill and restart one side mid-sync → converges; **L6** note in the file: these runs are from Terminal, which macOS allows automatically (TN3179), so they say nothing about the Local Network permission of the signed app (1D Task 13 D9). **L5** start a `serve` session on a direct path, then `scripts/block-udp.sh on` on one Mac → that session closes within seconds and status becomes `Paused` (§12 "path-change during a session under `DirectOnly` closes the stream"; the automated part is `policy_table` in Task 4).
- [ ] **Step 4: Run** L1–L5 by hand if two Macs are available; record results (date, macOS versions, pass/fail) at the end of the manual file. If they are not available, write "not run" — 1D Task 12 runs them again with the app.
- [ ] **Step 5: Commit** `git commit -m "test(net-iroh): two-process pairing and sync"`
