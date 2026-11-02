# Phase 1C — net-iroh Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement `Transport` / `Stream` on iroh 1.4 in `crates/net-iroh` — direct and LAN paths, `DirectOnly` enforcement with relay-only detection, `AllowRelay` opt-in — and prove that two processes pair and sync over real iroh.

**Architecture:** `IrohTransport` owns one `iroh::Endpoint` whose secret key is the device's Ed25519 key, so `EndpointId == PeerId` (§3.1). Every `connect` opens one QUIC connection with ALPN `p2pass/sync/1` and one bidirectional stream. A per-connection watcher follows iroh's selected path and turns a relayed path under `DirectOnly` into `RelayOnly`. Discovery: pkarr/DNS (internet) and mDNS (LAN), both keyed by endpoint id; topics are short tags in the discovery user data (SQ3).

**Tech Stack:** iroh 1.4.x (1.4.1 checked in Task 1: `Endpoint`, `Connection::paths()` / `path_events()`, `RelayMode`, feature `test-utils` in dev), iroh-mdns-address-lookup 0.6.x (0.6.1 checked), tokio, `p2pass-core`. iroh 1.4 runs on `noq` (n0's multipath fork of quinn): `iroh::endpoint::{SendStream, RecvStream, ConnectionError, ReadError, WriteError, VarInt}` are noq types re-exported by iroh.

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §2 (Reachability, Networking), §2.1, §2.2, §3.1, §12 (net-iroh); ADR 0002, 0003, 0021. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md`.

## Global Constraints

- Rust 1.99.1; package `p2pass-net-iroh`, `license = "GPL-3.0-or-later"`; conventional commits without AI co-author lines.
- Dependencies (checked 2026-11-02, Task 1): `iroh = "1.4"` (1.4.1, `rust-version = 1.91`) and `iroh-mdns-address-lookup = "0.6"` (0.6.1, `rust-version = 1.91`); the highest `rust-version` in their dependency tree is 1.91, so the pinned 1.99.1 builds them. Keep iroh's default features (`tls-ring`, `portmapper`, `metrics`, `fast-apple-datapath`); do not enable `tls-aws-lc-rs`. `fast-apple-datapath` calls the private XNU `sendmsg_x`/`recvmsg_x` on Apple platforms: acceptable for the Developer ID build, re-check before any App Store build (macOS or iOS). Feature `test-utils` goes in `[dev-dependencies]` only: it pulls the relay server and axum, and `iroh::tls::CaTlsConfig::insecure_skip_verify()` exists only with it. A `cargo check` of iroh 1.4.1 with `test-utils` and the mDNS crate used 354 MB of `target/`; test builds need a few GB.
- Keys cross the crate boundary as bytes only: core uses ed25519-dalek 2 / rand 0.8, iroh-base 1.4 uses ed25519-dalek 3 / rand 0.10. `iroh::SecretKey::from_bytes(&seed)` (infallible) and `PeerId(*endpoint_id.as_bytes())` / `iroh::PublicKey::from_bytes(&peer.0)` (fallible: an invalid point → `Unreachable`).
- `p2pass-core` must not depend on iroh; only this crate does (§3, ADR 0003).
- QUIC ALPN `b"p2pass/sync/1"`; mDNS discovery on; DNS/pkarr + relay discovery on (§3.1).
- QUIC transport config (1B carry-forward): finite idle timeout with a shorter keep-alive, so an idle open session stays open and a vanished peer ends every stream to it within a bounded time (the session's live phase and the phase before `Done` have no timeout of their own, final M1). Defaults: `max_idle_timeout` 30 s, `keep_alive_interval` 5 s (iroh's own defaults; set them explicitly). One bidirectional stream per connection: `max_concurrent_bidi_streams(1)`, `max_concurrent_uni_streams(0)` (core starts one task per accepted stream). Built with `QuicTransportConfig::builder()` and passed to `Builder::transport_config`.
- Application data crosses a relay only for a vault with "Allow relayed sync" on (§2, ADR 0002); `RelayMode::Disabled` stays a configuration option (§2.2).
- The transport exposes no key material except `export_keying_material` (ADR 0003).
- Logging (1B carry-forward, S1): never format a `p2pass_core::wire::Msg` with `Debug` (it derives `Debug`) and never log a join frame (`JoinRequest.proof` and `enc_key` are printable). net-iroh logs no stream bytes; the dev harness (Task 7) prints only the fields its output lines name.
- Remote-input limits (§3.1 amended 2026-11-01, SQ31): at most 2 relay URLs and 8 direct addresses per peer from any invite, hint or discovery record (the rest is dropped); at most 4 in-flight inbound connections per source address. iroh's `AddrFilter` filters only what is published, never what a lookup returns, so the caps on discovery results need a wrapper around each lookup service (Task 5). "Source address" of an incoming connection (`Incoming::remote_addr()`): the IP of `IncomingAddr::Ip(addr)`; for `IncomingAddr::Relay { url, endpoint_id }` (the IP is hidden behind the relay) the relay-reported `endpoint_id`. Plan addition, not in the spec: at most 64 in-flight inbound connections in all (core's `HANDSHAKE_LIMIT`), so fresh endpoint ids through a relay are bounded too.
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
8. **A peer vanishes (sleep, cable pulled)** — every stream to it ends with `Timeout` within the idle timeout, while an idle session to a live peer stays open. Tests: Task 3 `vanished_peer_times_out`, `idle_stream_survives_keep_alive`.
9. **Last frame before a close** — a refusal `Hello`, a `Forked` frame or a `Done` written just before the stream is dropped reaches the peer. Test: Task 3 `last_frame_survives_drop`.

---

## File Structure

```
crates/net-iroh/Cargo.toml
crates/net-iroh/src/lib.rs          # IrohTransport, IrohConfig
crates/net-iroh/src/stream.rs       # IrohStream
crates/net-iroh/src/path.rs         # path policy state machine (pure) + watcher task
crates/net-iroh/src/discovery.rs    # topic tags, mDNS events, `Capped` lookup wrapper (SQ31)
crates/net-iroh/src/lan.rs          # macOS Local Network denial probe (SQ32)
crates/net-iroh/src/hints.rs        # AddrHint <-> EndpointAddr, address caps
crates/net-iroh/src/inbound.rs      # in-flight inbound counter per source (SQ31)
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
- [ ] **Step 5: Commit** `git commit -m "docs(plan): align phase 1c interfaces with core and iroh 1.4"` (only if something changed).

**Results (2026-11-02, base `b4a5156`).** The full list is in `.superpowers/sdd/2026-10-31-phase-1c-net-iroh/task-1-report.md`; the fixes are in Tasks 2–7 and in Global Constraints.

- Core and index. `transport.rs`, the `lib.rs` exports, `Node` / `InviteApi` / `JoinSession`, `Core::{peer_id, transport_secret_key}`, `CoreConfig`, `KeyStore::InsecureFile` and the features `mem-transport`, `test-keystore`, `testutil` (= `mem-transport` + `pub mod testutil`) match the index. No cross-plan signature moved, so the index does not change. Facts the old plan text missed, now in the tasks:
  - `testutil` has `core_in(dir) -> (Core, MemoryKeyStore, Arc<AtomicU64>)` and `reopen(dir, &ks) -> Core` (memory key store, manual clock), not `core_in_tempdir()` / `reopen(&core)` (Task 2).
  - The accept loop of the sync manager returns on `Err(Closed)` and sleeps 1 s after any other `accept()` error (Task 4).
  - Core writes a last frame, calls `shutdown()` and drops the stream (`answer_and_close`, `End::Flush`): a drop must not cut that frame (Task 3).
  - The join dials with `addr_hints().first()` only; only the joiner stores a hint (the inviter's, in `peers.addr_hint`); the inviter never has one for the joiner (Tasks 5–6).
  - `PathChanged { peer, .. }` updates the path of every open slot of that peer, and a `DirectOnly` session ends on `Relayed` (Task 4). `p2pass_core::classify` maps an io error without a `TransportError` inside to `Closed` only for `UnexpectedEof` / `BrokenPipe` / `ConnectionReset`, else `Other` (Task 3).
  - `wire::FRAME_LIMIT` is 262,144 bytes (Task 3 test). The join's exporter call is `export_keying_material("p2pass/sas/v1", &vault_id.0, &mut [u8; 32])` (Task 3).
- iroh 1.4.1 and iroh-mdns-address-lookup 0.6.1, read in the crate sources and compiled in a throwaway probe (`cargo check`, Rust 1.99.1). Confirmed as the plan used them: `Endpoint::builder(preset)`, `presets::{Minimal, N0, N0DisableRelay}`, `Builder::{secret_key, alpns, relay_mode, address_lookup, clear_ip_transports}`, `Endpoint::{connect(addr, alpn), accept, addr, id, set_user_data_for_address_lookup(Option<UserData>), close}`, `Connection::{open_bi, accept_bi, remote_id, paths, path_events, export_keying_material(output, label, context), close(VarInt, &[u8])}`, `Path::{is_relay, is_ip, is_selected}`, `PathEvent::{Opened, Closed, Selected, Lagged}`, `RelayMode::{Disabled, Default, Custom}`, `test_utils::{run_relay_server, DnsPkarrServer}`, `MdnsAddressLookup::{builder, subscribe}`, `UserData::MAX_LENGTH == 245` (Task 5 unchanged). Differences, fixed in the tasks:
  - `Builder::bind_addr(addr)` returns `Result<Builder, InvalidSocketAddr>` and replaces the default bind of that address family (Task 2).
  - `RelayMode::Custom` holds an `iroh::RelayMap`, not a URL list (`RelayMode::custom(urls)`; `RelayMap: FromIterator<RelayUrl>`); `RelayMode::Staging` also exists. `RelayChoice::Custom` now holds a `RelayMap` (Task 2).
  - `PathEvent` and each of its variants are `#[non_exhaustive]`: match `PathEvent::Selected { remote_addr, .. }` and add a `_` arm. `Selected` carries `remote_addr: TransportAddr` (`is_relay()` / `is_ip()`). `Path<'_>` borrows the connection and cannot move into a task. iroh selects one path per remote endpoint and applies it to every connection to that endpoint (Task 4).
  - `Endpoint::accept()` yields `Option<Incoming>` (`None` after `close`); `Incoming::{remote_addr() -> IncomingAddr, refuse(), ignore()}`, and awaiting an `Incoming` gives the `Connection`. `IncomingAddr::Relay { url, endpoint_id }` has no IP (Task 4, Global Constraints).
  - The `run_relay_server()` relay (`-> Result<(RelayMap, RelayUrl, Server), _>`) has a self-signed certificate: each endpoint that uses it needs `.ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())` (feature `test-utils`) (Tasks 4–6).
  - `PkarrPublisher` publishes only relay URLs (default `AddrFilter::relay_only()`), and so does `DnsPkarrServer::preset()`: a lookup by id finds a relay URL, never a direct address; with `RelayChoice::Disabled` pkarr finds nothing. `AddrFilter` filters only what is published (Task 5).
  - `MdnsAddressLookup` is built with `builder().build(endpoint.id())` and added with `endpoint.address_lookup()?.add(..)`, so a handle is kept for `subscribe()` (`async`; yields `DiscoveryEvent::{Discovered { endpoint_info, last_updated }, Expired { endpoint_id }}`, `#[non_exhaustive]`, only for passive discoveries and only when a peer's info changed) (Task 5).
  - `SendStream` / `RecvStream` implement tokio `AsyncWrite` / `AsyncRead` (no fallback needed). Their io errors have kind `NotConnected` for a lost connection, which `classify` turns into `Other` (Task 3).
  - `Endpoint::connect` gives up after about 10 s when no address answers (Task 6).

**1B carry-forward** (`2026-11-02-phase-1b-execution-notes.md`, "Carry-forward to plan 1C"):

| # | Item | Owning task | Requirement and test |
|---|---|---|---|
| 0 | N1 fixed in 1B (`97ea081`, `a3c5539`) | — | nothing to do |
| 1 | `ConnectionLost` means no open connection to the peer remains; never for a local close or one stream's application close | Task 5 | count established and dialing connections per peer, network close reasons only; `one_closed_stream_is_not_connection_lost`, `connection_lost_only_when_last_connection_dies` |
| 2 | Finite idle timeout, shorter keep-alive; a vanished peer ends every stream in bounded time (also deferred M1: no pre-`Done` deadline) | Global Constraints, Task 2 (`IrohConfig::{idle_timeout, keep_alive}`), Task 3 | `idle_stream_survives_keep_alive`, `vanished_peer_times_out` |
| 3 | `classify` maps io `TimedOut` to `Other`: raise `io_error(TransportError::Timeout)` on read and connect timeouts; map quinn (noq) errors so `classify` gives a `Transport(_)` error | Task 3 (stream), Task 4 (connect) | `stream_errors_map_to_transport_errors`, `vanished_peer_times_out` |
| 4 | The accepting side's `path()` shows the selected path after the upgrade (the responder checks it once, in `hello()`) | Task 4 | `accepted_stream_reports_direct_after_upgrade` |
| 5 | `PathChanged` for each change of the selected path, per peer | Task 4 | `path_changed_only_for_selected_path` |
| 6 | SQ31 limits, plus a limit on concurrent bi-streams per connection; the per-source limit is what stops a stranger with fresh ids (S4 residual) | Global Constraints, Task 2 (QUIC config), Task 4 | `inbound_limit_per_source`, `bi_streams_per_connection_limited_to_one`, `accept_survives_failed_incoming` |
| 7 | Join relay policy: core checks `path()` once at claim; a path change during the 2-minute dialog is not re-checked | Task 4 (accepted `path()` right at claim), Task 7 (manual file) | `accepted_stream_reports_direct_after_upgrade`; note in `docs/testing/net-iroh-manual.md` |
| 8 | A pair where only one side can dial the other (an incoming dial is refused while this side's own dial is in `connect()`) | Task 6 | `one_way_dial_converges` |
| 9 | A stranger's `Hello` with an unknown topic re-reads the key store; the SQ31 limits control the rate | Task 4 | per-source and total in-flight limits; covered by `inbound_limit_per_source` |
| 10 | `PeerSeen` must mean "newly seen", not each discovery refresh | Task 5 | `peer_seen_only_when_newly_seen` |
| 11 | Never format a `Msg` with `Debug`; never log a join frame | Global Constraints, Task 7 | review item, no test |

### Task 2: Crate, endpoint, identity, address hints

**Files:**
- Create: `crates/net-iroh/Cargo.toml`, `crates/net-iroh/src/lib.rs`, `crates/net-iroh/src/hints.rs`, `crates/net-iroh/tests/localhost.rs`
- Modify: root `Cargo.toml` (`members += "crates/net-iroh"`)

**Interfaces:**
- Consumes: `p2pass_core::{Core, PeerId, AddrHint, Transport, TransportError, TResult}`; `Core::transport_secret_key() -> zeroize::Zeroizing<[u8; 32]>` (the Ed25519 seed); `Core::peer_id()`. Tests: `p2pass_core::testutil::{core_in, reopen}` (`core_in(dir: &Path) -> (Core, MemoryKeyStore, Arc<AtomicU64>)`, `reopen(dir: &Path, ks: &MemoryKeyStore) -> Core`; memory key store, manual clock).
- `Cargo.toml`: `[dependencies]` `p2pass-core = { path = "../core" }`, `iroh = "1.4"`, `iroh-mdns-address-lookup = "0.6"`, `tokio`, `futures`, `zeroize`, `anyhow`, `ciborium`, `tracing`; `[dev-dependencies]` `iroh = { version = "1.4", features = ["test-utils"] }`, `p2pass-core = { path = "../core", features = ["testutil"] }`, `tempfile`. Task 7 adds features to the dev-dependency.
- Produces:

```rust
pub const ALPN: &[u8] = b"p2pass/sync/1";
/// A self-hosted relay list from URLs: `RelayChoice::Custom(iroh::RelayMap::from_iter(urls))`.
pub enum RelayChoice { Default, Disabled, Custom(iroh::RelayMap) }
pub struct IrohConfig {
    pub relay: RelayChoice,           // desktop: Default
    pub mdns: bool,                   // desktop: true
    pub pkarr_dns: bool,              // desktop: true
    pub bind_port: Option<u16>,       // None = ephemeral
    pub direct_upgrade_window: std::time::Duration, // default 10 s (Task 4)
    pub idle_timeout: std::time::Duration,          // default 30 s: QUIC max_idle_timeout
    pub keep_alive: std::time::Duration,            // default 5 s; must be shorter than idle_timeout
}
impl Default for IrohConfig { /* desktop values: Default relays, mdns and pkarr_dns on, ephemeral port, 10 s, 30 s, 5 s */ }
pub struct IrohTransport { /* Endpoint, state */ }
impl IrohTransport {
    pub async fn bind(secret: zeroize::Zeroizing<[u8; 32]>, cfg: IrohConfig) -> anyhow::Result<std::sync::Arc<IrohTransport>>;
    /// `bind` with `extra` applied last to the iroh builder. Tests and the dev harness only: the
    /// local relay's CA (`ca_tls_config`), `DnsPkarrServer::preset()`, a loopback bind.
    #[doc(hidden)]
    pub async fn bind_with(
        secret: zeroize::Zeroizing<[u8; 32]>,
        cfg: IrohConfig,
        extra: impl FnOnce(iroh::endpoint::Builder) -> iroh::endpoint::Builder,
    ) -> anyhow::Result<std::sync::Arc<IrohTransport>>;
    /// Tests and the dev harness: `online()`, `id()`, `addr()`.
    #[doc(hidden)]
    pub fn endpoint(&self) -> &iroh::Endpoint;
    /// `Endpoint::close`: closes every connection with code 0 and waits for the acknowledgements
    /// (about 3 s at most with bad connectivity).
    pub async fn close(&self);
}
// hints.rs
pub fn encode_hint(addr: &iroh::EndpointAddr) -> AddrHint;      // ciborium of EndpointAddr's serde form
pub fn decode_hint(h: &AddrHint) -> Option<iroh::EndpointAddr>;  // None for garbage, never panics; keeps ≤ 2 relay URLs, ≤ 8 IP addrs, drops TransportAddr::Custom
pub fn cap_addr(addr: iroh::EndpointAddr) -> iroh::EndpointAddr;  // same caps, also applied to discovery results (Task 5)
pub const MAX_RELAY_URLS: usize = 2; pub const MAX_DIRECT_ADDRS: usize = 8;
pub const MAX_INBOUND_PER_SOURCE: usize = 4; pub const MAX_INBOUND_TOTAL: usize = 64;   // Task 4
```

- `bind`: `iroh::Endpoint::builder(presets::Minimal)` (crypto provider only: no lookup, relay disabled), then `.secret_key(iroh::SecretKey::from_bytes(&secret))`, `.alpns(vec![ALPN.to_vec()])`, `.relay_mode(..)` (`Default` → `RelayMode::Default`, `Disabled` → `RelayMode::Disabled`, `Custom(map)` → `RelayMode::Custom(map)`), `.transport_config(..)` (Global Constraints: idle timeout, keep-alive, one bi stream, no uni stream). With `bind_port: Some(p)`: `.bind_addr((Ipv4Addr::UNSPECIFIED, p))?` and `.bind_addr_with_opts((Ipv6Addr::UNSPECIFIED, p), BindOpts::default().set_is_required(false))?` (each replaces the default ephemeral bind of its family; both return `Result`). The lookup services come in Task 5. Do not use `presets::N0`: it adds lookups without the SQ31 caps.
- `local_peer_id()` is `PeerId(*endpoint.id().as_bytes())`.
- `addr_hints()` returns one hint: `encode_hint` of the endpoint's current `EndpointAddr` (`Endpoint::addr()`, sync) with at most 1 relay URL and 4 direct addresses. Core's join uses `addr_hints().first()` only. Right after `bind` the address can lack the relay URL (home relay not connected yet); tests that need it await `endpoint().online()` first.
- `connect` dials `EndpointAddr::from_parts(<peer as EndpointId>, <hint addrs>)`: the id inside a hint is ignored, so a hint cannot send a dial to another device. A `PeerId` that is no valid Ed25519 point (`PublicKey::from_bytes` fails) → `Err(Unreachable)`.

- [ ] **Step 1: Write the failing tests** (`tests/localhost.rs`; `local_cfg()` = `RelayChoice::Disabled`, `mdns: false`, `pkarr_dns: false`, `direct_upgrade_window` 2 s; endpoints that connect are bound to loopback with `bind_with(secret, local_cfg(), |b| b.clear_ip_transports().bind_addr("127.0.0.1:0").unwrap())`, so no test traffic leaves the host; Tasks 3–6 use the same helper):

```rust
#[tokio::test] async fn endpoint_id_equals_peer_id_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (core, ks, _clock) = p2pass_core::testutil::core_in(dir.path());
    let t1 = IrohTransport::bind(core.transport_secret_key(), local_cfg()).await.unwrap();
    let peer = core.peer_id();
    assert_eq!(t1.local_peer_id(), peer); t1.close().await; drop(core);
    let core = p2pass_core::testutil::reopen(dir.path(), &ks);
    let t2 = IrohTransport::bind(core.transport_secret_key(), local_cfg()).await.unwrap();
    assert_eq!(t2.local_peer_id(), peer);
}
#[tokio::test] async fn connect_accept_echo_with_hint() {}
#[tokio::test] async fn hint_of_another_peer_cannot_redirect() {
    // B dials A's PeerId with C's hint: Err(_) (the TLS check of A's id fails at C), never a stream whose peer() != A.
}
#[test] fn hint_roundtrip_and_garbage() { assert!(decode_hint(&AddrHint(vec![1, 2, 3])).is_none()); /* and random bytes never panic */ }
#[test] fn hint_caps_relay_and_direct_addresses() { /* hint with 5 relay URLs and 300 direct addrs → 2 and 8; a Custom addr is dropped */ }
#[tokio::test] async fn wrong_alpn_is_refused() { /* a raw iroh endpoint dials with ALPN b"other": its connect fails */ }
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh --test localhost`.
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): endpoint bound to the device key"`

### Task 3: `IrohStream`

**Files:**
- Create: `crates/net-iroh/src/stream.rs`

**Interfaces:**
- Produces: `pub struct IrohStream { conn: iroh::endpoint::Connection, send: iroh::endpoint::SendStream, recv: iroh::endpoint::RecvStream, path: Arc<PathState> }` implementing `p2pass_core::Stream` and tokio `AsyncRead`/`AsyncWrite`, `Send + Unpin`. noq's `RecvStream` / `SendStream` implement the tokio traits (checked in Task 1): delegate to them. `poll_flush` is a no-op there; `poll_shutdown` is `SendStream::finish()`.
- Before each poll it checks `PathState` (Task 4) and returns `io_error(RelayOnly)` when the policy is violated (this check comes first).
- Error mapping (1B carry-forward: `classify` maps an io error without a `TransportError` inside to `Other`, except `UnexpectedEof` / `BrokenPipe` / `ConnectionReset`). noq's io errors carry kind `NotConnected` for a lost connection, so `IrohStream` maps every error itself into `io_error(..)`, through one pure function `fn transport_error(e: &ConnectionError) -> TransportError`, unit-tested:
  - `ConnectionError::TimedOut` → `Timeout` (a vanished peer, after the idle timeout);
  - `ApplicationClosed(_)`, `ConnectionClosed(_)`, `Reset`, `LocallyClosed` → `Closed`;
  - any other (`TransportError(_)`, `VersionMismatch`, `CidsExhausted`; the enum is `#[non_exhaustive]`) → `Other(e.to_string())`.
  - `ReadError::ConnectionLost(c)` and `WriteError::ConnectionLost(c)` → `transport_error(&c)`; `ReadError::Reset(_)`, `ReadError::ClosedStream`, `WriteError::Stopped(_)`, `WriteError::ClosedStream` → `Closed`; `ZeroRttRejected` cannot occur (no 0-RTT) → `Other`.
  - A clean end of the peer's send half stays an end of file (`Ok(0)`), which `wire::read_msg` reports as `Closed`.
- `export_keying_material(label, context, out)` calls `conn.export_keying_material(out, label.as_bytes(), context)` — iroh's argument order is `(output, label, context)`; its `ExportKeyingMaterialError` → `TransportError::Other`. Core's join calls it with label `"p2pass/sas/v1"`, the 32-byte vault id as context and a 32-byte output.
- Drop: core writes a last frame, calls `shutdown()` and drops the stream (`answer_and_close` for a refusal `Hello`, `End::Flush` for `Done` / `Forked`). An immediate `Connection::close` lets the peer drop data it has not read yet. So `Drop` spawns a task on the runtime handle taken when the stream was made: `finish()` the send half if it is not finished, wait for `SendStream::stopped()` (the peer acknowledged all stream data or stopped the stream) for at most 3 s, then `conn.close(VarInt::from_u32(0), b"")`. Without a runtime (shutdown), close at once.

- [ ] **Step 1: Write the failing tests**:

```rust
#[tokio::test] async fn ekm_matches_on_both_ends() { /* label "p2pass/sas/v1", context = 32-byte vault id, 32-byte output */ }
#[tokio::test] async fn ekm_differs_between_connections() {}
#[tokio::test] async fn large_frames_cross_intact() {
    // 10 Msg::Records frames close to wire::FRAME_LIMIT (262,144 bytes), built with
    // wire::pack_records over testutil::record_of_wire_size(60_000) records; both ends write and read at once.
}
#[tokio::test] async fn peer_is_remote_endpoint_id() {}
#[test] fn stream_errors_map_to_transport_errors() {
    // transport_error(TimedOut) == Timeout; ApplicationClosed / Reset / LocallyClosed == Closed;
    // classify(&io_error(..)) of each mapped ReadError / WriteError gives the same TransportError.
}
#[tokio::test] async fn last_frame_survives_drop() {
    // A writes a frame, shutdown(), drops the stream at once → B reads the whole frame, then Closed (end of file).
}
#[tokio::test] async fn idle_stream_survives_keep_alive() {
    // idle_timeout 3 s, keep_alive 1 s on both ends: no byte for 10 s, then a frame still crosses.
}
#[tokio::test] async fn vanished_peer_times_out() {
    // idle_timeout 3 s, keep_alive 1 s. B runs on its own runtime (a std thread); the test shuts that runtime down
    // with Runtime::shutdown_background (no CONNECTION_CLOSE is sent). A's pending read ends within 3 s + 2 s
    // with an error e where classify(&e) == TransportError::Timeout.
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh stream` (the tests live in `src/stream.rs`).
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): QUIC stream with TLS exporter"`

### Task 4: Path policy enforcement

**Files:**
- Create: `crates/net-iroh/src/path.rs`, `crates/net-iroh/src/inbound.rs`
- Modify: `crates/net-iroh/src/lib.rs` (`connect`, `accept`)

**Interfaces:**
- Produces:

```rust
pub(crate) struct PathState { policy: Option<PathPolicy> /* None on the accepting side */, selected: AtomicU8 /* Direct | Relayed | None */, violated: AtomicBool }
pub(crate) enum PathAction { Continue, Violate }
/// Pure transition used by the watcher; unit-tested without a network.
pub(crate) fn on_event(policy: Option<PathPolicy>, selected_is_relay: bool) -> PathAction;
// inbound.rs: pure counter, unit-tested without a network.
pub(crate) enum Source { Ip(std::net::IpAddr), Relayed(iroh::EndpointId) }   // from Incoming::remote_addr()
pub(crate) struct Inbound { /* per-source and total in-flight counts */ }
impl Inbound {
    /// None when MAX_INBOUND_PER_SOURCE of `source` or MAX_INBOUND_TOTAL are in flight.
    pub(crate) fn enter(self: &Arc<Self>, source: Source) -> Option<InboundGuard>;  // the guard's Drop frees the slot
}
```

- Path facts (iroh 1.4, Task 1): iroh selects one path per remote endpoint and applies it to every connection to it. `Connection::path_events()` is a `'static` stream of `PathEvent` (each variant `#[non_exhaustive]`: match `PathEvent::Selected { remote_addr, .. }`, add a `_` arm); `Selected.remote_addr.is_relay()` / `is_ip()` give the kind. On `PathEvent::Lagged { .. }` read `conn.paths()` again and take the path with `is_selected()`. Subscribe to `path_events()` before reading `paths()`, so no change falls between them. `Opened` / `Closed` change nothing.
- `connect(peer, hint, policy)`: dial `EndpointAddr::from_parts(peer, decoded hint addrs)` (Task 2), else by id through the lookups; ALPN is checked by the TLS handshake. Map a connect error: `ConnectionError::TimedOut` inside → `Timeout` (1B carry-forward), anything else → `Unreachable`. `AllowRelay` → open the bi stream now. `DirectOnly` → wait up to `direct_upgrade_window` for a selected path with `is_ip()` (no selected path yet counts as not direct); none → close the connection, return `RelayOnly`. No bi stream is opened before the path is direct, and QUIC sends nothing of a stream before its first write, so no application data crosses the relay. Then spawn a watcher on `path_events()`: on `Selected` of a relay path under `DirectOnly`, set `violated` and close the connection (→ next read/write `RelayOnly`). Residual (spec §3.1 accepts it, "closed on the path-change event"): QUIC packets already in flight when iroh switches paths can be resent over the relay before the watcher closes the connection; they are TLS ciphertext of encrypted records.
- `PathChanged` (1B carry-forward): only on `Selected`, and per peer: net-iroh keeps the last reported `PathKind` of each peer and emits `TransportEvent::PathChanged { peer, path }` only when it changes. Core sends a per-peer report to every open session of that peer and stops each `DirectOnly` session on `Relayed`, so never report an `Opened` / `Closed` path or a path that is not selected. A peer with no open connection left has no last kind; its next connection starts silently from its first `paths()` snapshot.
- `accept()`, in-flight inbound limit (SQ31; 1B carry-forward: fresh peer ids are free, so this limit, not core's per-`PeerId` limit, stops a stranger; it also bounds how often a stranger's `Hello` with an unknown topic makes core re-read the key store):
  - A background task takes each `Incoming` from `Endpoint::accept()` and computes `Source` from `Incoming::remote_addr()` (`IncomingAddr::Ip(addr)` → `addr.ip().to_canonical()`; `IncomingAddr::Relay { endpoint_id, .. }` → `Relayed(endpoint_id)`; the enum is `#[non_exhaustive]`, any other → refuse). When `Inbound::enter` gives no slot, it calls `Incoming::refuse()` (the dialer fails at once).
  - The slot is held from the `Incoming` until the stream is handed to core (`accept()` returns it), or until the handshake, `accept_bi` or the wait fails. `accept_bi` returns only after the dialer's first write, and a `DirectOnly` dialer writes only after its upgrade window, so the `accept_bi` wait is `direct_upgrade_window + 10 s`. After the hand-off, core's limits apply (`HANDSHAKE_LIMIT` 64, 4 per non-member `PeerId`, first frame ≤ 4 KiB within 10 s).
  - `accept()` reads the handed-over streams from a channel. It returns `Err(Closed)` only when the endpoint is closed (`Endpoint::accept()` yields `None`). It never returns an error for one failed incoming connection (wrong ALPN, failed handshake, timeout): core's accept loop sleeps 1 s after any error other than `Closed`, so a stranger could slow every accept.
  - Accepted streams have `policy: None`; `path()` reports the selected path (core checks it against the vault's own policy, SQ5).
  - Accepting side after an upgrade (1B carry-forward): the responder checks `path()` once, in `hello()` (also at claim of a join). The dialer writes only when its own selected path is direct, and this side may select the direct path a moment later. So before the hand-off, when the selected path is a relay path and the connection has an open IP path, wait up to 1 s for `Selected` of an IP path.
  - Known cost: one QUIC connection per stream, and core dials every shared vault of a member at once. A member that shares 5 or more vaults with this device, from one IP address, has the dials above 4 refused while the first 4 are in flight (milliseconds on a LAN, up to the upgrade window on a relay-first path); they succeed on the retry (backoff 0.5–1 s). One connection per peer with many streams would remove this; it changes Tasks 2–4 and is an open decision for the user.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn policy_table() {
    assert!(matches!(on_event(Some(PathPolicy::DirectOnly), true), PathAction::Violate));
    assert!(matches!(on_event(Some(PathPolicy::DirectOnly), false), PathAction::Continue));
    assert!(matches!(on_event(Some(PathPolicy::AllowRelay), true), PathAction::Continue));
    assert!(matches!(on_event(None, true), PathAction::Continue));
}
#[test] fn inbound_counts_per_source_and_total() {
    // 4 guards of Ip(127.0.0.1) → the 5th enter is None; Ip(127.0.0.2) still enters; dropping one guard frees a slot;
    // Relayed(id) counts apart from Ip; 64 in all → None for any source.
}
#[tokio::test] async fn direct_only_waits_for_upgrade() {
    // local relay (iroh::test_utils::run_relay_server; both endpoints with RelayChoice::Custom(relay map) and
    // .ca_tls_config(CaTlsConfig::insecure_skip_verify()) via bind_with) + IP transports on loopback;
    // connect via a relay-only hint (relay URL, no direct addrs) → Ok, path() == Direct
}
#[tokio::test] async fn accepted_stream_reports_direct_after_upgrade() {
    // same setup: B dials A under DirectOnly with a relay-only hint; A's accepted stream has path() == Direct
    // when accept() returns it, and still after A reads B's first frame.
}
#[tokio::test] async fn path_changed_only_for_selected_path() {
    // same setup, AllowRelay, B's hint relay-only: A's events() show at most one PathChanged per change of the selected
    // kind (Relayed then Direct), none for Opened/Closed paths; a second connection to the same peer adds no duplicate.
}
#[tokio::test] async fn inbound_limit_per_source() {
    // 5 IrohTransports on 127.0.0.1 (one source IP) connect to A under AllowRelay and write nothing: 4 are in flight on A,
    // the 5th connect fails (refused); after one of the 4 writes its first bytes and A's accept() returns it,
    // a 6th connect succeeds.
}
#[tokio::test] async fn accept_survives_failed_incoming() {
    // a raw iroh endpoint dials A with ALPN b"other", then 3 more do so; A's accept() returns no error and then
    // returns the next good stream within 1 s.
}
#[tokio::test] async fn bi_streams_per_connection_limited_to_one() {
    // a raw iroh endpoint with ALPN p2pass/sync/1: open_bi + write, then a second open_bi on the same connection
    // does not complete within 1 s, and A's accept() yields exactly one stream.
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh` (the tests live in `src/path.rs` and `src/inbound.rs`).
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): DirectOnly path enforcement (ADR 0002)"`

### Task 5: Discovery, topics and events

**Files:**
- Create: `crates/net-iroh/src/discovery.rs`, `crates/net-iroh/src/lan.rs`
- Modify: `crates/net-iroh/src/lib.rs`

**Interfaces:**
- Produces: `join_topic` / `leave_topic` keep a set of topics and publish `user_data = "t=" + comma-joined first 4 bytes of each topic in lowercase hex` via `Endpoint::set_user_data_for_address_lookup(Some(UserData))` (`UserData: FromStr`, at most `UserData::MAX_LENGTH` = 245 bytes, checked in Task 1; the mDNS TXT entry `user-data=` + 245 bytes is exactly 255): `2 + 27 × 8 + 26 = 244`, so at most 27 tags, in tag order; more vaults → the extra tags are left out and those vaults rely on dialing members by id, SQ3. No topic → `set_user_data_for_address_lookup(None)`.
- `events()`: a new `tokio::sync::broadcast` subscription mapped to `TransportEvent` (a lagging subscriber skips, as in `mem`):
  - `PeerSeen { peer, topic }` from the mDNS `subscribe()` stream (topic = our joined topic whose tag is in the peer's user data, else `None`). 1B carry-forward: `PeerSeen` means "newly seen", not a discovery refresh. iroh-mdns already sends `DiscoveryEvent::Discovered` only for a passive discovery whose `EndpointInfo` changed; net-iroh also keeps the set of peers seen and their matching topic, and emits `PeerSeen` only for a peer not in the set (first sight, or again after `DiscoveryEvent::Expired { endpoint_id }` removed it) or whose matching topic changed. One pure function, `discovery::on_mdns(&mut Seen, joined: &[Topic], ev: DiscoveryEvent) -> Option<TransportEvent>`.
  - `PathChanged` from the Task 4 watchers (selected path only, per peer, on change).
  - `ConnectionLost { peer }` (1B carry-forward): when no connection to that peer remains, counting established connections and dials in progress in `connect()`, and only when the last one ended for a network reason: `ConnectionError::TimedOut`, `Reset`, `ConnectionClosed(_)`, `TransportError(_)` and the other non-application reasons. Never for `LocallyClosed` (a local close or `close()`) or `ApplicationClosed(_)` (the peer dropped one stream, or quit): core ends every session slot of the peer for all vaults, a dial in progress included.
- Lookup services (SQ31 caps on discovery results; `AddrFilter` filters only what is published): a wrapper `struct Capped<T>(T)` implements `iroh::address_lookup::AddressLookup` — `publish` delegates, `resolve` maps each `Item` to `Item::new(EndpointInfo::from_parts(id, EndpointData::new(≤ 2 relay + ≤ 8 IP addrs).with_user_data(..)), item.provenance(), item.last_updated())` (the same caps as `cap_addr`) — and `CappedBuilder<B>(B)` implements `AddressLookupBuilder` for a lookup builder (`into_address_lookup` → `Capped(..)`). Compiled in the Task 1 probe.
  - `pkarr_dns: true`: `.address_lookup(PkarrPublisher::n0_dns())`, `.address_lookup(CappedBuilder(PkarrResolver::n0_dns()))`, `.address_lookup(CappedBuilder(DnsAddressLookup::n0_dns()))` on the builder (what `presets::N0` adds, with the caps). The publisher keeps iroh's default filter `AddrFilter::relay_only()`: a lookup by id finds this device's relay URL, never its IP addresses; with `RelayChoice::Disabled` it finds nothing (LAN: mDNS; internet without relay: the invite hint).
  - `mdns: true`: after `bind`, `let mdns = MdnsAddressLookup::builder().build(endpoint.id())?` (advertise on; needs the tokio runtime), `endpoint.address_lookup()?.add(Capped(mdns.clone()))`, and `mdns.subscribe().await` for `PeerSeen`. A `build` error (no IPv4 and no IPv6 multicast socket) → log it and run without mDNS; internet paths keep working (SQ32).
  - Hints decoded in `connect` already pass through `decode_hint` (Task 2).
- LAN-blocked detection (SQ32), new file `crates/net-iroh/src/lan.rs`: `pub(crate) enum LanState { Unknown, Allowed, Denied }`; `pub(crate) enum Probe { #[cfg(target_os = "macos")] Network, #[cfg(test)] Fake(LanState) }`; `pub(crate) async fn probe(p: &Probe) -> LanState`. The macOS probe uses the Network framework C API (`nw_connection` to the mDNS group `224.0.0.251:5353` over UDP, `nw_path_get_unsatisfied_reason` == `nw_path_unsatisfied_reason_local_network_denied` → `Denied`, Apple TN3179 "Local network privacy and Network framework"). Run it at bind and every 60 s while mDNS is on; emit `TransportEvent::LanBlocked { blocked }` on change. `TransportEvent::LanBlocked { blocked: bool }` already exists in `crates/core/src/transport.rs` (1B); the sync manager turns it into `CoreEvent::LanBlocked` and `Node::lan_blocked()`. No core change.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn user_data_fits_and_truncates() { /* 30 topics → ≤ 245 bytes, 27 tags, parses as UserData */ }
#[tokio::test] async fn discovery_results_are_capped() {
    // Capped(iroh::address_lookup::MemoryLookup holding an EndpointInfo with 5 relay URLs and 20 IP addrs)
    // .resolve(id) yields 2 relay URLs and 8 IP addrs, user data kept.
}
#[test] fn peer_seen_only_when_newly_seen() {
    // on_mdns: Discovered(P, tag of T) → PeerSeen{P, Some(T)}; the same again → None; Discovered(P, other addrs) → None;
    // Expired(P) → None, then Discovered(P) → PeerSeen again; Discovered(Q, no tag) → PeerSeen{Q, None}.
}
#[test] fn lan_denied_maps_to_lan_blocked_event() { /* lan::Probe::Fake(Denied) → TransportEvent::LanBlocked{blocked: true}; Allowed → false */ }
#[cfg(target_os = "macos")] #[test] #[ignore = "needs a signed app with Local Network denied"] fn lan_probe_reports_denied() {}
#[tokio::test] async fn stale_hint_falls_back_to_lookup() {
    // iroh::test_utils::DnsPkarrServer::run() + a local relay; A and B with RelayChoice::Custom(relay) and
    // bind_with(.. b.preset(dns.preset()).ca_tls_config(insecure_skip_verify())); A publishes (dns.on_endpoint(&a_id, 10 s));
    // the record holds A's relay URL only (relay_only filter). B connects with a hint whose only address is a dead
    // loopback port: AllowRelay → Ok; DirectOnly → Ok after the upgrade, path() == Direct.
}
#[tokio::test] #[ignore = "network"] async fn mdns_discovers_without_hints() { /* PeerSeen with our topic within 10 s */ }
#[tokio::test] async fn one_closed_stream_is_not_connection_lost() { /* two vaults with one peer; the peer ends one session → the other session stays open, no ConnectionLost */ }
#[tokio::test] async fn connection_lost_only_when_last_connection_dies() {
    // A↔B, one connection: B drops its stream (ApplicationClosed) → no ConnectionLost on A; A closes a stream itself
    // (LocallyClosed) → none. A new connection, then B vanishes as in Task 3 vanished_peer_times_out → exactly one
    // ConnectionLost { peer: B } on A, after the idle timeout.
}
#[tokio::test] async fn node_sync_over_iroh_localhost() {
    // two p2pass_core::Node<IrohTransport> on loopback, relay Disabled, mdns and pkarr off; paired via invite
    // (B joins with A's code: the invite hint is A's addr_hints()[0]; both SAS equal) → entries converge.
    // Only B stores a hint (A's); A's dials to B may fail (no address) — B's session carries the vault.
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh` (then `-- --ignored mdns` on a Mac with multicast).
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): mDNS and pkarr discovery with topic tags (ADR 0021)"`

### Task 6: Relay-only tests (§12 net-iroh)

**Files:**
- Create: `crates/net-iroh/tests/relay.rs`, `scripts/block-udp.sh`

**Interfaces:**
- Consumes: `iroh::test_utils::run_relay_server() -> Result<(RelayMap, RelayUrl, Server), _>` (dev-dependency `iroh` with feature `test-utils`; keep the `Server` alive for the test), `iroh::tls::CaTlsConfig::insecure_skip_verify()`, `p2pass_core::Node`.

- [ ] **Step 1: Write the failing tests.** Setup: local relay and a small TCP proxy in front of its HTTPS address that records every forwarded byte. Both endpoints use `RelayChoice::Custom(RelayMap::from_iter([proxy_url]))` with `proxy_url = https://127.0.0.1:<proxy port>` (relayed data travels over this HTTPS link; the relay's QUIC port does only address discovery), and `bind_with(.., |b| b.ca_tls_config(CaTlsConfig::insecure_skip_verify()) ..)` (self-signed relay certificate). Endpoint B is built with `clear_ip_transports()`, so only a relayed path exists. Wait for `endpoint().online()` on both before an address is taken. `direct_upgrade_window` 2 s. The Node tests pair with `p2pass_core::testutil::paired_cores` (a join cannot run here: it is always `DirectOnly`, and B has no direct path), so no hint is stored; both endpoints also apply `DnsPkarrServer::preset()` (via `bind_with`), so a dial by id finds the peer's relay URL.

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
#[tokio::test] async fn one_way_dial_converges() {
    // 1B carry-forward: only one side can dial. Nodes on loopback paired with testutil::paired_cores, relay
    // Disabled, mdns and pkarr off, both vaults DirectOnly. Each Node runs on a test-side `Steer<IrohTransport>` (implements Transport by
    // delegation and replaces the addr_hint of connect): the higher-id side H gets the lower-id side L's real
    // hint; L gets a hint for H that points at a bound UDP socket that never reads, so each dial of L stalls
    // in connect() until iroh gives up (about 10 s; core's limit is NETWORK_WAIT, 30 s) and L refuses H's
    // incoming Hello meanwhile (simultaneous-dial rule). Assert: a Login saved on L reaches H and one saved
    // on H reaches L within 60 s; both statuses end InSync.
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

`dev-dependencies`: `p2pass-core = { path = "../core", features = ["testutil", "test-keystore", "mem-transport"] }` (`testutil` already enables `mem-transport`). The `dev-node` feature enables `p2pass-core/test-keystore` for the binary (`KeyStore::InsecureFile(dir)`, `CoreConfig { db_path, keystore, kdf, clock: Clock::System, device_name }`). The binary prints only the fields its output lines name: never a `Msg`, a join frame or an invite secret other than the code that `invite` prints (Global Constraints).

- [ ] **Step 1: Write the failing test** `two_processes_pair_and_sync` (`#[cfg(feature = "dev-node")]`, binary from `env!("CARGO_BIN_EXE_p2pass-node")`, `--relay disabled`): A `init`, `create-vault Shared`, `invite --yes` (background); B `init`, `join CODE` → both print the same SAS; B `serve`; A `put-login … "GitHub" pw1`; within 20 s B `list` shows `GitHub`.
- [ ] **Step 2: Run** `cargo test -p p2pass-net-iroh --features dev-node --test two_process` — Expected: FAIL, implement the binary, then PASS.
- [ ] **Step 3: Write `docs/testing/net-iroh-manual.md`** with exact commands and expected output for: **L1** two Macs on one LAN, router uplink unplugged, `--relay disabled` → sync via mDNS; **L2** two Macs on different networks (one on a phone hotspot), `--relay default` → `status … InSync`, and `RUST_LOG=iroh=debug` shows a selected direct path; **L3** same as L2 with `scripts/block-udp.sh on` on one Mac → `status … Paused`, then `set_allow_relay` via `p2pass-node allow-relay VAULT_ID` on both → `InSync`; **L4** kill and restart one side mid-sync → converges; **L6** note in the file: these runs are from Terminal, which macOS allows automatically (TN3179), so they say nothing about the Local Network permission of the signed app (1D Task 13 D9). Also note in the file (1B carry-forward): the inviter checks the join stream's path once, when it claims the request; a path change during the 2-minute confirm dialog is not checked again (1B ruling: metadata only). **L5** start a `serve` session on a direct path, then `scripts/block-udp.sh on` on one Mac → that session closes within seconds and status becomes `Paused` (§12 "path-change during a session under `DirectOnly` closes the stream"; the automated part is `policy_table` in Task 4).
- [ ] **Step 4: Run** L1–L5 by hand if two Macs are available; record results (date, macOS versions, pass/fail) at the end of the manual file. If they are not available, write "not run" — 1D Task 12 runs them again with the app.
- [ ] **Step 5: Commit** `git commit -m "test(net-iroh): two-process pairing and sync"`
