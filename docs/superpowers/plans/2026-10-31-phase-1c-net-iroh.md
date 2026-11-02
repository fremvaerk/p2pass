# Phase 1C — net-iroh Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement `Transport` / `Stream` on iroh 1.4 in `crates/net-iroh` — direct and LAN paths, `DirectOnly` enforcement with relay-only detection, `AllowRelay` opt-in — and prove that two processes pair and sync over real iroh.

**Architecture:** `IrohTransport` owns one `iroh::Endpoint` whose secret key is the device's Ed25519 key, so `EndpointId == PeerId` (§3.1). Connection model (review round 1, I1): one QUIC connection with ALPN `p2pass/sync/1` per (peer, `PathPolicy`) per direction, with many bidirectional streams on it — one stream per core session or join, at most 32 open at once (core's member handshake cap, `HANDSHAKE_LIMIT / 2`). `connect(peer, hint, policy)` reuses this side's open outgoing connection for (peer, policy), else dials one (one dial for many concurrent calls); `accept()` hands over every stream a peer opens on its connections to this side. After a simultaneous dial two devices hold two connections per policy (this side's outgoing one for its dials, the incoming one for the peer's); that is allowed, there is no dedupe. Dropping a stream does not close its connection; a connection closes 60 s after its last stream ended, or 60 s after it was made if it never had a stream (on both sides), or when the peer goes; the accepting side closes a connection that got no first stream earlier, after `direct_upgrade_window + 10 s`. So the stream-less `DirectOnly` connection of a dial that ended `RelayOnly` lives until the peer closes it (about 20 s); if an IP path is selected on it before that, the transport reports `PathChanged { Direct }`, and core's 5-minute relay-only expiry (Task 1a) is the retry backstop. Why: core dials every vault shared with a member at once, so one connection per stream would meet the SQ31 limit of 4 in-flight connections per source address (the 1B N1 problem again); with this model a member needs at most 2 connections to this side. A per-connection watcher follows iroh's selected path: on a relayed path it closes a `DirectOnly` outgoing connection (its streams fail with `RelayOnly`) while an `AllowRelay` connection and its streams go on, and it reports the per-peer path to core (`PathChanged`). Discovery: pkarr/DNS (internet) and mDNS (LAN), both keyed by endpoint id; topics are short tags in the discovery user data (SQ3).

**Tech Stack:** iroh 1.4.x (1.4.1 checked in Task 1: `Endpoint`, `Connection::paths()` / `path_events()`, `RelayMode`, feature `test-utils` in dev), iroh-mdns-address-lookup 0.6.x (0.6.1 checked), tokio, `p2pass-core`. iroh 1.4 runs on `noq` (n0's multipath fork of quinn): `iroh::endpoint::{SendStream, RecvStream, ConnectionError, ReadError, WriteError, VarInt, IdleTimeout}` are noq types re-exported by iroh.

**Spec:** `docs/superpowers/specs/2026-08-23-p2pass-design.md` §2 (Reachability, Networking), §2.1, §2.2, §3.1, §12 (net-iroh); ADR 0002, 0003, 0021. Cross-plan API: `docs/superpowers/plans/2026-10-31-phase-1-index.md`.

## Global Constraints

- Rust 1.99.1; package `p2pass-net-iroh`, `license = "GPL-3.0-or-later"`; conventional commits without AI co-author lines.
- Dependencies (checked 2026-11-02, Task 1): `iroh = "1.4"` (1.4.1, `rust-version = 1.91`) and `iroh-mdns-address-lookup = "0.6"` (0.6.1, `rust-version = 1.91`); the highest `rust-version` in their dependency tree is 1.91, so the pinned 1.99.1 builds them. Keep iroh's default features (`tls-ring`, `portmapper`, `metrics`, `fast-apple-datapath`); do not enable `tls-aws-lc-rs`. `fast-apple-datapath` calls the private XNU `sendmsg_x`/`recvmsg_x` on Apple platforms (see "Carry-forward to plan 1D" at the end). Feature `test-utils` goes in `[dev-dependencies]` only: it pulls the relay server and axum, and `iroh::tls::CaTlsConfig::insecure_skip_verify()` exists only with it. A `cargo check` of iroh 1.4.1 with `test-utils` and the mDNS crate used 354 MB of `target/`; test builds need a few GB.
- Keys cross the crate boundary as bytes only: core uses ed25519-dalek 2 / rand 0.8, iroh-base 1.4 uses ed25519-dalek 3 / rand 0.10. `iroh::SecretKey::from_bytes(&seed)` (infallible) and `PeerId(*endpoint_id.as_bytes())` / `iroh::PublicKey::from_bytes(&peer.0)` (fallible: an invalid point → `Unreachable`).
- `p2pass-core` must not depend on iroh; only this crate does (§3, ADR 0003).
- QUIC ALPN `b"p2pass/sync/1"`; mDNS discovery on; DNS/pkarr + relay discovery on (§3.1).
- QUIC transport config, built with `QuicTransportConfig::builder()` and passed to `Builder::transport_config`: `.max_idle_timeout(Some(cfg.idle_timeout.try_into()?))` (`IdleTimeout: TryFrom<Duration>`, error `VarIntBoundsExceeded`), `.keep_alive_interval(cfg.keep_alive)` (a `Duration`), `.max_concurrent_bidi_streams(VarInt::from_u32(32))`, `.max_concurrent_uni_streams(VarInt::from_u32(0))`. Defaults `idle_timeout` 30 s and `keep_alive` 5 s (iroh's own values; set them explicitly). 1B carry-forward: the finite idle timeout with a shorter keep-alive keeps an idle open session open and ends every stream to a vanished peer within a bounded time (the session's live phase and the phase before `Done` have no timeout of their own, final M1); a peer that stops reading but keeps the stream open is bounded by the write-stall timeout (Task 3). 32 bidirectional streams per connection: core starts one task per accepted stream and allows a member at most `HANDSHAKE_LIMIT / 2` = 32 streams in their first-frame phase. Known limit: more than 32 open sessions of one policy between two devices (more than 32 shared vaults) — the extra `open_bi` waits until a stream ends and core's `NETWORK_WAIT` (30 s) ends that dial.
- Application data crosses a relay only for a vault with "Allow relayed sync" on (§2, ADR 0002); `RelayMode::Disabled` stays a configuration option (§2.2).
- The transport exposes no key material except `export_keying_material` (ADR 0003). `iroh::Endpoint::secret_key()` is public, so `IrohTransport::endpoint()` and `IrohTransport::bind_with` exist only with the cargo feature `test-support` (`#[cfg(any(test, feature = "test-support"))]`), which only the crate's own dev-dependency self-reference and the `dev-node` feature turn on; `p2pass-desktop` never does.
- Logging (1B carry-forward, S1): never format a `p2pass_core::wire::Msg` with `Debug` (it derives `Debug`) and never log a join frame (`JoinRequest.proof` and `enc_key` are printable). net-iroh logs no stream bytes; the dev harness (Task 7) prints only the fields its output lines name.
- Remote-input limits (§3.1 amended 2026-11-01, SQ31, SQ45):
  - Addresses: at most 2 relay URLs and 8 direct addresses per peer from any discovery record, and 1 relay URL and 4 direct addresses in this device's own hint; the rest is dropped. Preference order before the cap: public IPv4 (this includes QAD and port-mapped addresses), then private IPv4 (10/8, 172.16/12, 192.168/16, 100.64/10), then IPv6 (global, then unique-local fc00::/7); never link-local (169.254/16, fe80::/10), unspecified or multicast; loopback (127/8, ::1) only when `IrohConfig::allow_loopback` is on (localhost tests). Equal ranks keep their input order. iroh's `AddrFilter` filters only what is published, never what a lookup returns, so discovery results go through a wrapper around each lookup service (Task 5).
  - Inbound: at most 4 in-flight inbound connections per source address. The source of an `Incoming` (`Incoming::remote_addr()`) is the IP of `IncomingAddr::Ip(addr)` — an IPv4 address in full, an IPv6 address by its /64 prefix (one host or LAN gets a whole /64, so a full IPv6 address would give a stranger 2^64 sources) — counted only after address validation (`Incoming::retry()` when `remote_addr_validated()` is false, so a spoofed source IP cannot fill another host's slots); for `IncomingAddr::Relay { url, endpoint_id }` the IP is hidden behind the relay, and the source is the relay-reported `endpoint_id` (SQ45). In-flight totals are kept apart: at most 64 from IP sources and at most 64 from relayed sources, so strangers through a relay cannot block LAN connections. A legitimate peer has at most 2 connections to this side (one per policy), so the limit of 4 does not depend on the number of shared vaults.
  - Open incoming connections (controller ruling, fix round 1; plan addition, not in the spec): at most 8 per source (in flight and established together; same source key as above), and in all at most 128 from IP sources and at most 128 from relayed sources (kept apart, so a relayed stranger with free endpoint ids cannot hold the slots that LAN members need, review round 2). Above any cap the new `Incoming` is refused (`Incoming::refuse()`) before any stream is accepted. The counts are RAII guards that drop when the connection closes. Known limits (accepted): more than 4 member devices behind one public IP (each with up to 2 connections to this device) meet the per-source cap, and the fifth device's dials are refused until a connection of the others closes; the connections of a peer that crashed or was killed stay counted until the QUIC idle timeout (30 s) closes them, so several quick restarts from one IP can reach the per-source cap for that time.
- macOS Local Network permission (§3.1 amended, SQ32): a denial is detected and reported as `TransportEvent::LanBlocked { blocked: true }`; internet paths keep working. Command-line tools run from Terminal are allowed automatically (Apple TN3179, "macOS considerations"), so the tests in this plan do not prove the signed app — 1D Task 13 does.
- Tests: network-dependent tests that need multicast or the public internet are `#[ignore = "network"]` and listed in the manual checklist; everything else runs on localhost in `cargo test`. Tests that must see a path upgrade use `direct_upgrade_window` 10 s (iroh's own `test_paths_watcher` allows 10 s for it); only `relay_only_refused_under_direct_only` uses 2 s, because there the window must run out, and `relay_only_connection_reports_direct_later` uses 0, because its `connect` must return before the upgrade. Every `endpoint().online()` in a test is wrapped in `tokio::time::timeout(10 s, ..)`.
- `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass after every task.

## Review Focus

1. **Hole punching takes a few seconds** — iroh often starts on the relay path and upgrades to direct; `DirectOnly` must wait for the upgrade window instead of failing on the first relayed path, and must send no application data before the path is direct. Test: Task 4 `direct_only_waits_for_upgrade`.
2. **UDP blocked (strict corporate network)** — only a relay path exists; `connect(.., DirectOnly)` returns `RelayOnly` within the window, and the vault shows `Paused`. Test: Task 6 `relay_only_refused_under_direct_only`.
3. **App restart** — the endpoint id stays the device `PeerId`, so peers that stored it can dial again. Test: Task 2 `endpoint_id_equals_peer_id_across_restart`.
4. **Invite with stale address hints** (the inviter's IP changed) — `connect` falls back to lookup by endpoint id. Test: Task 5 `stale_hint_falls_back_to_lookup`.
5. **Same Wi-Fi, no internet** — mDNS alone finds the peer and sync runs. Test: Task 5 `mdns_discovers_without_hints` (`#[ignore = "network"]`, manual checklist item L1).
6. **A crafted invite or discovery record with hundreds of addresses** — only 2 relay URLs and 8 direct addresses are used, in the preference order. Test: Task 2 `hint_caps_and_orders_addresses`.
7. **A LAN host opens many connections at once, or keeps many open** — the fifth in-flight inbound connection from one source IP is refused, and so is the ninth open one; others still connect; a member that shares many vaults uses one connection per policy, so none of its dials is refused. Tests: Task 4 `inbound_limit_per_source`, `open_connections_per_source_are_capped`, Task 2 `streams_share_one_connection_per_policy`.
8. **A peer vanishes (sleep, cable pulled), or stops reading** — every stream to it ends with `Timeout` within the idle timeout (vanished) or the write-stall timeout (not reading), while an idle session to a live peer stays open. Tests: Task 3 `vanished_peer_times_out`, `stalled_reader_times_out_writer`, `idle_stream_survives_keep_alive`.
9. **Last frame before a close** — a refusal `Hello`, a `Forked` frame or a `Done` written just before the stream is dropped reaches the peer, and the connection stays open for the other sessions. Test: Task 3 `last_frame_survives_drop`.
10. **Relay-only off the LAN** — no `VaultsChanged`, `PeerSeen` or `PathChanged { Direct }` may ever come, so a relay-only peer must still be tried again. Tests: Task 4 `relay_only_connection_reports_direct_later`, Task 1a `relay_only_mark_expires_after_five_minutes`.
11. **Only one side can dial** — a dial that stalls in `connect()` must not lock out the peer's incoming dial. Tests: Task 1a `incoming_hello_wins_over_a_dial_still_in_connect`, Task 6 `one_way_dial_converges`.

---

## File Structure

```
crates/core/src/sync/manager.rs     # Task 1a only: relay-only retry, simultaneous-dial rule, topic cache
crates/net-iroh/Cargo.toml
crates/net-iroh/src/lib.rs          # IrohTransport, IrohConfig, Transport impl
crates/net-iroh/src/conn.rs         # connection pool per (peer, policy), stream counts, idle close, per-peer connection guards
crates/net-iroh/src/stream.rs       # IrohStream
crates/net-iroh/src/path.rs         # path policy state machine (pure) + watcher task
crates/net-iroh/src/discovery.rs    # topic tags, mDNS events, `Capped` lookup wrapper (SQ31)
crates/net-iroh/src/lan.rs          # macOS Local Network denial probe (SQ32)
crates/net-iroh/src/hints.rs        # AddrHint wire format v1, address preference and caps
crates/net-iroh/src/inbound.rs      # in-flight inbound counter per source (SQ31, SQ45)
crates/net-iroh/src/bin/p2pass-node.rs   # dev-only two-process harness (feature dev-node)
crates/net-iroh/tests/localhost.rs
crates/net-iroh/tests/relay.rs
crates/net-iroh/tests/two_process.rs
scripts/block-udp.sh                # pf anchor on/off for manual relay-only checks
docs/testing/net-iroh-manual.md     # manual checklist L1–L6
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

**Results (2026-11-02, base `b4a5156`, commit `82d4e45`; review round 1 in the next commit).** The full list is in `.superpowers/sdd/2026-10-31-phase-1c-net-iroh/task-1-report.md`; the fixes are in Tasks 1a–7 and in Global Constraints.

- Core and index. `transport.rs`, the `lib.rs` exports, `Node` / `InviteApi` / `JoinSession`, `Core::{peer_id, transport_secret_key}`, `CoreConfig`, `KeyStore::InsecureFile` and the features `mem-transport`, `test-keystore`, `testutil` (= `mem-transport` + `pub mod testutil`) match the index. No cross-plan signature moved. Facts the old plan text missed, now in the tasks:
  - `testutil` has `core_in(dir) -> (Core, MemoryKeyStore, Arc<AtomicU64>)` and `reopen(dir, &ks) -> Core` (memory key store, manual clock), not `core_in_tempdir()` / `reopen(&core)` (Task 2).
  - The accept loop of the sync manager returns on `Err(Closed)` and sleeps 1 s after any other `accept()` error (Tasks 2, 4).
  - Core writes a last frame, calls `shutdown()` and drops the stream (`answer_and_close`, `End::Flush`): a drop must not cut that frame (Task 3).
  - The join dials with `addr_hints().first()` only; only the joiner stores a hint (the inviter's, in `peers.addr_hint`); the inviter never has one for the joiner (Tasks 5–6).
  - `PathChanged { peer, .. }` updates the path of every open slot of that peer, and a `DirectOnly` session ends on `Relayed` (Task 4). `p2pass_core::classify` maps an io error without a `TransportError` inside to `Closed` only for `UnexpectedEof` / `BrokenPipe` / `ConnectionReset`, else `Other` (Task 3).
  - `wire::FRAME_LIMIT` is 262,144 bytes (Task 3 test). The join's exporter call is `export_keying_material("p2pass/sas/v1", &vault_id.0, &mut [u8; 32])` (Task 2).
  - Review round 1 found three core rules that a real transport makes wrong; Task 1a changes them: a relay-only mark has no retry without a trigger (off the LAN none comes), an incoming `Hello` is refused while this side's own dial still stalls in `connect()`, and an unknown topic in a stranger's `Hello` re-reads the key store.
- iroh 1.4.1 and iroh-mdns-address-lookup 0.6.1, read in the crate sources and compiled in throwaway probes (`cargo check`, Rust 1.99.1). Confirmed as the plan used them: `Endpoint::builder(preset)`, `presets::{Minimal, N0, N0DisableRelay}`, `Builder::{secret_key, alpns, relay_mode, address_lookup, clear_ip_transports}`, `Endpoint::{connect(addr, alpn), accept, addr, id, set_user_data_for_address_lookup(Option<UserData>), close}`, `Connection::{open_bi, accept_bi, remote_id, paths, path_events, export_keying_material(output, label, context), close(VarInt, &[u8])}`, `Path::{is_relay, is_ip, is_selected}`, `PathEvent::{Opened, Closed, Selected, Lagged}`, `RelayMode::{Disabled, Default, Custom}`, `test_utils::{run_relay_server, DnsPkarrServer}`, `MdnsAddressLookup::{builder, subscribe}`, `UserData::MAX_LENGTH == 245` (Task 5 unchanged). Differences, fixed in the tasks:
  - `Builder::bind_addr(addr)` returns `Result<Builder, InvalidSocketAddr>` and replaces the default bind of that address family (Task 2).
  - `RelayMode::Custom` holds an `iroh::RelayMap`, not a URL list (`RelayMode::custom(urls)`; `RelayMap: FromIterator<RelayUrl>`); `RelayMode::Staging` also exists. `RelayChoice::Custom` now holds a `RelayMap` (Task 2).
  - `PathEvent` and each of its variants are `#[non_exhaustive]`: match `PathEvent::Selected { remote_addr, .. }` and add a `_` arm. `Selected` carries `remote_addr: TransportAddr` (`is_relay()` / `is_ip()`). `Path<'_>` borrows the connection and cannot move into a task. iroh selects one path per remote endpoint and applies it to every connection to that endpoint (Task 4).
  - `Endpoint::accept()` yields `Option<Incoming>` (`None` after `close`); `Incoming::{remote_addr() -> IncomingAddr, remote_addr_validated(), retry(), refuse(), ignore()}`, and awaiting an `Incoming` gives the `Connection`. `IncomingAddr::Relay { url, endpoint_id }` has no IP (Task 4, Global Constraints, SQ45).
  - The `run_relay_server()` relay (`-> Result<(RelayMap, RelayUrl, Server), _>`) has a self-signed certificate: each endpoint that uses it needs `.ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())` (feature `test-utils`) (Tasks 4–6).
  - `PkarrPublisher` publishes only relay URLs (default `AddrFilter::relay_only()`), and so does `DnsPkarrServer::preset()`: a lookup by id finds a relay URL, never a direct address; with `RelayChoice::Disabled` pkarr finds nothing. `AddrFilter` filters only what is published (Task 5).
  - `MdnsAddressLookup` is built with `builder().build(endpoint.id())` and added with `endpoint.address_lookup()?.add(..)`, so a handle is kept for `subscribe()` (`async`; yields `DiscoveryEvent::{Discovered { endpoint_info, last_updated }, Expired { endpoint_id }}`, `#[non_exhaustive]`, only for passive discoveries and only when a peer's info changed) (Task 5).
  - `SendStream` / `RecvStream` implement tokio `AsyncWrite` / `AsyncRead` (no fallback needed). Their io errors have kind `NotConnected` for a lost connection, which `classify` turns into `Other` (Task 3). `ConnectError::{Connect, Connecting, Connection}` carries a `ConnectionError` in `Connection { source, .. }` and in `Connecting { source: ConnectingError::ConnectionError { source, .. }, .. }` (Task 3).
  - A dial to an address that never answers ends at the QUIC handshake timeout, at most `max_idle_timeout` (30 s by default); iroh's own comment names 10 s only for "no reachable address" (Task 6).

**1B carry-forward** (`2026-11-02-phase-1b-execution-notes.md`, "Carry-forward to plan 1C"):

| # | Item | Owning task | Requirement and test |
|---|---|---|---|
| 0 | N1 fixed in 1B (`97ea081`, `a3c5539`) | — | nothing to do; the connection model keeps it fixed (a member needs at most 2 connections, Architecture) |
| 1 | `ConnectionLost` means no open connection to the peer remains; never for a local close or one stream's application close | Task 5 | RAII guards per peer for dials in progress and for connections of both directions and all policies; emitted only when the last connection closes with an error; `one_closed_stream_is_not_connection_lost`, `connection_lost_only_when_last_connection_dies`, `conn_guards_are_raii` |
| 2 | Finite idle timeout, shorter keep-alive; every stream to a vanished peer ends in bounded time, also when the peer stops reading but keeps the stream open (deferred M1: no pre-`Done` deadline) | Global Constraints, Task 2 (`IrohConfig::{idle_timeout, keep_alive, write_stall}`), Task 3 | `idle_stream_survives_keep_alive`, `vanished_peer_times_out`, `stalled_reader_times_out_writer` |
| 3 | `classify` maps io `TimedOut` to `Other`: raise `io_error(TransportError::Timeout)` on read and connect timeouts; map quinn (noq) errors so `classify` gives a `Transport(_)` error | Task 3 | `stream_errors_map_to_transport_errors` (stream and connect errors, and `RelayOnly` after a violation) |
| 4 | The accepting side's `path()` shows the selected path after the upgrade (the responder checks it once, in `hello()`) | Task 4 | `accepted_stream_reports_direct_after_upgrade` |
| 5 | `PathChanged` for each change of the selected path, per peer | Task 4 | `path_changed_only_for_selected_path`, `relay_only_connection_reports_direct_later` |
| 6 | SQ31 limits, plus a limit on concurrent bi-streams per connection; the per-source limit is what stops a stranger with fresh ids (S4 residual) | Global Constraints, Task 2 (pool, 32 streams), Task 4 | `streams_share_one_connection_per_policy`, `inbound_limit_per_source`, `open_connections_per_source_are_capped`, `inbound_counts_per_source_and_total`, `streams_per_connection_capped_at_32`, `accept_survives_failed_incoming` |
| 7 | Join relay policy: core checks `path()` once at claim; a path change during the 2-minute dialog is not re-checked | Task 4 (accepted `path()` right at claim), Task 7 (manual file) | `accepted_stream_reports_direct_after_upgrade`; note in `docs/testing/net-iroh-manual.md` |
| 8 | A pair where only one side can dial the other (an incoming dial is refused while this side's own dial is in `connect()`) | Task 1a (core rule), Task 6 | `incoming_hello_wins_over_a_dial_still_in_connect`, `one_way_dial_converges` |
| 9 | A stranger's `Hello` with an unknown topic re-reads the key store; the SQ31 limits control the rate | Task 1a (no key store read for an unknown topic), Task 4 (in-flight limits) | `stranger_hello_with_unknown_topic_does_not_read_the_keystore`, `inbound_limit_per_source` |
| 10 | `PeerSeen` must mean "newly seen", not each discovery refresh | Task 5 | `peer_seen_only_when_newly_seen` |
| 11 | Never format a `Msg` with `Debug`; never log a join frame | Global Constraints, Task 7 | review item, no test |

Review round 1, item I2 (not a 1B item): a relay-only peer off the LAN gets no trigger that lifts core's dial gate. Owners: Task 4 (the stream-less `DirectOnly` connection of the failed dial lives until the peer closes it, about 20 s, and an upgrade on it in that time is reported as `PathChanged { Direct }`) and Task 1a (the relay-only mark expires after 5 minutes: the retry backstop).

### Task 1a: core adjustments for a real transport

Review round 1 (I2b, I3, I5). Core only, no net-iroh code. Three rules of the sync manager that the in-memory transport never hit: with iroh a relay-only peer may never send a trigger, a dial can stall in `connect()` for up to the QUIC handshake timeout, and a stranger can send `Hello` frames with random topics at the rate the transport admits. No public API changes, so the index does not change.

**Files:**
- Modify: `crates/core/src/sync/manager.rs` (module doc paragraphs "Simultaneous dials" and the relay-only mark; `Peer`, `Phase` (also its uses in `enforce_policy`, `lose_connection`, the scan and one test), `State::next_due`, `Manager::{dial, hello, vault_of, refresh_topics, scan}`; tests)
- Modify: `crates/core/src/node.rs` (test `opt_in_on_one_side_only_stays_paused`, new assertion below)
- Modify: `crates/core/src/keystore.rs` (a `#[cfg(test)]` read counter on `MemoryKeyStore::get` for the topic-cache test)

**Interfaces:**
- Relay-only retry (I2b). `Peer` gets `relay_only_at: Instant`, set by `mark_relay_only`. New `const RELAY_ONLY_RETRY: Duration = Duration::from_secs(300)`. `dialable(now)` becomes `(!relay_only || relay_retry || now >= relay_only_at + RELAY_ONLY_RETRY) && due <= now`, and `State::next_due` takes `max(due, relay_only_at + RELAY_ONLY_RETRY)` for a relay-only peer without `relay_retry`, so the scheduler wakes for it. The dial uses the vault's policy as always; another `RelayOnly` result marks the peer again (a new `relay_only_at`), so a relay-only (vault, peer) gets at most one dial per 5 minutes without a trigger. While that dial runs the status stays `Paused` (as for a lifted gate today). The mark stays in memory only, as today.
- Simultaneous dials (I3). `Phase::Dialing` becomes `Phase::Dialing { connected: bool }`. `dial` sets `connected = true` under the state lock right after `connect` returns `Ok` (before it writes `Hello`). The refusal rule in `hello` becomes: when `peer > self.me`, close without an answer only if this side's slot for (vault, peer) is a dialer slot that is `Open` and not `replaceable_at(now)`, or `Dialing { connected: true }`. A dialer slot still in `connect()` (`Dialing { connected: false }`) is replaced by the incoming session; the replace drops the slot's cancel sender, which ends the dial task (and drops its stream if the connect returns later). Why: a dial to a stale address stalls in `connect()` up to the QUIC handshake timeout (≤ `max_idle_timeout`, 30 s), and the old rule refused the incoming `Hello` of a higher-id peer that can reach this side for that whole time (1B carry-forward "only one side can dial").
- Topic cache (I5). `vault_of(topic)` no longer calls `refresh_topics()` on a miss: an unknown topic gets `refusal()` with no key store read. `refresh_topics()` keeps running on start, on `VaultsChanged` and on a lag of core events; a read that fails (key store error) sets a `topics_stale` flag, and the next scan reads the topics again (review round 2), so a failed first read does not wait for the next `VaultsChanged`. Cost: a `Hello` for a vault this device created or joined a moment ago, before the manager handled `VaultsChanged`, is refused once; the peer retries with backoff (1 s base). The doc of `State::topics` and of `vault_of` change with it.

- [ ] **Step 1: Write the failing tests** (`sync/manager.rs` tests, or `node.rs` tests where the Node helpers `start` / `paused` are needed; tokio time paused where noted; `MemNetwork`):

```rust
#[tokio::test(start_paused = true)] async fn relay_only_mark_expires_after_five_minutes() {
    // paired cores A, B as Nodes on MemNetwork; net.set_path(a, b, Relayed) once before start; vault DirectOnly.
    // Both Nodes reach Paused{relay_only:[peer]}. MemTransport sends PeerSeen to both when the second one joins the
    // topic, which lifts the gate once: let both settle (sleep 1 s of paused time), then take the dial count of A
    // as the baseline and note the time t0 of A's last RelayOnly result. Until t0 + 4 min 59 s: no new dial of B.
    // At t0 + 5 min: exactly one dial; it ends RelayOnly again → still Paused, and the next dial comes only at
    // t0 + 10 min. No set_path call after the start (its PathChanged would lift the gate and hide the expiry).
}
#[tokio::test] async fn incoming_hello_wins_over_a_dial_still_in_connect() {
    // L (lower id) and H share a vault. L's transport is a test wrapper whose connect() to H waits on a Notify
    // (a dial stuck in connect). H dials L → L opens the session (sessions_started == 1 on L, status InSync on both),
    // L's own slot is replaced; release L's connect → it changes nothing (no second session, no failure verdict).
    // Control: with L's slot Dialing { connected: true } (connect returned, Hello not answered) H's Hello is still
    // closed without an answer (the rule for an open stream is unchanged).
}
#[tokio::test] async fn stranger_hello_with_unknown_topic_does_not_read_the_keystore() {
    // A Node A that holds a vault (paired_cores; without a vault refresh_topics reads no key store item and the
    // test would pass before the fix). After A's start has read the topics, a raw MemNetwork endpoint with a fresh
    // PeerId sends Hello { vaults: [random topic] } 10 times: each gets the refusal Hello { vaults: [] }, and A's key
    // store read count (the #[cfg(test)] counter on MemoryKeyStore::get) does not change. Then B's Hello with the
    // vault's topic opens a session. A second case: A creates another vault; after VaultsChanged a member's Hello
    // with the new topic opens a session.
}
```

Existing tests that change (review round 2), with their new assertions; the commit body lists every changed assertion, as Task 0 did:
- `node.rs` `opt_in_on_one_side_only_stays_paused`: after the 600 s sleep it asserted `dial_log().len() == before + 1`; with the 5-minute expiry A dials again at about 5 and 10 minutes. New assertion: at most one dial per 5 minutes without another trigger — A's dials after the opt-in dial are at least `RELAY_ONLY_RETRY` apart and at most `before + 1 + 2` in all; the statuses stay `Paused`, nothing crossed, no open session.
- `sync/manager.rs` `a_due_retry_the_scan_missed_keeps_the_timer`: it asserted `next_due() == None` for `relay_only = true` without a lift. New assertion: a relay-only mark without a lift has a timer at `relay_only_at + 5 min`: `next_due() == Some(max(due, relay_only_at + RELAY_ONLY_RETRY))`.
- `Phase::Dialing` becomes `Phase::Dialing { connected: false }` at its uses in `manager.rs` (the scan's slot insert, the `enforce_policy` and `lose_connection` matches, and the test slot of `a_due_retry_the_scan_missed_keeps_the_timer`): a compile change only.
- Stay green with no assertion change: `simultaneous_dial_converges_to_one_session` and the "lower side holds a session it dialed" test (they exercise `Open` slots and the instant `MemTransport::connect`). If a test relied on an unknown topic re-reading the topics (a `Hello` right after a vault was created, before `VaultsChanged`), it waits for `VaultsChanged` first; list it in the commit body too.

- [ ] **Step 2: Run (FAIL)** `cargo test -p p2pass-core --features mem-transport -- manager node`. Expected: the three new tests fail (the first: no dial after 5 min; the second: L closes H's `Hello`; the third: the key store is read once per `Hello`).
- [ ] **Step 3: Implement** the three changes under **Interfaces**, with the module doc.
- [ ] **Step 4: Run (PASS)** `cargo test -p p2pass-core --features mem-transport -- manager node` (the two changed tests included), then `scripts/check.sh`.
- [ ] **Step 5: Commit** `git commit -m "fix(core): retry relay-only peers, let an incoming Hello win over a stalled dial, cache topics"`

### Task 2: Crate, endpoint, identity, hints, connection pool, stream skeleton, events

Builds everything later tasks extend: the endpoint, the policy-less `connect` / `accept` over the connection pool, the `IrohStream` skeleton and the event channel. Task 3 completes the stream, Task 4 adds the path policy and the inbound limits, Task 5 discovery and the remaining events.

**Files:**
- Create: `crates/net-iroh/Cargo.toml`, `crates/net-iroh/src/lib.rs`, `crates/net-iroh/src/hints.rs`, `crates/net-iroh/src/conn.rs`, `crates/net-iroh/src/stream.rs`, `crates/net-iroh/tests/localhost.rs`
- Modify: root `Cargo.toml` (`members += "crates/net-iroh"`)

**Interfaces:**
- Consumes: `p2pass_core::{Core, PeerId, AddrHint, Transport, Stream, TransportError, TransportEvent, TResult, PathPolicy, PathKind}`; `p2pass_core::codec::{to_canonical, from_canonical}`; `Core::transport_secret_key() -> zeroize::Zeroizing<[u8; 32]>` (the Ed25519 seed); `Core::peer_id()`. Tests: `p2pass_core::testutil::{core_in, reopen}` (`core_in(dir: &Path) -> (Core, MemoryKeyStore, Arc<AtomicU64>)`, `reopen(dir: &Path, ks: &MemoryKeyStore) -> Core`; memory key store, manual clock).
- `Cargo.toml`:

```toml
[features]
test-support = []                                          # IrohTransport::{bind_with, endpoint, connection_count}
dev-node = ["test-support", "p2pass-core/test-keystore"]   # Task 7

[dependencies]   # p2pass-core = { path = "../core" }, iroh = "1.4", iroh-mdns-address-lookup = "0.6",
                 # tokio, futures, zeroize, anyhow, serde, serde_bytes, tracing
[dev-dependencies]
iroh = { version = "1.4", features = ["test-utils"] }
p2pass-core = { path = "../core", features = ["testutil"] }          # Task 7 adds features
p2pass-net-iroh = { path = ".", features = ["test-support"] }       # the integration tests see test-support
tempfile = "3"
```

- Produces:

```rust
pub const ALPN: &[u8] = b"p2pass/sync/1";
/// A self-hosted relay list from URLs: `RelayChoice::Custom(iroh::RelayMap::from_iter(urls))`.
pub enum RelayChoice { Default, Disabled, Custom(iroh::RelayMap) }
pub struct IrohConfig {
    pub relay: RelayChoice,                         // desktop: Default
    pub mdns: bool,                                 // desktop: true (Task 5)
    pub pkarr_dns: bool,                            // desktop: true (Task 5)
    pub bind_port: Option<u16>,                     // None = ephemeral
    pub allow_loopback: bool,                       // desktop: false; localhost tests: true
    pub direct_upgrade_window: std::time::Duration, // 10 s (Task 4)
    pub idle_timeout: std::time::Duration,          // 30 s: QUIC max_idle_timeout
    pub keep_alive: std::time::Duration,            // 5 s; must be shorter than idle_timeout
    pub write_stall: std::time::Duration,           // 30 s (Task 3)
    pub conn_idle_close: std::time::Duration,       // 60 s after the last stream, both sides
}
impl Default for IrohConfig { /* the desktop values above */ }
pub struct IrohTransport { /* Endpoint, Pool, event sender, config */ }
impl IrohTransport {
    pub async fn bind(secret: zeroize::Zeroizing<[u8; 32]>, cfg: IrohConfig) -> anyhow::Result<std::sync::Arc<IrohTransport>>;
    /// `bind` with `extra` applied last to the iroh builder: the local relay's CA (`ca_tls_config`),
    /// `DnsPkarrServer::preset()`, a loopback bind.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn bind_with(
        secret: zeroize::Zeroizing<[u8; 32]>,
        cfg: IrohConfig,
        extra: impl FnOnce(iroh::endpoint::Builder) -> iroh::endpoint::Builder,
    ) -> anyhow::Result<std::sync::Arc<IrohTransport>>;
    /// `online()`, `id()`, `addr()` for tests and the harness. Gated: the endpoint gives `secret_key()`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn endpoint(&self) -> &iroh::Endpoint;
    /// Open connections to `peer`, both directions, all policies.
    #[cfg(any(test, feature = "test-support"))]
    pub fn connection_count(&self, peer: PeerId) -> usize;
    /// `Endpoint::close`: closes every connection with code 0 and waits for the acknowledgements
    /// (about 3 s at most with bad connectivity).
    pub async fn close(&self);
}
impl Transport for IrohTransport { /* local_peer_id, addr_hints, connect, accept, events; join_topic /
    leave_topic return Ok(()) until Task 5 */ }
// hints.rs
pub const HINT_VERSION: u8 = 1;
pub const MAX_HINT_BYTES: usize = 1024;
pub const MAX_RELAY_URLS: usize = 2; pub const MAX_DIRECT_ADDRS: usize = 8;     // discovery records (SQ31)
pub const HINT_RELAY_URLS: usize = 1; pub const HINT_DIRECT_ADDRS: usize = 4;   // this device's own hint
pub fn encode_hint(addr: &iroh::EndpointAddr, allow_loopback: bool) -> AddrHint;
/// The addresses of a hint, capped (2 relay URLs, 8 IP addresses) and in preference order. None for
/// garbage, another version or more than MAX_HINT_BYTES; never panics. A hint holds no endpoint id.
pub fn decode_hint(h: &AddrHint, allow_loopback: bool) -> Option<Vec<iroh::TransportAddr>>;
/// Preference order and caps of Global Constraints; drops TransportAddr::Custom.
pub fn cap_addrs(addrs: impl IntoIterator<Item = iroh::TransportAddr>, max_relay: usize, max_ip: usize,
                 allow_loopback: bool) -> Vec<iroh::TransportAddr>;
// conn.rs
pub const MAX_STREAMS_PER_CONNECTION: u32 = 32;
/// One per connection; every stream of the connection holds it. Task 3 adds `violated`, Task 4 `selected`.
pub(crate) struct ConnState { policy: Option<PathPolicy> /* the pool key; None for an incoming connection */, streams: AtomicUsize }
// stream.rs (skeleton; Task 3 completes it)
pub struct IrohStream { /* conn: Connection, send: SendStream, recv: RecvStream, peer: PeerId, state: Arc<ConnState> */ }
```

- Hint wire format v1 (review minor; not iroh's serde form): `to_canonical` of the CBOR array `[1, [relay URL text, ...], [[ip bytes (4 or 16), port], ...]]`. The decoder refuses a hint longer than `MAX_HINT_BYTES` before it parses, refuses a version other than 1, drops a relay URL that `RelayUrl::from_str` refuses and an IP entry whose byte length is not 4 or 16, then applies `cap_addrs(.., 2, 8, allow_loopback)`. A hint carries no endpoint id: `connect` dials the `peer` argument, so a hint cannot send a dial to another device. One relay URL and 4 addresses encode to about 100 bytes.
- `bind`: `iroh::Endpoint::builder(presets::Minimal)` (crypto provider only: no lookup, relay disabled), then `.secret_key(iroh::SecretKey::from_bytes(&secret))`, `.alpns(vec![ALPN.to_vec()])`, `.relay_mode(..)` (`Default` → `RelayMode::Default`, `Disabled` → `RelayMode::Disabled`, `Custom(map)` → `RelayMode::Custom(map)`), `.transport_config(..)` (Global Constraints). With `bind_port: Some(p)`: `.bind_addr((Ipv4Addr::UNSPECIFIED, p))?` and `.bind_addr_with_opts((Ipv6Addr::UNSPECIFIED, p), BindOpts::default().set_is_required(false))?` (each replaces the default ephemeral bind of its family; both return `Result`). The lookup services come in Task 5. Do not use `presets::N0`: it adds lookups without the SQ31 caps. `bind` spawns the accept task (below).
- `local_peer_id()` is `PeerId(*endpoint.id().as_bytes())`.
- `addr_hints()` returns one hint: `encode_hint(&endpoint.addr(), cfg.allow_loopback)` (`Endpoint::addr()` is sync), with 1 relay URL and 4 direct addresses in preference order. Core's join uses `addr_hints().first()` only. Right after `bind` the address can lack the relay URL (home relay not connected yet); tests that need it await `endpoint().online()` (in a 10 s timeout) first.
- Connection pool (`conn.rs`):
  - Outgoing: one entry per `(PeerId, PathPolicy)`: an open connection, or a dial in progress that every concurrent `connect` for that key awaits (one dial; the dial runs in its own task, so a caller whose future is dropped does not cancel it for the others). The dial is `endpoint.connect(EndpointAddr::from_parts(peer, decoded hint addrs), ALPN)`; without a hint, by id through the lookups. `connect` opens a bi stream on the entry's connection (`open_bi`); if that fails because the connection closed, it drops the entry and dials once more. In this task the policy only selects the pool key; Task 4 adds the `DirectOnly` wait and the path watch.
  - Incoming: the accept task takes each `Incoming` from `Endpoint::accept()` (Task 4 adds the limits), awaits the handshake, and then runs `accept_bi()` in a loop on that connection, sending each `(remote_id, IrohStream)` into an mpsc channel. `accept()` reads that channel. It returns `Err(Closed)` only when the endpoint is closed (`Endpoint::accept()` yields `None`) and the channel is empty; one failed incoming connection or stream is never an error of `accept()` (core's accept loop sleeps 1 s after any error other than `Closed`).
  - Each connection counts its open streams. The idle timer starts when the connection is made (count 0) and again whenever the count drops to 0, so a connection that never had a stream (a dial whose callers were dropped, the dial cancelled by core's simultaneous-dial rule, an `open_bi` failure, the stream-less `DirectOnly` connection of Task 4) also closes; the connection closes (`close(VarInt::from_u32(0), b"")`) after `conn_idle_close` (60 s) with no new stream, on the dialing and on the accepting side. This also covers an incoming connection whose peer never completed a session: core drops each of its streams (after a refusal, or after the 10 s first-frame wait), and 60 s later the connection closes. An incoming connection that never gets a first stream closes when the first-stream wait of Task 4 (`direct_upgrade_window + 10 s`) runs out. Nothing in iroh or noq forces another value: the keep-alive (5 s) keeps an idle connection open, so the QUIC idle timeout never closes it. Both sides use the same 60 s, so a dialer's new stream can meet the accepting side's close; that `connect` drops the entry and dials again when `open_bi` fails, and a stream that fails at its first write ends that session start, which core retries after its backoff (1 s base). The accepting side closes a connection that got no first stream after `direct_upgrade_window + 10 s` (Task 4), before its 60 s idle time.
- `IrohStream` skeleton: `AsyncRead` / `AsyncWrite` delegate to noq's `RecvStream` / `SendStream` (they implement the tokio traits); `peer()` is the connection's `remote_id()` as a `PeerId`; `path()` reads the connection's selected path from `conn.paths()` (Task 4 replaces it with the watched state); `export_keying_material(label, context, out)` calls `conn.export_keying_material(out, label.as_bytes(), context)` (iroh's argument order is `(output, label, context)`; `ExportKeyingMaterialError` → `TransportError::Other`). The exporter is per connection: two streams on one connection get the same bytes for the same label and context. Core's join calls it with label `"p2pass/sas/v1"` and the vault id as context, and an invite is burned after any failure, so a second join on the same connection uses another secret and gets another code. `Drop` lowers the connection's stream count (Task 3 adds the finish and wait).
- `events()`: a new `tokio::sync::broadcast` subscription (a lagging subscriber skips, as in `mem`). The sender lives in `IrohTransport`; Task 4 sends `PathChanged`, Task 5 `PeerSeen`, `ConnectionLost` and `LanBlocked`.

- [ ] **Step 1: Write the failing tests** (`tests/localhost.rs`; `local_cfg()` = defaults with `RelayChoice::Disabled`, `mdns: false`, `pkarr_dns: false`, `allow_loopback: true`; endpoints that connect are bound to loopback with `bind_with(secret, local_cfg(), |b| b.clear_ip_transports().bind_addr("127.0.0.1:0").unwrap())`, so no test traffic leaves the host; Tasks 3–6 use the same helpers):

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
#[tokio::test] async fn connect_accept_echo_with_hint() {
    // B connects to A's id with A's addr_hints()[0] (AllowRelay) and writes b"ping"; A's accept() returns
    // (B's PeerId, stream), reads b"ping", writes b"pong"; B reads b"pong".
}
#[tokio::test] async fn streams_share_one_connection_per_policy() {
    // B calls connect to A 5× with AllowRelay and 5× with DirectOnly, all at once (join_all), and writes 1 byte
    // on each: A's accept() yields 10 streams; b.connection_count(A) == 2 and a.connection_count(B) == 2.
}
#[tokio::test] async fn idle_connection_closes_after_last_stream() {
    // conn_idle_close 1 s: B opens 2 streams to A and drops both → within 5 s b.connection_count(A) == 0
    // (Task 3's stopped-wait can add up to 3 s); a stream opened before the timer ran out keeps the connection.
}
#[tokio::test] async fn ekm_matches_on_both_ends() {
    // label "p2pass/sas/v1", context = a 32-byte vault id, 32-byte output: A's bytes == B's bytes, not all zero.
}
#[tokio::test] async fn ekm_differs_between_connections() {
    // B's AllowRelay stream and B's DirectOnly stream to A (two connections) give different bytes; two streams
    // on the AllowRelay connection give equal bytes.
}
#[tokio::test] async fn peer_is_remote_endpoint_id() {
    // A's accepted stream: peer() == b.local_peer_id(); B's stream: peer() == a.local_peer_id().
}
#[tokio::test] async fn hint_of_another_peer_cannot_redirect() {
    // B dials A's PeerId with C's hint: Err(_) (the TLS check of A's id fails at C); C's accept() yields nothing
    // within 1 s.
}
#[test] fn hint_roundtrip_and_garbage() {
    // encode → decode keeps the addresses; AddrHint(vec![1, 2, 3]) → None; version 2 → None;
    // MAX_HINT_BYTES + 1 bytes → None; 10_000 random byte strings never panic.
}
#[test] fn hint_caps_and_orders_addresses() {
    // 5 relay URLs + 300 addrs mixing public IPv4, private IPv4, IPv6 (global, ULA), link-local and loopback:
    // encode_hint keeps 1 relay URL and 4 addrs (public IPv4 first, then private IPv4, then IPv6; no link-local;
    // no loopback unless allow_loopback); cap_addrs(.., 2, 8, false) keeps 2 relay URLs and 8 addrs in the same
    // order; a Custom addr is dropped.
}
#[tokio::test] async fn wrong_alpn_is_refused() {
    // a raw iroh endpoint dials A with ALPN b"other": its connect fails; A's accept() then still returns
    // B's next good stream.
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh`.
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): endpoint bound to the device key, connection pool"`

### Task 3: `IrohStream`: errors, drop and stall bounds

**Files:**
- Modify: `crates/net-iroh/src/stream.rs`, `crates/net-iroh/src/conn.rs` (connect error mapping)

**Interfaces:**
- Error mapping (1B carry-forward: `classify` maps an io error without a `TransportError` inside to `Other`, except `UnexpectedEof` / `BrokenPipe` / `ConnectionReset`). noq's io errors carry kind `NotConnected` for a lost connection, so `IrohStream` maps every error itself into `io_error(..)`, through two pure functions, unit-tested:
  - `fn transport_error(e: &ConnectionError) -> TransportError`: `TimedOut` → `Timeout` (a vanished peer, after the idle timeout); `ApplicationClosed(_)`, `ConnectionClosed(_)`, `Reset`, `LocallyClosed` → `Closed`; any other (`TransportError(_)`, `VersionMismatch`, `CidsExhausted`; the enum is `#[non_exhaustive]`) → `Other(e.to_string())`.
  - `ReadError::ConnectionLost(c)` and `WriteError::ConnectionLost(c)` → `transport_error(&c)`; `ReadError::Reset(_)`, `ReadError::ClosedStream`, `WriteError::Stopped(_)`, `WriteError::ClosedStream` → `Closed`; `ZeroRttRejected` cannot occur (no 0-RTT) → `Other`.
  - Policy first: `ConnState` gains `violated: AtomicBool` (false until the Task 4 watcher sets it). Before each poll, and again on any error, the stream checks it; when it is set the result is `io_error(RelayOnly)`. A violation closes the connection locally, so without the second check the error would read `LocallyClosed` → `Closed`.
  - Connect errors, in one line: `fn connection_error_of(e: &ConnectError) -> Option<&ConnectionError>` matches `ConnectError::Connection { source, .. }` and `ConnectError::Connecting { source: ConnectingError::ConnectionError { source, .. }, .. }` (both `#[non_exhaustive]`; compiled in the review-round probe), and `fn connect_error(c: Option<&ConnectionError>) -> TransportError` gives `Timeout` for `Some(TimedOut)` and `Unreachable` for anything else, `ConnectError::Connect { .. }` (no address, endpoint closed, self-connect) included. Only `connect_error` is unit-tested: an iroh `ConnectError` cannot be built outside iroh. `connect` (Task 2) uses both.
  - A clean end of the peer's send half stays an end of file (`Ok(0)`), which `wire::read_msg` reports as `Closed`.
- Drop (connection model I1: the connection stays). Core writes a last frame, calls `shutdown()` (= `SendStream::finish()`) and drops the stream (`answer_and_close` for a refusal `Hello`, `End::Flush` for `Done` / `Forked`). `Drop` finishes the send half if it is not finished and moves it into a task on the runtime handle taken when the stream was made; the task waits for `SendStream::stopped()` (the peer acknowledged all stream data or stopped the stream) for at most 3 s and then lowers the connection's stream count (which may start the idle-close timer). The `RecvStream` drops at once (noq sends `STOP_SENDING` with code 0 if it was not read to the end). Without a runtime (shutdown), lower the count at once. The connection is never closed by a stream drop.
- Write stall (1B carry-forward, review I4: a peer that stops reading but keeps the stream open; QUIC still acknowledges, so the idle timeout never fires and a writer waits on flow control without bound). `poll_write` and `poll_shutdown` keep a `tokio::time::Sleep`: armed at the first `Pending` after progress, reset on every byte written, and when it fires before progress → `Err(io_error(TransportError::Timeout))`. Duration `IrohConfig::write_stall` (30 s).

- [ ] **Step 1: Write the failing tests** (in `src/stream.rs`):

```rust
#[test] fn stream_errors_map_to_transport_errors() {
    // transport_error(TimedOut) == Timeout; ApplicationClosed / ConnectionClosed / Reset / LocallyClosed == Closed;
    // classify(&io_error(..)) of each mapped ReadError / WriteError gives the same TransportError;
    // with violated set, a LocallyClosed read error maps to RelayOnly; connect_error(Some(&TimedOut)) == Timeout,
    // connect_error(Some(&Reset)) and connect_error(None) == Unreachable.
}
#[tokio::test] async fn large_frames_cross_intact() {
    // 10 Msg::Records frames close to wire::FRAME_LIMIT (262,144 bytes), built with
    // wire::pack_records over testutil::record_of_wire_size(60_000) records; both ends write and read at once.
}
#[tokio::test] async fn last_frame_survives_drop() {
    // A writes a frame, shutdown(), drops the stream at once → B reads the whole frame, then Closed (end of file);
    // a.connection_count(B) == 1 afterwards, and a second stream on it still carries a frame.
}
#[tokio::test] async fn idle_stream_survives_keep_alive() {
    // idle_timeout 3 s, keep_alive 1 s on both ends: no byte for 10 s, then a frame still crosses.
}
#[tokio::test] async fn vanished_peer_times_out() {
    // idle_timeout 3 s, keep_alive 1 s. B runs on its own runtime (a std thread); the test shuts that runtime down
    // with Runtime::shutdown_background (no CONNECTION_CLOSE is sent). A's pending read ends within 3 s + 2 s
    // with an error e where classify(&e) == TransportError::Timeout.
}
#[tokio::test] async fn stalled_reader_times_out_writer() {
    // write_stall 2 s: A's stream to B; B accepts and never reads. A writes 8 MiB: once the flow-control windows
    // are full, the write fails within 2 s + 1 s with classify(&e) == TransportError::Timeout. Control: B reads
    // everything as it comes (a read loop into a 64 KiB buffer, no pause); the same 8 MiB write completes within
    // 5 s on loopback (stream credit returns in steps, so a slow reader is no control: it can stall for 2 s).
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh stream` (the tests live in `src/stream.rs`).
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): stream errors, drop and stall bounds"`

### Task 4: Path policy enforcement and inbound limits

**Files:**
- Create: `crates/net-iroh/src/path.rs`, `crates/net-iroh/src/inbound.rs`
- Modify: `crates/net-iroh/src/conn.rs` (`DirectOnly` wait, watcher, kept relay-only connection, accept limits), `crates/net-iroh/src/stream.rs` (`path()` from the watched state)

**Interfaces:**
- Produces:

```rust
// conn.rs: ConnState (Task 2, `violated` from Task 3) gains
//     selected: AtomicU8 /* Direct | Relayed | None */
pub(crate) enum PathAction { Continue, Violate }
/// Pure transition used by the watcher; unit-tested without a network. `policy` is None for an
/// incoming connection; `has_streams` is false for a stream-less (kept) connection.
pub(crate) fn on_event(policy: Option<PathPolicy>, has_streams: bool, selected_is_relay: bool) -> PathAction;
// inbound.rs: pure counter, unit-tested without a network.
pub(crate) enum Source { Ip(std::net::IpAddr), Relayed(iroh::EndpointId) }
pub(crate) struct Inbound { /* per source: in-flight and open counts; in-flight totals for Ip and Relayed; open total */ }
impl Inbound {
    /// None when MAX_INBOUND_PER_SOURCE of `source` are in flight, the in-flight total of its kind
    /// (MAX_INBOUND_IP_TOTAL or MAX_INBOUND_RELAYED_TOTAL, 64 each) is reached, MAX_OPEN_PER_SOURCE
    /// connections of `source` are open, or the open total of its kind (MAX_OPEN_IP_TOTAL or
    /// MAX_OPEN_RELAYED_TOTAL, 128 each) is reached.
    /// The in-flight guard drops at the first stream hand-off; the open guard lives with the connection.
    pub(crate) fn admit(self: &Arc<Self>, source: Source) -> Option<(OpenGuard, InFlightGuard)>;
}
pub const MAX_INBOUND_PER_SOURCE: usize = 4;
pub const MAX_INBOUND_IP_TOTAL: usize = 64; pub const MAX_INBOUND_RELAYED_TOTAL: usize = 64;
pub const MAX_OPEN_PER_SOURCE: usize = 8;
pub const MAX_OPEN_IP_TOTAL: usize = 128; pub const MAX_OPEN_RELAYED_TOTAL: usize = 128;
```

- Path facts (iroh 1.4, Task 1): iroh selects one path per remote endpoint and applies it to every connection to it. `Connection::path_events()` is a `'static` stream of `PathEvent` (each variant `#[non_exhaustive]`: match `PathEvent::Selected { remote_addr, .. }`, add a `_` arm); `Selected.remote_addr.is_relay()` / `is_ip()` give the kind. On `PathEvent::Lagged { .. }` read `conn.paths()` again and take the path with `is_selected()`. Subscribe to `path_events()` before reading `paths()`, so no change falls between them. `Opened` / `Closed` change nothing. The watcher keeps `ConnState::selected` current; `IrohStream::path()` reads it.
- `connect(peer, hint, policy)` (extends Task 2):
  - `AllowRelay`: as in Task 2 (reuse or dial, open the stream at once).
  - `DirectOnly`: take or dial the `(peer, DirectOnly)` connection, then wait up to `direct_upgrade_window` for a selected path with `is_ip()` on it (no selected path yet counts as not direct). Direct → open the stream. Not direct → return `RelayOnly`. The stream-less connection stays in the pool until it closes: the accepting side closes it when its first-stream wait (`direct_upgrade_window + 10 s`, about 20 s) runs out, before this side's 60 s idle close (review round 2). If an IP path is selected on it before that, the watcher reports `PathChanged { peer, Direct }` (review I2a); core lifts the relay gate and dials, and `connect` opens the stream on this connection. A `connect` on that connection while it is still relayed waits the window again. When no upgrade comes in time, core's 5-minute relay-only expiry (Task 1a) brings the next dial.
  - No bi stream is opened before the path is direct, and QUIC sends nothing of a stream before its first write, so no application data crosses the relay.
- Watcher, per connection: on `Selected` of a relay path, a `DirectOnly` outgoing connection with open streams is violated: set `violated` and close the connection (its streams fail with `RelayOnly`, Task 3) and drop it from the pool. A stream-less `DirectOnly` connection is not closed (it is the kept connection above). An `AllowRelay` connection and an incoming connection are never closed for their path. Residual (spec §3.1 accepts it, "closed on the path-change event"): QUIC packets already in flight when iroh switches paths can be resent over the relay before the watcher closes the connection; they are TLS ciphertext of encrypted records.
- `PathChanged` (1B carry-forward): only on `Selected`, and per peer: net-iroh keeps the last reported `PathKind` of each peer and emits `TransportEvent::PathChanged { peer, path }` only when it changes. Core sends a per-peer report to every open session of that peer and stops each `DirectOnly` session on `Relayed`, so never report an `Opened` / `Closed` path or a path that is not selected. The first `paths()` snapshot of a connection sets the last kind of its peer without an event when the peer has none; a peer with no open connection left has no last kind.
- `accept()`, in-flight inbound limit (SQ31, SQ45; 1B carry-forward: fresh peer ids are free, so this limit, not core's per-`PeerId` limit, stops a stranger):
  - The accept task computes `Source` from `Incoming::remote_addr()`: `IncomingAddr::Ip(addr)` → if `!incoming.remote_addr_validated()`, call `incoming.retry()` and go on with the next `Incoming` (the dialer repeats its Initial with a token, which proves it receives at that IP); a validated one → `Source::Ip(..)` of `addr.ip().to_canonical()`: an IPv4 address in full, an IPv6 address masked to its /64 prefix. `IncomingAddr::Relay { endpoint_id, .. }` → `Source::Relayed(endpoint_id)`. Any other (the enum is `#[non_exhaustive]`) → `refuse()`. When `Inbound::admit` gives no slot (in-flight or open cap) → `Incoming::refuse()` (the dialer fails at once); no stream of it is ever accepted.
  - The in-flight slot is held from the `Incoming` until the connection's first stream is handed to core (`accept()` returns it), or until the handshake, the first `accept_bi` or the wait fails. Later streams of that connection do not count. The open slot is held from the `Incoming` until the connection closes (any reason, also the 60 s idle close of Task 2), so a stranger cannot keep more than 8 connections per source, or more than 128 of one kind (IP or relayed) in all, after their first streams were handed off. The first `accept_bi` returns only after the dialer's first write, and a `DirectOnly` dialer writes only after its upgrade window, so that wait is `direct_upgrade_window + 10 s`. After the hand-off core's limits apply (`HANDSHAKE_LIMIT` 64, 4 per non-member `PeerId`, first frame ≤ 4 KiB within 10 s). A stranger's `Hello` with an unknown topic no longer reads the key store (Task 1a), so no rate limiter is added here.
  - Accepting side after an upgrade (1B carry-forward): the responder checks `path()` once, in `hello()` (also at the claim of a join). The dialer writes only when its own selected path is direct, and this side may select the direct path a moment later. So before the FIRST stream of an incoming connection is handed off while the connection's selected path is a relay path and the connection has an open IP path, wait for `Selected` of an IP path for up to `direct_upgrade_window` (no iroh source gives a shorter bound; review I8). The accepting side cannot see the dialer's policy; the wait matters for the dialer's `DirectOnly` connections, whose first write follows the dialer's own upgrade. Later streams on that connection are handed off at once and rely on the path watcher (review round 2).
  - Streams of incoming connections have no policy; `path()` reports the selected path (core checks it against the vault's own policy, SQ5).

- [ ] **Step 1: Write the failing tests** (unit tests in `src/path.rs` and `src/inbound.rs`, network tests in `tests/localhost.rs`; the relay setups: `iroh::test_utils::run_relay_server()`, both endpoints with `RelayChoice::Custom(relay map)` and `.ca_tls_config(CaTlsConfig::insecure_skip_verify())` via `bind_with`, IP transports on loopback, `direct_upgrade_window` 10 s unless stated):

```rust
#[test] fn policy_table() {
    assert!(matches!(on_event(Some(PathPolicy::DirectOnly), true, true), PathAction::Violate));
    assert!(matches!(on_event(Some(PathPolicy::DirectOnly), true, false), PathAction::Continue));
    assert!(matches!(on_event(Some(PathPolicy::DirectOnly), false, true), PathAction::Continue)); // kept, no stream
    assert!(matches!(on_event(Some(PathPolicy::AllowRelay), true, true), PathAction::Continue));
    assert!(matches!(on_event(None, true, true), PathAction::Continue));
}
#[test] fn inbound_counts_per_source_and_total() {
    // 4 in-flight guards of Ip(127.0.0.1) → the 5th admit is None; Ip(127.0.0.2) is still admitted; dropping one
    // in-flight guard frees a slot; 64 Relayed in flight (16 ids × 4) → a Relayed admit is None while an Ip source is
    // admitted, and the other way round. Open caps: 8 admits of one source with their in-flight guards dropped →
    // the 9th is None until one open guard drops; 128 open from IP sources (32 sources × 4) → a new IP source is None
    // while a Relayed source is admitted, and 128 open from relayed sources → a new Relayed source is None while an
    // IP source is admitted. Two IPv6 addresses in one /64 are one source; in two /64s they are two.
}
#[tokio::test] async fn direct_only_waits_for_upgrade() {
    // relay setup; B connects to A under DirectOnly with a relay-only hint (relay URL, no direct addrs)
    // → Ok within 10 s, path() == Direct.
}
#[tokio::test] async fn accepted_stream_reports_direct_after_upgrade() {
    // relay setup: B dials A under DirectOnly with a relay-only hint; A's accepted stream has path() == Direct
    // when accept() returns it, and still after A reads B's first frame.
}
#[tokio::test] async fn path_changed_only_for_selected_path() {
    // relay setup, AllowRelay, B's hint relay-only: A's events() show one PathChanged { B, Direct } for the
    // upgrade (the first snapshot, Relayed, is silent), none for Opened/Closed paths; B's DirectOnly connection to
    // the same peer adds no second event.
}
#[tokio::test] async fn relay_only_connection_reports_direct_later() {
    // review I2a. relay setup, direct_upgrade_window 0 on B (A keeps 10 s, so A closes the stream-less connection
    // after about 20 s). B subscribes to events() first (events are not replayed). B's connect(A, relay-only hint,
    // DirectOnly) → RelayOnly (the first path is the relay path); b.connection_count(A) == 1; within 10 s B's
    // events() show PathChanged { A, Direct }; then at once B's connect(A, None, DirectOnly) returns a stream on the
    // same connection (count still 1) with path() == Direct.
}
#[tokio::test] async fn inbound_limit_per_source() {
    // 5 IrohTransports on 127.0.0.1 (one source IP) each connect to A under AllowRelay (one connection each) and
    // write nothing: 4 are in flight on A, the 5th connect fails (refused); after one of the 4 writes its first
    // bytes and A's accept() returns it, a 6th connect succeeds.
}
#[tokio::test] async fn open_connections_per_source_are_capped() {
    // A with defaults (conn_idle_close 60 s). 9 IrohTransports on 127.0.0.1, each with conn_idle_close 1 s. The first
    // 8 connect to A, write 1 byte and keep their streams; A's accept() takes each stream (none in flight any more).
    // Before any close: the 9th connect fails (refused before any stream) and a.connection_count over the 8 peers
    // is 8. Then one of the 8 dialers drops its stream; its own idle close (1 s, after Task 3's ≤ 3 s stopped-wait)
    // closes the connection, A's open guard drops, and a 10th dialer's connect succeeds within 5 s.
}
#[tokio::test] async fn accept_survives_failed_incoming() {
    // a raw iroh endpoint dials A with ALPN b"other", 4 times; A's accept() returns no error and then returns
    // B's next good stream within 1 s.
}
#[tokio::test] async fn streams_per_connection_capped_at_32() {
    // a raw iroh endpoint with ALPN p2pass/sync/1 opens 33 bi streams on one connection and writes 1 byte on each:
    // A's accept() yields 32 streams; the 33rd open_bi does not complete within 1 s;
    // after the raw side finishes one stream and A drops it, the 33rd open_bi completes.
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh` (the unit tests live in `src/path.rs` and `src/inbound.rs`).
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): DirectOnly path enforcement and inbound limits (ADR 0002)"`

### Task 5: Discovery, topics and events

**Files:**
- Create: `crates/net-iroh/src/discovery.rs`, `crates/net-iroh/src/lan.rs`
- Modify: `crates/net-iroh/src/lib.rs`, `crates/net-iroh/src/conn.rs` (per-peer connection guards)

**Interfaces:**
- Produces: `join_topic` / `leave_topic` keep a set of topics and publish `user_data = "t=" + comma-joined first 4 bytes of each topic in lowercase hex` via `Endpoint::set_user_data_for_address_lookup(Some(UserData))` (`UserData: FromStr`, at most `UserData::MAX_LENGTH` = 245 bytes, checked in Task 1; the mDNS TXT entry `user-data=` + 245 bytes is exactly 255): `2 + 27 × 8 + 26 = 244`, so at most 27 tags, in tag order; more vaults → the extra tags are left out and those vaults rely on dialing members by id, SQ3. No topic → `set_user_data_for_address_lookup(None)`.
- `events()` (the channel from Task 2) gains:
  - `PeerSeen { peer, topic }` from the mDNS `subscribe()` stream (topic = our joined topic whose tag is in the peer's user data, else `None`). 1B carry-forward: `PeerSeen` means "newly seen", not a discovery refresh. iroh-mdns already sends `DiscoveryEvent::Discovered` only for a passive discovery whose `EndpointInfo` changed; net-iroh also keeps the set of peers seen and their matching topic, and emits `PeerSeen` only for a peer not in the set (first sight, or again after `DiscoveryEvent::Expired { endpoint_id }` removed it) or whose matching topic changed. One pure function, `discovery::on_mdns(&mut Seen, joined: &[Topic], ev: DiscoveryEvent) -> Option<TransportEvent>`.
  - `ConnectionLost { peer }` (1B carry-forward; connection model I1). Per peer, a count of RAII guards (`conn::PeerGuard`): one per dial in progress — held by the dial task of Task 2, so a dial whose callers were all dropped, and a dial that fails, still drops it exactly once — and one per open connection to the peer, outgoing or incoming, any policy. An incoming connection counts from the end of its handshake (only then is the remote id known), whether or not a stream was handed off yet. A dial's guard passes to the connection it made. When a connection closes, its guard drops; when that was the peer's last guard and the close reason is an error — `ConnectionError::TimedOut`, `Reset`, `ConnectionClosed(_)`, `TransportError(_)` or another non-application reason, not `LocallyClosed` (a local close, `close()`, the idle close of Task 2) and not `ApplicationClosed(_)` (the peer's idle close, or the peer quit) — `ConnectionLost { peer }` goes out. A dial guard never emits. Core then ends every session slot of the peer for all vaults, a dial in progress included.
  - `PathChanged` from the Task 4 watchers; `LanBlocked` from the probe below.
- Lookup services (SQ31 caps and preference order on discovery results; `AddrFilter` filters only what is published): a wrapper `struct Capped<T>(T)` implements `iroh::address_lookup::AddressLookup` — `publish` delegates, `resolve` maps each `Item` to `Item::new(EndpointInfo::from_parts(id, EndpointData::new(cap_addrs(addrs, 2, 8, allow_loopback)).with_user_data(..)), item.provenance(), item.last_updated())` — and `CappedBuilder<B>(B)` implements `AddressLookupBuilder` for a lookup builder (`into_address_lookup` → `Capped(..)`). Compiled in the Task 1 probe.
  - `pkarr_dns: true`: `.address_lookup(PkarrPublisher::n0_dns())`, `.address_lookup(CappedBuilder(PkarrResolver::n0_dns()))`, `.address_lookup(CappedBuilder(DnsAddressLookup::n0_dns()))` on the builder (what `presets::N0` adds, with the caps). The publisher keeps iroh's default filter `AddrFilter::relay_only()`: a lookup by id finds this device's relay URL, never its IP addresses; with `RelayChoice::Disabled` it finds nothing (LAN: mDNS; internet without relay: the invite hint).
  - `mdns: true`: after `bind`, `let mdns = MdnsAddressLookup::builder().build(endpoint.id())?` (advertise on; needs the tokio runtime), `endpoint.address_lookup()?.add(Capped(mdns.clone()))`, and `mdns.subscribe().await` for `PeerSeen`. A `build` error (no IPv4 and no IPv6 multicast socket) → log it and run without mDNS; internet paths keep working (SQ32).
  - Hints decoded in `connect` already pass through `decode_hint` (Task 2).
- LAN-blocked detection (SQ32), new file `crates/net-iroh/src/lan.rs`: `pub(crate) enum LanState { Unknown, Allowed, Denied }`; `pub(crate) enum Probe { #[cfg(target_os = "macos")] Network, #[cfg(test)] Fake(LanState) }`; `pub(crate) async fn probe(p: &Probe) -> LanState`. The macOS probe uses the Network framework C API (`nw_connection` to the mDNS group `224.0.0.251:5353` over UDP, `nw_path_get_unsatisfied_reason` == `nw_path_unsatisfied_reason_local_network_denied` → `Denied`, Apple TN3179 "Local network privacy and Network framework"; these names were not checked in Task 1). Run it at bind and every 60 s while mDNS is on; emit `TransportEvent::LanBlocked { blocked }` on change. `TransportEvent::LanBlocked { blocked: bool }` already exists in `crates/core/src/transport.rs` (1B); the sync manager turns it into `CoreEvent::LanBlocked` and `Node::lan_blocked()`. No core change.

- [ ] **Step 1: Write the failing tests**:

```rust
#[test] fn user_data_fits_and_truncates() { /* 30 topics → ≤ 245 bytes, 27 tags, parses as UserData */ }
#[tokio::test] async fn discovery_results_are_capped() {
    // Capped(iroh::address_lookup::MemoryLookup holding an EndpointInfo with 5 relay URLs and 20 IP addrs, some
    // link-local) .resolve(id) yields 2 relay URLs and 8 IP addrs in preference order, no link-local, user data kept.
}
#[test] fn peer_seen_only_when_newly_seen() {
    // on_mdns: Discovered(P, tag of T) → PeerSeen{P, Some(T)}; the same again → None; Discovered(P, other addrs) → None;
    // Expired(P) → None, then Discovered(P) → PeerSeen again; Discovered(Q, no tag) → PeerSeen{Q, None}.
}
#[test] fn conn_guards_are_raii() {
    // pure counter: a dial guard dropped (cancelled dial) → count 0, no event; a dial guard passed to a connection,
    // that connection closed with TimedOut → one ConnectionLost; two connections, one closed with Reset → no event,
    // the other with ApplicationClosed → no event (not an error); LocallyClosed never emits.
}
#[test] fn lan_denied_maps_to_lan_blocked_event() { /* lan::Probe::Fake(Denied) → TransportEvent::LanBlocked{blocked: true}; Allowed → false */ }
#[cfg(target_os = "macos")] #[test] #[ignore = "needs a signed app with Local Network denied"] fn lan_probe_reports_denied() {}
#[tokio::test] async fn stale_hint_falls_back_to_lookup() {
    // iroh::test_utils::DnsPkarrServer::run() + a local relay; A and B with RelayChoice::Custom(relay) and
    // bind_with(.. b.preset(dns.preset()).ca_tls_config(insecure_skip_verify())); A publishes
    // (dns.on_endpoint(&a_id, 10 s)); the record holds A's relay URL only (relay_only filter). B connects with a
    // hint whose only address is a dead loopback port: AllowRelay → Ok; DirectOnly → Ok after the upgrade
    // (window 10 s), path() == Direct.
}
#[tokio::test] #[ignore = "network"] async fn mdns_discovers_without_hints() { /* PeerSeen with our topic within 10 s */ }
#[tokio::test] async fn one_closed_stream_is_not_connection_lost() {
    // two vaults with one peer: two sessions, two streams on one connection; the peer ends one session (drops its
    // stream) → the other session stays open, connection_count stays 1, no ConnectionLost.
}
#[tokio::test] async fn connection_lost_only_when_last_connection_dies() {
    // conn_idle_close 1 s. A↔B, one connection: B's streams end and B's idle close closes it (ApplicationClosed on A)
    // → no ConnectionLost on A. Then B opens a new connection with a stream that A accepts and keeps open (A has a
    // read pending on it, so A's own idle close cannot fire), and B vanishes as in Task 3 vanished_peer_times_out →
    // exactly one ConnectionLost { peer: B } on A, after the idle timeout.
}
#[tokio::test] async fn node_sync_over_iroh_localhost() {
    // two p2pass_core::Node<IrohTransport> on loopback, relay Disabled, mdns and pkarr off; paired via invite
    // (B joins with A's code: the invite hint is A's addr_hints()[0]; both SAS equal) → a Login saved on A
    // and one saved on B reach the other side within 20 s. Only B stores a hint (A's); A's dials to B may fail
    // (no address) — B's session carries the vault.
}
```

- [ ] **Step 2–4: Run (FAIL) → implement → run (PASS)** `cargo test -p p2pass-net-iroh` (then `-- --ignored mdns` on a Mac with multicast).
- [ ] **Step 5: Commit** `git commit -m "feat(net-iroh): mDNS and pkarr discovery with topic tags (ADR 0021)"`

### Task 6: Relay-only and one-way tests (§12 net-iroh)

**Files:**
- Create: `crates/net-iroh/tests/relay.rs`, `scripts/block-udp.sh`

**Interfaces:**
- Consumes: `iroh::test_utils::run_relay_server() -> Result<(RelayMap, RelayUrl, Server), _>` (dev-dependency `iroh` with feature `test-utils`; keep the `Server` alive for the test), `iroh::test_utils::DnsPkarrServer`, `iroh::tls::CaTlsConfig::insecure_skip_verify()`, `p2pass_core::Node`, `p2pass_core::testutil::paired_cores`, Task 1a (core rules).

- [ ] **Step 1: Write the failing tests.** Relay setup: local relay and a small TCP proxy in front of its HTTPS address that records every forwarded byte. Both endpoints use `RelayChoice::Custom(RelayMap::from_iter([proxy_url]))` with `proxy_url = https://127.0.0.1:<proxy port>` (relayed data travels over this HTTPS link; the relay's QUIC port does only address discovery), and `bind_with(.., |b| b.ca_tls_config(CaTlsConfig::insecure_skip_verify()) ..)` (self-signed relay certificate). Endpoint B is built with `clear_ip_transports()`, so only a relayed path exists. Wait for `endpoint().online()` on both (in a 10 s timeout) before an address is taken. `direct_upgrade_window` 10 s, except 2 s in `relay_only_refused_under_direct_only`. The Node tests pair with `testutil::paired_cores` (a join cannot run here: it is always `DirectOnly`, and B has no direct path), so no hint is stored; both endpoints also apply `DnsPkarrServer::preset()` (via `bind_with`), so a dial by id finds the peer's relay URL.

```rust
#[tokio::test] async fn relay_only_refused_under_direct_only() {
    // window 2 s: the connect returns within 2 s + 1 s.
    assert_eq!(a.connect(b_id, Some(b_hint), PathPolicy::DirectOnly).await.err(), Some(TransportError::RelayOnly));
}
#[tokio::test] async fn nodes_pause_then_sync_after_opt_in_on_both() {
    // paired Nodes; status Paused{relay_only:[B]} on A within 15 s; set_allow_relay on A and B; a new Login syncs over
    // the AllowRelay connection; status InSync.
}
#[tokio::test] async fn relay_sees_only_ciphertext() {
    // Login titled "CANARY-5b1e" with password "CANARY-PW-77" synced via relay; proxy bytes contain neither.
    // The relay link is TLS, so this proves only "no plaintext side channel"; the test doc says so.
}
#[tokio::test] async fn one_way_dial_converges() {
    // 1B carry-forward, Task 1a I3: only one side can dial. Nodes on loopback paired with testutil::paired_cores,
    // relay Disabled, mdns and pkarr off, both vaults DirectOnly, idle_timeout 10 s (so a stalled dial ends within
    // 10 s). Each Node runs on a test-side `Steer<IrohTransport>` (implements Transport by delegation and replaces
    // the addr_hint of connect): the higher-id side H gets the lower-id side L's real hint; L gets a hint for H that
    // points at a bound UDP socket that never reads, so each dial of L stalls in connect(). L's stalled dial no
    // longer refuses H's incoming Hello (Task 1a). Assert: a Login saved on L reaches H and one saved on H reaches
    // L within 30 s; both statuses end InSync.
}
```

- [ ] **Step 2: Run** `cargo test -p p2pass-net-iroh --test relay` — Expected: FAIL, then implement fixes, then PASS.
- [ ] **Step 3: Write `scripts/block-udp.sh on|off`** — loads / flushes a pf anchor `p2pass-test` with `block drop out quick proto udp from any to any port != 53` (needs `sudo`; prints the commands it runs). Used by manual check L3.
- [ ] **Step 4: Commit** `git commit -m "test(net-iroh): relay-only pause, opt-in and one-way dial (§12)"`

### Task 7: Two processes — harness and acceptance

**Files:**
- Create: `crates/net-iroh/src/bin/p2pass-node.rs` (`required-features = ["dev-node"]`), `crates/net-iroh/tests/two_process.rs`, `docs/testing/net-iroh-manual.md`

**Interfaces:**
- Consumes: public `Core` / `Node` API; `KeyStore::InsecureFile` (feature `p2pass-core/test-keystore`, enabled only by `dev-node`); `IrohTransport::bind_with` (`test-support`, enabled by `dev-node`) for nothing but the loopback bind of the automated test.
- Produces: a dev tool, not a product binary:

```
p2pass-node --dir DIR [--relay default|disabled] [--mdns on|off] [--pkarr on|off] [--loopback] [--password PW] <command>
  init                         set up the device
  create-vault NAME            prints the vault id
  invite VAULT_ID [--yes]      prints the code, then "SAS 123 456"; --yes allows the first JoinConfirm;
                               then keeps running as `serve` does
  join CODE                    prints "SAS 123 456", then "joined <vault id>", then exits
  put-login VAULT_ID TITLE USERNAME PW
  list VAULT_ID                prints "title<TAB>username" lines
  allow-relay VAULT_ID on|off  sets the vault's "Allow relayed sync"
  serve [--seconds N]          runs the Node, prints "status <vault> <SyncStatus>" on change
```

- Flags: `--relay default` → `RelayChoice::Default`; `--relay disabled` → `RelayChoice::Disabled`. `--mdns` defaults to `on`. `--pkarr` defaults to `on` with `--relay default` and `off` with `--relay disabled` (pkarr publishes relay URLs only, so without a relay it finds nothing). `--loopback` binds `127.0.0.1:0` and sets `allow_loopback` (automated test only).
- One `--dir` holds the SQLite file and the `InsecureFile` key directory (`CoreConfig { db_path: DIR/p2pass.db, keystore: KeyStore::InsecureFile(DIR/keys), kdf: KdfParams::TEST, clock: Clock::System, device_name }`). A second process on the same `--dir` while `serve` (or `invite`) runs is allowed: it opens its own `Core` on the same file (WAL mode; core sets no busy timeout, so a write that meets the other process's write lock fails with `Storage("database is locked")`, and the harness retries a command up to 5 times, 200 ms apart) and reads the same key files. Its writes reach the running Node only at that Node's next store read — a new session (vector, checkpoint, backfill) or the 5-minute re-check — because local-write events are in-process.
- The binary prints only the fields its output lines name: never a `Msg`, a join frame or an invite secret other than the code that `invite` prints (Global Constraints).

`dev-dependencies`: `p2pass-core = { path = "../core", features = ["testutil", "test-keystore", "mem-transport"] }` (`testutil` already enables `mem-transport`).

- [ ] **Step 1: Write the failing test** `two_processes_pair_and_sync` (`#[cfg(feature = "dev-node")]`, binary from `env!("CARGO_BIN_EXE_p2pass-node")`, every process with `--relay disabled --mdns off --loopback`):
  1. A: `init`, `create-vault Shared` (prints the vault id), then `invite VAULT_ID --yes` as a long-running child (it prints the code and keeps serving).
  2. B: `init`, then `join CODE` → both print the same `SAS` line; B prints `joined VAULT_ID` and exits.
  3. A, second process on A's `--dir` while the `invite` process runs: `put-login VAULT_ID GitHub octo pw1`.
  4. B: `serve --seconds 30` as a child. B holds A's hint from the invite and dials A: the new session's backfill carries the login.
  5. B, second process on B's `--dir` while `serve` runs: `list VAULT_ID` shows `GitHub<TAB>octo` within 20 s (poll every 500 ms).
  6. Kill both children; the test ends.
- [ ] **Step 2: Run** `cargo test -p p2pass-net-iroh --features dev-node --test two_process` — Expected: FAIL, implement the binary, then PASS.
- [ ] **Step 3: Write `docs/testing/net-iroh-manual.md`** with exact commands and expected output for: **L1** two Macs on one LAN, router uplink unplugged, `--relay disabled` (mDNS on, pkarr off) → sync via mDNS; **L2** two Macs on different networks (one on a phone hotspot), `--relay default` → `status … InSync`, and `RUST_LOG=iroh=debug` shows a selected direct path; **L3** same as L2 with `scripts/block-udp.sh on` on one Mac → `status … Paused`, then `set_allow_relay` via `p2pass-node allow-relay VAULT_ID on` on both → `InSync`; **L4** kill and restart one side mid-sync → converges; **L5** start a `serve` session on a direct path, then `scripts/block-udp.sh on` on one Mac → that session closes within seconds and status becomes `Paused` (§12 "path-change during a session under `DirectOnly` closes the stream"; the automated part is `policy_table` in Task 4); then `scripts/block-udp.sh off` → `InSync` again within 6 minutes without any other action (the Task 1a relay-only expiry brings the next dial); **L6** note in the file: these runs are from Terminal, which macOS allows automatically (TN3179), so they say nothing about the Local Network permission of the signed app (1D Task 13 D9). Also note in the file (1B carry-forward): the inviter checks the join stream's path once, when it claims the request; a path change during the 2-minute confirm dialog is not checked again (1B ruling: metadata only).
- [ ] **Step 4: Run** L1–L5 by hand if two Macs are available; record results (date, macOS versions, pass/fail) at the end of the manual file. If they are not available, write "not run" — 1D Task 12 runs them again with the app.
- [ ] **Step 5: Commit** `git commit -m "test(net-iroh): two-process pairing and sync"`

---

## Carry-forward to plan 1D (from 1C planning)

- iroh's default feature `fast-apple-datapath` uses a private XNU API (`sendmsg_x` / `recvmsg_x`): fine for the Developer ID build; re-check before any App Store build (macOS, and iOS later).
