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

### Task 1: Re-check this plan's Interfaces against the real core API

Read `docs/superpowers/plans/2026-11-02-phase-1b-execution-notes.md` → Known issue N1 and Carry-forward to plan 1C first; fold each item into the owning 1C task.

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
