# Sync details Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Each device shows a per-vault sync fingerprint, and the Mac shows per-device "last confirmed" sync times that stay fresh in long idle sessions.

**Architecture:** Core gets three things: a re-check timer rule that lets both sides of an idle session send vectors, a receipt-time `PeerHadAll` observation, and a `Node::fingerprint` over every kept record. The health floors (saved times) move from the node into core and hold two times. The node's `status` and a new Mac sheet "Sync details…" show the values. Each app keeps its own file I/O.

**Tech Stack:** Rust 2024 workspace; `crates/core` (rusqlite store, BLAKE3, serde); `apps/headless` (tokio, control socket JSON); `apps/desktop` (Slint 1.18, macOS, `libc`).

**Spec:** `docs/superpowers/specs/2026-11-13-sync-details-design.md` (approved 2026-11-13, commit 72c43f8). Background: `docs/superpowers/specs/2026-08-23-p2pass-design.md` §5, `docs/superpowers/specs/2026-11-10-backup-node-design.md`, ADR 0026.

## Global Constraints

- Work on `main` in `/Users/ala/workspace/fremvaerk/p2pass` (no worktree, no push). Conventional commits; no AI attribution line in any commit.
- Build with `CARGO_INCREMENTAL=0`. If free disk space falls below 3 GiB, stop and report BLOCKED; delete nothing outside the repo.
- No new crate. `serde_json` (already in the lockfile, today a dev-dependency of core) becomes a normal dependency of `p2pass-core`. The desktop gets local time from `libc::localtime_r` (already a macOS dependency).
- No new wire message and no change to the frames of the sync protocol (design §2).
- The restore proof of the node does not change: `last_vector`, its `seq`, `Node::observation_mark`, and the target at the Allow (`apps/headless/src/ops.rs`) keep their behavior.
- `p2pass-headless` and `p2pass-desktop` never enable a test feature in a normal build (`scripts/check.sh` guards).
- The desktop names core items only in `apps/desktop/src/core_api.rs`, one `pub use` per line, and each name must match the `core_api_allowed` regex in `scripts/check.sh` (extend the regex when a task adds a name).
- Fixed texts (design §5, verbatim): menu item `Sync details…`; sheet title `Sync details`; `This Mac`; `Another device keeps the same records when it shows the same value. On the backup node, run `p2pass-headless status`. The values can differ for a few minutes while records are in transfer.`; `Last confirmed it had all records of this Mac: <time>`; `Last confirmed this Mac had all its records: <time>`; `Each time is the last time the two devices confirmed it. Records added later are not in it. Compare the fingerprints to see whether both keep the same records now.`; button `Done`.
- Plan call (copy not in the design): for a vault with no other member, the sheet shows `No other device is a member of this vault.` in place of the device list.
- Fingerprint display: `<n> records · <first 8 lowercase hex digits>` (U+00B7 between spaces); the node prints `fingerprint <8 hex>`.
- Time text (design §5): `today 14:14`, `yesterday 09:02`, `12 Nov 09:02` (local time, 24-hour, English month abbreviations), `never`; a time later than now + 5 min shows `never`.
- `scripts/check.sh` exits 0 at the end of every task (the known desktop flake `reveal_is_one_shot_and_cleared_on_selection_change` may be re-run once).

## Review Focus

1. A local edit right after a confirmation: the "last confirmed it had all records of this Mac" time must not move forward until a new vector from that device covers the new record (Task 2 core test, Task 7 controller test).
2. A clock step back on either device: a saved time ahead of the clock must not block a fresh lower time and must not show as a time (Task 4 floors test, Task 6 time-text test).
3. A vault left while its "Sync details" sheet is open: the sheet closes, the vault's saved times are dropped, nothing panics (Task 6 and Task 7 tests).
4. A member device with no name, or a very long name: the sheet shows the first 8 hex digits of its id, or elides the name, and the layout holds (Task 7 controller test and snapshot).
5. A node restart: `status` still shows both member times from `health.json` (Task 4 floors round-trip, Task 5 status test).

---

### Task 1: Core — the re-check timer resets on frames out and inbound `Records` only

**Files:**
- Modify: `crates/core/src/sync/session.rs` (module docs step 8; the `frames.next()` arm near line 478; `touch()` doc near line 956; tests)
- Modify: `crates/core/src/node.rs` (`NodeOptions::recheck_after` doc at lines 40-46; replace the test `longer_recheck_side_receives_the_peers_vector_in_an_idle_session` near line 1378)
- Modify: `apps/headless/src/service.rs` (the comment of `the_node_rechecks_later_than_the_desktop` near line 1100: the 6 min interval stays (R8), but it is no longer needed for freshness)
- Modify: `docs/superpowers/specs/2026-08-23-p2pass-design.md` (§5 step 8: a dated amendment "2026-11-13" after the 2026-11-11 one near lines 607-616)

**Interfaces:**
- Produces: no new public item. `SessionOpts` gets a `pub(crate)` test-only field `inbound_resets_recheck: bool` (default `false`; `#[cfg(test)]`-gated or always present but only set by tests) that restores the old rule, for the interop test.

- [ ] **Step 1: Write the failing tests** in `session.rs` tests:
  - `both_sides_receive_a_vector_in_an_idle_session` (replaces `equal_recheck_intervals_give_no_vector_to_the_side_that_fires_first`): equal intervals (default); after the completion, sleep `RECHECK_AFTER + 30 s` two times; assert that each side's observation list gained a `Observation::PeerVector` of the other side in each cycle.
  - `different_intervals_give_vectors_to_both_sides`: A 5 min, B 6 min; over 3 cycles of 6 min each side observes at least one new `PeerVector` per cycle.
  - `crossed_rechecks_do_not_loop`: equal intervals, idle 30 min; the number of `VersionVector` frames each tap wrote after `Done` is at most `30 / 5 + 1`.
  - `inbound_records_delay_the_recheck`: B pushes one record every 4 min for 20 min (a 5 min interval on A); assert that A wrote no `VersionVector` in that time and wrote one within 5 min + 30 s after the last push.
  - `a_long_transfer_sends_no_record_twice`: a backfill of many records whose frames arrive spread over more than one interval (use or add a tap seam that delays each frame); assert that every (author, seq) appears at most once in the sender's `Records` frames.
  - `an_old_rule_peer_still_syncs`: B with `inbound_resets_recheck: true`; a push from A that B's tap drops is backfilled after A's re-check; both sides reach the same records.
- In `node.rs` replace `longer_recheck_side_receives_the_peers_vector_in_an_idle_session` with `both_nodes_receive_vectors_in_an_idle_session`: the same setup (5 and 6 min), two idle cycles; assert that `times(&nb, pa)` **and** `times(&na, pb)` advance in each cycle (the old last assert inverts), and `sessions_started() == (1, 1)`.

- [ ] **Step 2: Run them; expect the new assertions to fail**
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-core --features mem-transport -- both_sides_receive different_intervals crossed_rechecks inbound_records a_long_transfer an_old_rule both_nodes_receive`
  Expected: FAIL (the side whose timer fires first gets no vector).

- [ ] **Step 3: Implement** in the `frames.next()` arm: keep `self.last_in = Instant::now()` for every frame; call `self.touch()` only for `Msg::Records { .. }` (or when `inbound_resets_recheck`). Update the module docs (step 8: "after `recheck_after` with no frame out and no `Records` in"), the `touch()` doc, the `NodeOptions::recheck_after` doc (both sides now send; the node's longer interval stays harmless, R8), the headless comment, and the spec amendment (what changed, why: the Mac never got fresh vectors; the `Records` exception and its 0.9 KB/s limit from design §3.1).

- [ ] **Step 4: Run the core suite**
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-core --features mem-transport`
  Expected: PASS. Fix every older test whose frame counts assumed the old rule, keeping what it pins (record the changed assertions in the report).

- [ ] **Step 5: Run `scripts/check.sh`**; expect exit 0.

- [ ] **Step 6: Commit** `feat(core): both sides of an idle session send re-check vectors`

---

### Task 2: Core — `PeerHadAll`, recorded at receipt

**Files:**
- Modify: `crates/core/src/sync/session.rs` (`Observation`, `on_first_vector`, the completion check near line 846, `receive_recheck` near line 705; a helper for the own snapshot)
- Modify: `crates/core/src/sync/health.rs` (`Seen`, `HealthMap::record`, `times`, `MemberHealth`)
- Modify: `crates/core/src/sync/manager.rs` (`observed`, `health`)
- Modify: `crates/core/src/node.rs` (`sync_health` doc)

**Interfaces:**
- Consumes: Task 1 (fresh vectors on both sides).
- Produces:
  - `Observation::PeerHadAll { at: u64 }` (wall ms of the core clock, read before the snapshot).
  - `MemberHealth { peer, name, received_all_at, peer_had_all_at: Option<u64>, last_vector }` (new field `peer_had_all_at`, public, documented as "the last time a vector of the member, received at that time, covered this device's own copy, which was complete and had no forked author").
  - `HealthMap::times(vault, peer) -> Times` (a small struct or a 3-tuple with `peer_had_all_at`; the builder's choice).

- [ ] **Step 1: Write the failing tests**
  - `health.rs`: `peer_had_all_is_kept_with_its_own_time` — `record(key, Observation::PeerHadAll { at: 7 }, now = 99)` gives `peer_had_all_at == Some(7)`, does not change `last_seq`, and does not touch `received_all_at` or `last_vector`.
  - `session.rs`:
    - `a_covering_recheck_records_peer_had_all` — after completion and one idle cycle, the observations of A hold `PeerHadAll { at }` with `at` equal to A's manual clock value.
    - `completion_records_peer_had_all` — the completion of the first exchange records `PeerHadAll` on both sides.
    - `a_vector_that_lacks_a_new_record_records_nothing` — A writes a record, B's tap drops the push, B's next re-check vector does not cover A's own vector: A records `PeerVector` but no new `PeerHadAll`.
    - `a_gap_records_no_peer_had_all`, `a_damaged_author_records_no_peer_had_all`, `a_forked_author_records_no_peer_had_all` — with the store states the F1 tests use (`Store::has_gaps`, a malformed author row, `forked_authors` non-empty).
  - `node.rs`: `sync_health_reports_peer_had_all_at` — two nodes after completion: each `MemberHealth.peer_had_all_at == Some(TEST_NOW_MS)`.

- [ ] **Step 2: Run them; expect FAIL** (`PeerHadAll` and the field do not exist).
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-core --features mem-transport -- peer_had_all`

- [ ] **Step 3: Implement**
  - A session helper `fn had_all_of_ours(&mut self, peer: &Vector) -> Result<Option<u64>>`: read `self.core.now_ms()` **first**; then, under one store guard, the capped own vector, `malformed == 0 && !has_gaps`, and `forked_authors` empty; return `Some(at)` when complete, not forked and `covers(peer, &own)`.
  - Call it on the first vector, on the peer's `Done` vector when the completion check passes, and in `receive_recheck`; observe `PeerHadAll { at }` when it returns `Some`.
  - `manager.observed` records `PeerHadAll { at }` with its own `at` (not `now`); `PeerVector` and `ReceivedAll` keep `now`.
  - `HealthMap` keeps `peer_had_all_at` per (vault, peer) (latest wins, as `received_all_at`); `forget(vault)` drops it too; `health()` fills `MemberHealth.peer_had_all_at`.

- [ ] **Step 4: Run** `CARGO_INCREMENTAL=0 cargo test -p p2pass-core --features mem-transport`; expect PASS. Fix the compile of `apps/headless` and `apps/desktop` (new field in `MemberHealth` literals in tests) without behavior change.

- [ ] **Step 5: Run `scripts/check.sh`**; expect exit 0.

- [ ] **Step 6: Commit** `feat(core): record when a peer had all records of this device`

---

### Task 3: Core — `Node::fingerprint`

**Files:**
- Create: `crates/core/src/fingerprint.rs` (the type, the encoding, the short form)
- Modify: `crates/core/src/store/mod.rs` (`Store::fingerprint`)
- Modify: `crates/core/src/node.rs` (`Node::fingerprint`)
- Modify: `crates/core/src/lib.rs` (`pub mod fingerprint;` or a re-export `pub use fingerprint::Fingerprint;`)

**Interfaces:**
- Produces:
  - `pub struct Fingerprint { pub records: u64, pub hash: [u8; 32] }` with `impl Fingerprint { pub fn short(&self) -> String }` (the first 8 lowercase hex digits of `hash`) and `impl Display` → `"<records> records · <short>"`.
  - `Store::fingerprint(&self, vault: VaultId) -> Result<Fingerprint>`.
  - `Node::fingerprint(&self, vault: VaultId) -> Result<Fingerprint>`: `Err(Error::NotFound)` for a vault the store does not hold (as `own_vector`); works while the core is locked.
  - Re-export path: `p2pass_core::Fingerprint`.

- [ ] **Step 1: Write the failing tests** (store-level tests may change rows with SQL, as the F1 tests do; two-device tests use `paired_cores` and a session):
  - `fingerprints_match_after_a_sync` — two cores after completion: equal `Fingerprint` (both fields).
  - `one_more_record_changes_the_fingerprint` — a save on A only: `records` differs by 1 and `hash` differs.
  - `quarantine_rows_are_in_the_fingerprint` — a row in `quarantine` raises `records` and changes `hash`.
  - `a_row_moved_to_quarantine_keeps_the_fingerprint` — move one row from `records` to `quarantine` with SQL: equal value before and after; a row in both tables counts once.
  - `damaged_wire_with_intact_columns_changes_the_fingerprint` — change one byte of `wire` and keep `record_hash` and every other column: different `hash`, equal `records`.
  - `malformed_rows_go_in_with_a_marker` — a NULL `wire`, a 3-byte author, a seq of 0: each gives a value different from the clean store, and the call does not fail.
  - `a_forked_suffix_and_an_undecodable_row_are_in_it` — each changes the value against a store without it.
  - `fingerprint_works_while_locked` — `Node::fingerprint` after `core.lock()` equals the value before.
  - `an_undetected_fork_records_peer_had_all_but_differs_in_fingerprint` (uses Task 2) — two devices whose stores hold different `wire` bytes under one (author, seq), no fork mark: the session records `PeerHadAll` on both sides, and the fingerprints differ (the documented limit, design §3.2).
  - `short_and_display` — `Fingerprint { records: 5, hash: [0x3f, 0x9a, 0x1c, 0x07, ..] }` → `short() == "3f9a1c07"`, `to_string() == "5 records · 3f9a1c07"`.

- [ ] **Step 2: Run; expect FAIL.**
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-core --features mem-transport -- fingerprint`

- [ ] **Step 3: Implement** `Store::fingerprint`: one query over `records UNION ALL quarantine` for the vault, reading `author`, `seq`, `wire`; per row the identity `(author, seq, blake3(wire))` with a marker form for a NULL/malformed author, a NULL/non-positive seq or a NULL `wire` (keep the raw value in it); deduplicate equal identities; sort; hash with BLAKE3 over a domain prefix `b"p2pass fingerprint v1"`, the vault id, and the length-prefixed identities. `records` = the number of distinct identities.

- [ ] **Step 4: Run** the core suite with `mem-transport`; expect PASS.

- [ ] **Step 5: Run `scripts/check.sh`**; expect exit 0.

- [ ] **Step 6: Commit** `feat(core): a per-vault fingerprint of every kept record`

---

### Task 4: Core — health floors with two times; the node uses them

**Files:**
- Create: `crates/core/src/sync/floors.rs`
- Modify: `crates/core/src/sync/mod.rs` and `crates/core/src/lib.rs` (exports)
- Modify: `crates/core/Cargo.toml` (`serde_json = "1.0.154"` under `[dependencies]`; remove it from `[dev-dependencies]`)
- Modify: `apps/headless/src/health_file.rs` (keeps only file I/O and the anyhow context around core's floors)
- Modify: `apps/headless/src/service.rs` (`save_floors`, the floors type)

**Interfaces:**
- Consumes: Task 2 (`MemberHealth.peer_had_all_at`).
- Produces (re-exported at the crate root):
  - `pub const AHEAD_LIMIT_MS: u64 = 5 * 60 * 1000;` and `pub fn not_ahead(at: u64, now: u64) -> bool` (moved from `health_file.rs`, same semantics).
  - `#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)] pub struct Floor { pub received_all_at: Option<u64>, pub peer_had_all_at: Option<u64> }`.
  - `pub struct HealthFloors` with:
    - `pub fn from_json(bytes: &[u8], now: u64) -> Result<HealthFloors>` — the old format (`{"floors":[{"vault","peer","received_all_at"}]}`) and the new one (both times optional); a time not `not_ahead` is left out; a bad id or bad JSON → `Err(Error::Schema(..))`.
    - `pub fn to_json(&self) -> Vec<u8>`.
    - `pub fn merge(&mut self, health: &[VaultHealth], now: u64) -> bool` — first drops each saved time that is not `not_ahead(at, now)` (marks unsaved), then takes each live time that is `not_ahead` and above the saved one; each of the two times on its own; true if anything changed.
    - `pub fn get(&self, vault: VaultId, peer: PeerId) -> Floor`.
    - `pub fn forget(&mut self, vault: VaultId) -> bool` (marks unsaved when it dropped something).
    - `pub fn is_unsaved(&self) -> bool`, `pub fn mark_saved(&mut self)`.
  - `apps/headless/src/health_file.rs`: `pub fn load(path: &Path, now: u64) -> anyhow::Result<HealthFloors>`, `pub fn save(floors: &mut HealthFloors, path: &Path) -> anyhow::Result<()>`, `pub fn merge_and_save(floors: &mut HealthFloors, health: &[VaultHealth], now: u64, path: &Path, always: bool) -> anyhow::Result<bool>` (same behavior as today, now with both times).

- [ ] **Step 1: Write the failing tests** in `floors.rs` (move the existing `health_file.rs` logic tests here and keep their assertions):
  - `old_format_loads` — the JSON `{"floors":[{"vault":"<64 hex>","peer":"<64 hex>","received_all_at":5}]}` → `get(..) == Floor { received_all_at: Some(5), peer_had_all_at: None }`.
  - `both_times_round_trip` — merge a health with both times, `to_json`, `from_json`: equal floors.
  - `a_time_ahead_of_the_clock_is_left_out_at_load` (existing test, both fields).
  - `a_step_back_lets_a_fresh_lower_time_replace_the_saved_one` — saved 14:00; `merge` with `now` = 12:01 and a live time 12:01 → returns true, `get` gives 12:01, `is_unsaved()`; after `to_json`/`from_json(now = 12:02)` it is still 12:01. Once for `received_all_at`, once for `peer_had_all_at`.
  - `forget_drops_a_vault` — and marks unsaved.
  - In `health_file.rs` keep the I/O tests (`missing_file_is_empty`, `corrupt_file_is_an_error`, `file_mode_is_0600`, `a_failed_save_is_retried_without_a_new_time`).

- [ ] **Step 2: Run; expect FAIL.**
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-core --features mem-transport -- floors` and `CARGO_INCREMENTAL=0 cargo test -p p2pass-headless --features test-seams -- health_file`

- [ ] **Step 3: Implement** the core module and the headless wrapper; the node's `status` member line keeps today's output in this task (Task 5 changes it).

- [ ] **Step 4: Run** core and headless suites (`--features mem-transport`, `--features test-seams`); expect PASS.

- [ ] **Step 5: Run `scripts/check.sh`**; expect exit 0.

- [ ] **Step 6: Commit** `refactor(core,headless): health floors in core, with two times and the clock step-back fix`

---

### Task 5: Node — `status` shows the fingerprint and the receipt-time "has all of ours"

**Files:**
- Modify: `apps/headless/src/proto.rs` (`VaultReport`, `MemberReport`)
- Modify: `apps/headless/src/service.rs` (`member_report`, the `Status` reply near line 1018)
- Modify: `apps/headless/src/status.rs` (the vault line)
- Modify: `docs/testing/headless-manual.md` (the `status` output block and its notes), `docs/adr/0026-headless-backup-node.md` (a dated note 2026-11-13: fingerprint, receipt-time coverage, both times saved)

**Interfaces:**
- Consumes: Task 2 (`peer_had_all_at`), Task 3 (`Node::fingerprint`, `Fingerprint::short`), Task 4 (`Floor`, `HealthFloors::get`).
- Produces:
  - `VaultReport { .., record_count: u64, fingerprint: String, .. }` — `record_count` is now `Fingerprint::records`; `fingerprint` is `Fingerprint::short()`, `#[serde(default)]`.
  - `MemberReport.peer_has_all_at` = the higher of the floor's `peer_had_all_at` and the live `peer_had_all_at` (both `not_ahead`); no display-time `covers` check any more; `received_all_at` as today.
  - The vault line: `vault <id> <status> members <n> records <n> fingerprint <8 hex>`.

- [ ] **Step 1: Write the failing tests**
  - `service.rs`: `status_reports_the_fingerprint` — `VaultReport.fingerprint == node.fingerprint(v).short()` and `record_count == node.fingerprint(v).records`.
  - `service.rs`: replace the tests of the old display-time check in `member_report` with `member_report_takes_the_higher_saved_or_live_peer_had_all_at` (floor 10, live 20 → 20; floor 30, live 20 → 30; a floor ahead of now is ignored).
  - `status.rs`: `vault_line_has_the_fingerprint` — the printed line equals `vault <id> InSync members 2 records 3 fingerprint 3f9a1c07` for a fixed report.
  - `service_tests.rs`: `status_after_a_restart_keeps_both_times` — a service with a saved `health.json` that holds both times reports them before any session.

- [ ] **Step 2: Run; expect FAIL.**
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-headless --features test-seams -- fingerprint peer_had_all restart_keeps`

- [ ] **Step 3: Implement**; update the manual (format block; "has all of ours" now means "when a vector of the member, received at that time, covered this node's complete copy"; `records` counts kept records, quarantine included) and the ADR note.

- [ ] **Step 4: Run** the headless suite and the restore drill (`cargo test -p p2pass-headless --features test-seams --test restore`); expect PASS.

- [ ] **Step 5: Run `scripts/check.sh`**; expect exit 0.

- [ ] **Step 6: Commit** `feat(headless): status shows the fingerprint and the receipt-time coverage`

---

### Task 6: Desktop — saved sync times and the time text

**Files:**
- Create: `apps/desktop/src/health_store.rs` (the Mac's `health.json`: read and write)
- Create: `apps/desktop/src/controller/sync_details.rs` (in this task: the time text, the floors in the controller, the save rule; Task 7 adds the sheet)
- Modify: `apps/desktop/src/platform/mod.rs` (a `local_offset_secs(at_ms: u64) -> i32` from `libc::localtime_r`'s `tm_gmtoff`; a non-macOS fallback returns 0)
- Modify: `apps/desktop/src/controller/mod.rs` (own the floors; load at start; the minute tick; save at quit), `apps/desktop/src/controller/devices.rs` (a successful leave calls `forget`), `apps/desktop/src/main.rs` (pass the path `data_dir()/health.json`; save in the quit sequence), `apps/desktop/src/bridge/mod.rs` (a 60 s `slint::Timer` that calls the controller's minute tick), `apps/desktop/src/core_api.rs` and `scripts/check.sh` (`HealthFloors`, `Floor`, `VaultHealth`, `MemberHealth`, `not_ahead`)

**Interfaces:**
- Consumes: Task 4 (`HealthFloors`, `Floor`, `not_ahead`, `AHEAD_LIMIT_MS`), Task 2 (`MemberHealth.peer_had_all_at`), `Node::sync_health`.
- Produces:
  - `pub fn sync_time_text(at_ms: Option<u64>, now_ms: u64, offset_at: impl Fn(u64) -> i32) -> String` in `controller/sync_details.rs`: `never` for `None` or for `at_ms > now_ms + AHEAD_LIMIT_MS`; otherwise local calendar day of `at` (with `offset_at(at)`) against the local day of `now` (with `offset_at(now)`): same day `today HH:MM`, previous day `yesterday HH:MM`, else `D Mon HH:MM` (no year; English `Jan`…`Dec`).
  - `health_store::load(path: &Path, now: u64) -> Result<HealthFloors, String>` (missing file → empty; a symlink, a file over 1 MiB, or bad JSON → `Err`, and the controller starts with empty floors and logs once) and `health_store::save(floors: &mut HealthFloors, path: &Path) -> Result<(), String>` (mode 0600, temp file in the same directory + rename; `mark_saved` on success).
  - The controller's minute tick: `merge(node.sync_health(), now)`; save when `is_unsaved()`; (Task 7: refresh an open sheet). The quit sequence: one last merge and save.

- [ ] **Step 1: Write the failing tests**
  - `sync_time_text` (unit tests in `sync_details.rs`, offset 3600 s, `now` = 2026-11-13 08:30 local): `today 08:05`; `yesterday 23:59` (2026-11-12 23:59 local); 2026-11-11 09:02 local → `11 Nov 09:02`; `None` → `never`; `now + 5 min + 1 ms` → `never`; `now + 4 min` → `today 08:34`; a DST change between `at` and `now` uses each time's own offset.
  - `health_store` tests: `missing_file_is_empty`, `save_then_load_round_trips`, `file_mode_is_0600`, `a_symlink_is_refused`, `a_file_over_the_limit_is_refused`.
  - `apps/desktop/tests/controller.rs`: `sync_times_survive_a_restart` (a controller with a temp data dir: after a sync and a minute tick, a new controller on the same dir has the times before any session); `leaving_a_vault_drops_its_saved_times`; `a_clock_step_back_does_not_block_a_fresh_time` (manual clock: saved 14:00, clock 12:00, a fresh confirmation at 12:01 is kept and saved).

- [ ] **Step 2: Run; expect FAIL.**
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --lib sync_details health_store` and `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --test controller -- sync_times leaving_a_vault_drops a_clock_step_back`

- [ ] **Step 3: Implement.**

- [ ] **Step 4: Run** `cargo test -p p2pass-desktop --lib` and `--test controller`; expect PASS.

- [ ] **Step 5: Run `scripts/check.sh`**; expect exit 0.

- [ ] **Step 6: Commit** `feat(desktop): keep the sync times over a restart`

---

### Task 7: Desktop — the "Sync details…" sheet

**Files:**
- Create: `apps/desktop/ui/sync_details.slint` (the global `SyncDetailsState` and the sheet component)
- Modify: `apps/desktop/ui/widgets/rows.slint` (the vault row's `actions`: `{ key: "sync-details", label: "Sync details…", disabled: root.item.leaving }` after `invite`; a `sync-details()` callback), `apps/desktop/ui/main.slint` and `apps/desktop/ui/main_model.slint` (wire the callback; show the sheet), `apps/desktop/src/controller/sync_details.rs` (open, close, refresh, view model), `apps/desktop/src/controller/mod.rs` (lock closes it; sync events of its vault refresh it; the minute tick refreshes it), `apps/desktop/src/bridge/mod.rs` (callbacks, model push), `apps/desktop/src/core_api.rs` and `scripts/check.sh` (`Fingerprint`)
- Modify: `apps/desktop/tests/controller.rs`, `apps/desktop/tests/snapshots.rs` (+ one golden PNG in `apps/desktop/tests/snapshots/`), `docs/testing/desktop-manual.md` (a new step under the sync section: open "Sync details…" on the Mac, compare its fingerprint with the node's `status`, both equal after "In sync")

**Interfaces:**
- Consumes: Task 3 (`Node::fingerprint`, `Fingerprint` Display), Task 6 (`sync_time_text`, the floors, the minute tick), Task 2 (`MemberHealth`).
- Produces:
  - `SyncDetailsState` (Slint global): `open: bool`, `vault-name: string`, `fingerprint: string` (the `Display` text), `devices: [SyncDeviceRow]`, `no-devices: bool`; callbacks `close()`.
  - `SyncDeviceRow { name: string, had-all: string, has-all: string }` where `had-all` = `Last confirmed it had all records of this Mac: <time>` and `has-all` = `Last confirmed this Mac had all its records: <time>`, each time the higher of the floor and the live value, through `sync_time_text`; `name` = the member name, or the first 8 hex digits of its id.
  - Controller: `open_sync_details(vault: VaultId)`, `close_sync_details()`, `refresh_sync_details()`.

- [ ] **Step 1: Write the failing tests** in `apps/desktop/tests/controller.rs`:
  - `sync_details_shows_the_fingerprint_and_the_devices` — two paired cores after completion: the view's `fingerprint` equals `node.fingerprint(v).to_string()`; one device row with the peer's name and both lines ending in `today HH:MM` of the manual clock.
  - `sync_details_without_other_members` — a vault with only this device: `no-devices` true and no rows.
  - `sync_details_unnamed_member_shows_its_id` — a member without a name: `name` is the first 8 hex digits of its peer id.
  - `a_local_edit_does_not_move_the_had_all_time` — after a save on this Mac whose push the peer's tap drops, a refresh keeps the old `had-all` time until the peer's next covering vector.
  - `sync_details_refreshes_on_a_sync_event_and_closes_on_lock` — a `SyncStatus` event of the vault refreshes the view; a lock sets `open` false.
  - `leaving_the_vault_closes_sync_details` — the leave of the shown vault closes the sheet.
  - `sync_details_is_disabled_while_leaving` — the vault row's action is disabled while its leave runs.
  - Snapshot `sync_details_sheet` (two devices, one with a very long name that elides).

- [ ] **Step 2: Run; expect FAIL.**
  Run: `CARGO_INCREMENTAL=0 cargo test -p p2pass-desktop --test controller -- sync_details a_local_edit leaving_the_vault_closes`

- [ ] **Step 3: Implement** the sheet in the style of the existing sheets (`widgets/sheet.slint`, the "About sync" sheet in `main.slint`); the hash part of the fingerprint text uses the monospace font of the app if one exists, else the normal font.

- [ ] **Step 4: Run** `--test controller`; write the golden with `P2PASS_UPDATE_SNAPSHOTS=1 cargo test -p p2pass-desktop --test snapshots`, look at the PNG, then run `cargo test -p p2pass-desktop --test snapshots`; expect PASS.

- [ ] **Step 5: Run `scripts/check.sh`**; expect exit 0.

- [ ] **Step 6: Commit** `feat(desktop): the Sync details sheet`

---

## After the tasks (not a task)

- The final whole-branch review (Claude and Codex), then one fix wave if needed (subagent-driven-development).
- Node update: build with `scripts/build-headless-linux.sh`, copy and `install` the binary on the host (the steps of 2026-11-12), `systemctl restart p2pass-headless`, then `status` (design §9).
- Mac: a signed build and its install wait for the user's profile renewal (design §9).
