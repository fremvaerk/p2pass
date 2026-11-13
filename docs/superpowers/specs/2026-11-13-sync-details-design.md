# p2pass sync details (fingerprint and per-device sync times) — design

Date: 2026-11-13 · Status: draft for the user's approval · Builds on: the backup node
(`docs/superpowers/specs/2026-11-10-backup-node-design.md`, ADR 0026) and the sync design
(`docs/superpowers/specs/2026-08-23-p2pass-design.md` §5).

This document says what to build and why. The implementation plan comes after the user approves
it (superpowers:writing-plans). "Designer's call" marks a choice made without the user; the user
can still change it. §10 lists every designer's call in one place.

## 1. Intent

On 2026-11-12 the user installed the backup node (`p2pass-headless`) on an always-on Linux host
and joined it to two vaults. The user then asked (2026-11-13): "Is there a way to see that the
devices are synced? Like showing latest commit or something?"

Today only the node can show sync health (`p2pass-headless status`: per member, "last received
all" and "has all of ours"). The Mac shows only "In sync", "Syncing…" or "No other device online"
for a vault, without the device or a time. No value can be compared on both screens.

The user chose (2026-11-13) the **full version** of two features:

1. **A sync fingerprint per vault**, like a commit id: a record count and a short hash of every
   record the device holds of the vault. The same value on two devices means that they hold the
   same records. The Mac and the node both show it.
2. **Per-device sync times on the Mac**, with the same meaning as the node's two `status` times:
   when the other device last had every record of this Mac, and when this Mac last had every
   record of the other device.

The full version includes a **core sync change** (§3), because without it the Mac never gets fresh
times in a long idle session (§3.1).

## 2. Goals, non-goals, anti-goals

Goals:

- G1. Each device shows, per vault, `<n> records · <8 hex digits>`. Two devices that hold the same
  record set show the same value; two devices that do not, show different values (with a
  negligible chance of a false match, §4).
- G2. The Mac shows, per vault and per other member device, the two times of §5. They mean what
  the node's `status` times mean, from the same core values (§3.2).
- G3. In a long idle session the times on both sides stay fresh: each lags the real state by at
  most about one re-check interval (5 min on the Mac, 6 min on the node).
- G4. The Mac keeps the times over an app restart (as the node does in `health.json`).
- G5. The node's `status` shows the fingerprint on each vault line.

Non-goals:

- No list or diff of the records or entries that differ. The fingerprint only says "same" or "not
  the same".
- No change to the restore proof of the backup node (design 2026-11-10 §4.4, findings F1/F2). It
  keeps its own rules (`seq > mark`, the target vector at the Allow).
- No new wire message and no change to the sync protocol frames (§3.1 changes only when a device
  sends an existing frame).
- No history of fingerprints or times. Only the current fingerprint and the latest times.
- No fingerprint in the CLI companion or elsewhere.

Anti-goals (a failure even if it works):

- A1. A time that claims more than was proven. "Has all records of this Mac at T" must mean that a
  vector from that device, received at T, covered this Mac's full own copy at T.
- A2. A fingerprint or time that leaks a secret. The fingerprint hashes only values that sync
  already sends in clear inside the encrypted channel (author, seq, the record hash of the
  ciphertext). It holds no key and no plaintext.
- A3. Broken sync with a device that runs an older build.
- A4. A re-check loop or a large rise in traffic.

## 3. Core: fresh vectors in both directions

### 3.1 The re-check timer (the reason for the core change)

Today (`crates/core/src/sync/session.rs`, step 8 and `touch()`): a session sends a re-check
`VersionVector` after `recheck_after` with **no frame in or out**. Any frame in either direction
resets the timer (`session.rs:480` and `:953`). In an idle session, only the side whose timer fires
first sends; its frames reset the other side's timer. The receiver answers a re-check only when
it has records to backfill or lacks records (`on_recheck`, `ask`). When the two devices hold the
same records, no answer comes.

With the desktop at 5 min and the node at 6 min (ruling R8 of the backup node), the Mac always
fires first. The node receives the Mac's vector every 5 minutes and its times are fresh. The Mac
receives a node vector only at the session start (or after a transfer the node asked for). A
session can stay open for days, so the Mac's times would show the session start.

**Change:** an inbound `Members` or `VersionVector` frame no longer resets the re-check timer.
A frame **out** and an inbound **`Records`** frame still reset it (designer's call, after the
builder check). Each side then sends its own re-check after `recheck_after` without data, also
while the other side sends re-checks.

- Why `Records` still resets it: during a long transfer (a first sync, a backfill, a restore over a
  slow relay: a record is up to 64 KiB, a frame up to 256 KiB, and the desktop expects links below
  about 21 KB/s) the receiver sends nothing. If its timer fired, the sender would keep the old
  vector until its queue is empty (`pending_recheck`) and then backfill from it, so it would send
  again the records it wrote meanwhile (A4). A `Records` frame in shows that data flows, so no
  re-check is due.
- Cost: while the peer pushes new records more often than once per interval (the user edits on the
  Mac), this side sends no re-check, and the other side's times wait until the pushes stop for one
  interval. The times are then older than the real state, never newer (A1).
- The answer to a re-check does not change (`on_recheck`: backfill, and the own vector only when
  this side lacks records). Two re-checks that cross each other each get at most a backfill and
  one own vector, so no loop starts (A4).
- Traffic in an idle session per vault: one `Members` + one `VersionVector` per side per interval,
  instead of one pair per interval in total.
- An older build interoperates (A3): it receives more re-checks, which it answers as today. With an
  older peer, the new side still gets fresh vectors only from its own re-checks' answers, so its
  times can stay old in that pairing; the fix needs both sides on the new build.
- The node keeps `NODE_RECHECK` = 6 min (R8). It is no longer needed for freshness but stays harmless.
  The restore proof is unaffected: it needs a vector from the joiner after the Allow, and the
  joiner now sends one every 5 minutes on its own.
- The other uses of incoming frames stay: `last_in` (the `NETWORK_WAIT` check while own writes are
  blocked) still updates on every frame in.
- Every place that states the old rule changes with it (the builder check found these):
  - spec §5 step 8 and its 2026-11-11 amendment (`docs/superpowers/specs/2026-08-23-p2pass-design.md`
    around lines 607-616): a dated amendment (2026-11-13);
  - the session module docs (`crates/core/src/sync/session.rs` step 8, `touch()`);
  - the doc of `NodeOptions::recheck_after` (`crates/core/src/node.rs:42-46`), which says that a
    device that needs its peers' vectors must use a longer interval;
  - the test `longer_recheck_side_receives_the_peers_vector_in_an_idle_session`
    (`crates/core/src/node.rs:1378`), which asserts that the side that fires first gets no vector;
  - the F7 comment and test `the_node_rechecks_later_than_the_desktop`
    (`apps/headless/src/service.rs:1100-1105`);
  - ADR 0026 (a dated note).

### 3.2 A second observation: "had all of ours"

Today `HealthMap` keeps, per (vault, peer), `received_all_at` (this device held every record the
peer offered) and `last_vector` (the peer's last vector and when it came). The node's `status`
computes "has all of ours" at display time: the last vector covers the node's own vector **now**
(`apps/headless/src/service.rs` `member_report`). After any new local record, that check fails
until the peer's next vector, and the value then shows "never" for a few minutes.

**Change:** core records the second time itself, at the time the vector arrives:

- New `Observation::PeerHadAll` (name is the builder's), recorded when a received vector (the
  first vector of a session, or a re-check) covers this device's own vector at that moment **and**
  this device's own copy of the vault is complete in the F1 sense (`OwnVector.complete`: no gap,
  no damaged author value) **and** no author of the vault is marked forked on this device. The own
  vector caps a forked author, and sync does not send the records at and above the fork (SQ40), so
  a covering vector does not prove that the peer holds them. An incomplete or forked own copy
  never records it (A1; designer's call, after the builder check). Today's node `status` check
  accepts the capped vector; with this change it fails closed on a fork too.
- `MemberHealth` gets `peer_had_all_at: Option<u64>` (wall ms). `received_all_at` and
  `last_vector` stay as they are; the restore proof keeps using `last_vector` and its `seq`.
- The node's `status` takes "has all of ours" from this value (with the floor of §6), and no longer
  computes it at display time. The wording of the `status` lines does not change.

## 4. The fingerprint

- Set: every row of the vault in `records` and in `quarantine`. This is the set that sync offers
  (quarantined records are forwarded too, SQ11) and the set the F1 gap check reads
  (`Store::has_gaps`).
- Input: for each row, sorted by (author, seq, record_hash): the author (32 bytes), the seq (8 bytes,
  big-endian), the `record_hash` (32 bytes, the BLAKE3 of the wire bytes). A row with a NULL or
  non-positive author or seq goes in with a fixed marker, so a damaged copy never matches a clean
  one. The exact encoding and the domain prefix (for example `p2pass fingerprint v1` and the vault
  id) are the builder's.
- Output: `Fingerprint { records: u64, hash: [u8; 32] }`, where `records` is the number of rows.
  Display: `<records> records · <first 8 lowercase hex digits of hash>`, for example
  `5 records · 3f9a1c07`. Eight hex digits give a 1 in 4 billion chance that two different sets
  show the same value. That is enough for a visual check.
- API: a `Node` method (for example `Node::fingerprint(vault) -> Result<Fingerprint>`) that works
  while the core is locked, as `Node::own_vector` does. It reads the store on each call (no cache).
- Two devices show different values for a short time while a record is in transfer. The text next
  to the value says so (§5).

## 5. Mac: "Sync details…"

- The vault row's "…" menu gets **Sync details…** after "Invite a device…" (designer's call). It
  opens a sheet in the existing sheet style (`widgets/sheet.slint`), with one button, **Done**.
- Sheet content (designer's call for the exact layout; the texts below are fixed):
  - Title "Sync details", and the vault name.
  - "This Mac" and the fingerprint, for example `5 records · 3f9a1c07` (the hash in the monospace
    font).
  - The line: "Another device holds the same records when it shows the same value. On the backup
    node, run `p2pass-headless status`. The values can differ for a few minutes while records are
    in transfer."
  - For each other member device of the vault, in the order of the core's member list: the device
    name (or the first 8 hex digits of its id when it has no name), then two lines:
    - "Has all records of this Mac: <time>" — `peer_had_all_at` (with the floor of §6).
    - "This Mac has all its records: <time>" — `received_all_at` (with the floor of §6).
  - `<time>`: "today 14:14", "yesterday 09:02", or "12 Nov 09:02" (local time, 24-hour), or
    "never". A time later than now plus 5 min (a clock step back) shows "never" (as `health_file`
    `not_ahead`).
- The sheet refreshes when it opens, on each sync event of its vault, and once a minute while it is
  open (designer's call).
- It closes on lock, like the other sheets. It is not available while the vault is being left.
- A snapshot test pins the sheet (one golden PNG), and controller tests pin the texts and the time
  format.

## 6. Keeping the times over a restart

- Move the floor **logic** of `apps/headless/src/health_file.rs` into core, so the node and the Mac
  share it (designer's call): the floors type, merge, get, `not_ahead`, `AHEAD_LIMIT_MS`, and the
  JSON form of the file (to and from bytes, with core's error type). `serde_json` becomes a normal
  dependency of core (today a dev-dependency); no `anyhow` in core. The floors now hold two times
  per (vault, peer): `received_all_at` and `peer_had_all_at`. A file of the old format (only
  `received_all_at`) still loads.
- The file **I/O** stays in each app (the builder check found it in `apps/headless/src/paths.rs`:
  `write_private` with temp file + rename, `read_private` with the symlink refusal and the owner
  check, also used by other node code). The node keeps its code; the Mac writes its file with the
  same rules (0600, temp file + rename, no symlink, the 1 MiB read limit) in its own module.
- Node: unchanged place, `DIR/health.json`.
- Mac: `~/Library/Application Support/p2pass/health.json`, mode 0600 (the folder is 0700). It holds
  vault ids, device ids and times, no secret.
- Save: when a floor grew, at most once a minute, and when the app quits (designer's call; the node
  keeps its present rule).
- A left vault drops its floors (as `HealthMap::forget`).

## 7. Node: `status`

- The vault line gets the fingerprint, and `records` becomes the fingerprint's count (rows in
  `records` and `quarantine`; today it counts `records` only):
  `vault <id> <status> members <n> records <n> fingerprint <8 hex>`.
- The member lines keep their wording; "has all of ours" comes from §3.2.
- The exit rule of `status` does not change.
- The control-socket reply gets the new field. Client and service are one binary, but the field has
  a serde default, so a reply without it still parses.
- Update `docs/testing/headless-manual.md` (the `status` format) and ADR 0026 (a dated note).

## 8. Tests the plan must include

- Session: in an idle session with equal and with different intervals, **both** sides observe a
  vector of the other within one interval (replaces the tests
  `equal_recheck_intervals_give_no_vector_to_the_side_that_fires_first` in `session.rs` and
  `longer_recheck_side_receives_the_peers_vector_in_an_idle_session` in `node.rs`); crossed
  re-checks give no loop (a bounded frame count over several intervals); a long one-way transfer
  of `Records` frames, longer than one interval, gets no re-check from the receiver and sends no
  record twice; an old-rule peer still syncs.
- Health: `PeerHadAll` is recorded only when the vector covers the own vector at receipt and the own
  copy is complete and has no forked author; a gap, a damaged row or a fork records nothing.
- Fingerprint: equal for two devices after a sync; different after one more record on one side;
  includes quarantine rows; a damaged row changes it; works while locked.
- Floors: the old file format loads; both times merge and save; a time ahead of the clock is dropped.
- Desktop: the menu item, the sheet texts, the time format ("today", "yesterday", date, "never"),
  the refresh on a sync event, and the closing on lock; one snapshot.
- Node: the `status` line with the fingerprint; the member line from `peer_had_all_at`.

## 9. Delivery

- Work on `main`, test first, then one Codex review (the user asked for Codex reviews before).
- `scripts/check.sh` must pass.
- The Mac part becomes visible only after a signed build is installed. The development provisioning
  profile expires on 2026-11-14: the signed install must happen before then, or after the user
  renews the profile.
- The node gets the new binary through the install steps of 2026-11-12 (copy, `install`, restart the
  service). The service restart locks nothing new: the node is locked while idle.
- Both sides need the new build for fresh times on the Mac (§3.1). The fingerprint works as soon as
  each side has it.

## 10. Designer's calls

1. "Sync details…" as an item of the vault's "…" menu, opening a sheet (not in the static "About
   sync" sheet).
2. The two time lines and their texts on the Mac (§5), and the time format.
3. The fingerprint covers `records` and `quarantine`, with damaged rows marked (§4); 8 hex digits.
4. The node's `records` count becomes the fingerprint's count (§7).
5. `PeerHadAll` recorded at receipt, only for a complete own copy without a forked author (§3.2);
   the node's `status` uses it instead of the display-time check.
6. The floor logic and its JSON form move into core (`serde_json` becomes a normal dependency);
   the file I/O stays in each app; the floors hold both times; the Mac saves at most once a minute
   and at quit (§6).
9. An inbound `Records` frame still resets the re-check timer; inbound `Members` and
   `VersionVector` frames do not (§3.1).
7. The sheet refreshes on open, on sync events and once a minute (§5).
8. `NODE_RECHECK` stays at 6 min (§3.1).
