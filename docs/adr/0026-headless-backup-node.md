# 0026 — Headless backup node: a full member on Linux with a file key store

Status: accepted · Date: 2026-11-10

## Context
The user keeps real passwords in p2pass on one Mac. If the laptop is lost or broken, the vaults
are lost: v1 has no export, and ADR 0019 settled on "paired devices are the backup". One device
is no backup. The user wants an always-on Linux machine that keeps a current copy and can give
a new Mac its vaults back.

ADR 0024 deferred a standalone (headless) binary that links the core (its option 2). The backup
node is that binary in part: it is built without the `read` command (the user, 2026-11-10: "let's
skip read for now").

## Options considered
1. **A full member** (`Role::Full`) with its own device identity and master password, running as
   a headless binary — chosen. It syncs like any device and can seal the vault key for a new
   device, so it can do the restore.
2. A `Storage` member ("blind peer", spec §4.2). Rejected: it holds only ciphertext and cannot
   seal the vault key for a new device, so it cannot do the restore.
3. An encrypted export file (a `.p2pass` file under a passphrase). Not rejected, but later
   (ADR 0019): it needs its own design and the user has to remember to make it.

## Decision
Option 1. The design is `docs/superpowers/specs/2026-11-10-backup-node-design.md`; in short:

- `apps/headless`, binary `p2pass-headless`, for Linux x86_64 (static musl build through
  `scripts/build-headless-linux.sh`). It also compiles on macOS for tests.
- A systemd service with the user `p2pass` and `/var/lib/p2pass` (mode 0700). The service runs
  locked: it syncs encrypted records and the master password is not in memory (ADR 0009).
- A new product key store `KeyStore::File`: the device keys and the vault topic keys are in
  0600 files in a 0700 directory, opened with `O_NOFOLLOW`, written by temp file and rename. It
  accepts only the accounts `device-identity` and `topic-key/<hex>` and refuses
  `biometric-local-key`. The KDF is `KdfParams::DESKTOP`.
- A control socket `DIR/control.sock` (mode 0600, peer uid check, the framing of spec §9.1).
  The running service is the only process that opens the core and the iroh endpoint. `join` and
  `invite` are clients: they send the master password, the service unlocks for that session
  only (one session at a time, 15 minutes at most) and locks again when the session ends for
  any reason.
- Commands: `init`, `run`, `join`, `invite`, `status`, `allow-relay`. No `read`, no write
  commands, no vault creation.
- `invite` is the restore: it stays after the admit until a version vector from the new device
  covers the restore target, and reports "admitted, synced", "admitted, not synced yet" or "not
  admitted". The target is the node's own version vector at the Allow (`Node::own_vector`): the
  contiguous marks per author. It proves a full copy only when it names every record that the
  node holds (`OwnVector::complete`): a record past a gap (an interrupted checkpoint) or a row
  with a damaged author is not in it, so then `invite` says "the node's copy of this vault has
  gaps; a full copy cannot be proven" and never "synced"; a fork has its own reason. Only a
  vector that the node recorded after the Allow counts, by the node's observation counter
  (`Node::observation_mark`), not by the wall time, so a step back of the clock cannot let a
  vector from before a leave prove a re-join. A local completion of the node is never proof.
  The proof binds to the confirmed joiner (`CoreEvent::JoinConfirm` carries the vault and the
  peer).
- `status` answers from `Node::sync_health()` (a read-only query, no new event for the desktop).
  It exits 1 for a service that does not answer, a node with no vault, a `Paused` vault, a fork,
  or no sync with another member within `--max-age` (24 hours by default). The
  `received_all_at` times survive a restart in a node-owned file, `DIR/health.json`; the last
  vectors (`peer_has_all_at`) do not, until each member sends one again.
- The node's sessions re-check at 6 minutes, longer than the desktop's 5, so the desktop's
  re-check vectors always reach the node and give the proof.
- Relayed joins (a change in core and in the desktop's join sheet and confirm dialog): see
  ADR 0002. The node's `join` asks `y/N` on the terminal; its `invite` shows the relay line.
  The node turns on "Allow relayed sync" for every vault it joins.

## Consequences
- **Exception to "nothing secret on disk in plaintext" (spec §4.5).** The node's key file holds
  the device keys and topic keys in plaintext, protected by file mode only. The user decided on
  2026-11-10 that a 0600 file is enough for now. A copied disk lets an attacker sync ciphertext
  and act as this device for sync, but not read entries without the master password. A TPM or
  `systemd-creds` key store stays later.
- **Control socket.** Access is limited to the node's own uid and root. The password and the
  invite code cross it as lower-case hex, so the JSON parser borrows them from the zeroized
  frame and keeps no copy of its own; both ends zeroize their buffers. A reply that waits for a
  client that does not read never delays the end of a session (the core locks first). The socket is also the base that the
  phase-2 `ext.sock` can share (same framing).
- **The node's password is needed for a restore.** A forgotten password makes the node no backup.
  The lost laptop stays a member of the vault (ADR 0008: no removal in v1).
- **Relayed joins** change the join protocol's path policy, not the wire messages. Each side
  follows its own consent for the vault toggle.
- A restored disk image of the node next to the original gives two endpoints with one device
  key. The manual forbids it.
- The node's `init` stores the device name in `DIR/device-name`, because the core does not keep
  it. `status` exits 1 for a node with no vault, so a monitor does not report a node that
  backs up nothing as healthy.
- Out of scope, later: `read` on the node, a TPM key store, `--require DEVICE`, a macOS build,
  `.deb` packages, device removal.
- Manual checks H1–H9: `docs/testing/headless-manual.md`.

## Note 2026-11-13: fingerprint and receipt-time coverage

Design: `docs/superpowers/specs/2026-11-13-sync-details-design.md`.

- `status` shows a fingerprint per vault: `vault <id> <status> members <n> records <n>
  fingerprint <8 hex>`. `records` is now the fingerprint's count (records and quarantine).
- "has all of ours" no longer comes from a check at display time. It is core's receipt-time
  `peer_had_all_at`: the time a vector of the member covered this node's complete, fork-free
  copy, read before the snapshot (design §3.2). A local edit does not move it forward.
- This corrects two statements above. Since 2026-11-13 both sides of an idle session send
  re-check vectors (design §3.1). The 6-minute node interval stays (ruling R8) but the proof
  no longer needs it. The `peer_has_all_at` time is no longer lost at a restart: both times
  of a member are saved in `DIR/health.json` and shown by `status` before any session.
- The restore proof (`last_vector`, its `seq`, the target at the Allow) does not change.
