# p2pass headless backup node — design

Date: 2026-11-10 · Status: draft for the user's review (revised after a Claude builder check and a
Codex review) · Phase slot: 1.5 (after phase 1, before phase 2; the user agreed on 2026-11-10 that
it comes before the browser extension).

This document says what to build and why. The implementation plan comes after the user approves
it (superpowers:writing-plans). "Designer's call" marks a choice made without the user; the user
can still change it. §9 lists every designer's call in one place.

## 1. Intent

The user now keeps real passwords in p2pass on one Mac. If that laptop is lost or broken, the
vaults are lost: v1 has no export, and "paired devices are each other's backup" (ADR 0019).

The user wants a **standalone p2pass device that runs on an always-on Linux machine**. It is a
normal, full member of each vault. It syncs all the time, so it keeps a current copy. When the
laptop is lost or broken, the user installs p2pass on a new Mac, and the new Mac joins each vault
through an invite that the node creates. After that the new Mac has all entries again.

The node is the first form of the "standalone (headless) CLI" that ADR 0024 deferred (its
option 2), but without the `read` command (the user, 2026-11-10: "let's skip read for now").

## 2. Goals, non-goals, anti-goals

**Goals**

- G1. A headless binary for Linux x86_64 that is a `Full` member of the vaults it joins, with its
  own device identity and its own master password.
- G2. It runs as a systemd service and syncs the encrypted records while it is locked (ADR 0009).
  The master password is not in memory while the service runs.
- G3. It joins a vault from an invite code that the desktop shows (paste, no camera), with the SAS
  check of §6.
- G4. It creates an invite for a new device (the restore), with the SAS check of §6, and stays
  until the new device has the records.
- G5. The user can see how current the backup is: for each vault, the sync state now, and for
  each other member device the time of the last completed sync session with it. A monitor can
  alert on a stopped service, a paused sync, a fork, or no sync for too long.
- G6. A restore drill is part of the acceptance: a new desktop device joins from the node while
  the original laptop is off, and shows every entry.

**Non-goals (v1 of the node)**

- Reading secrets on the node: no `read`, no `list` of values, no export (later; it makes the node
  a second place where secrets are readable and needs its own design).
- Writing entries, creating vaults, leaving a single vault, changing the master password.
  Designer's call: none of them is needed for backup and restore; core already has create, leave
  and password change, so each one is a small later addition.
- A `Storage` ("blind peer") member (§4.2 of the spec). It holds only ciphertext and cannot seal
  the vault key for a new device, so it cannot do the restore of G4.
- The TPM / `systemd-creds` key store (the user chose the plain 0600 file for now).
- A macOS product build of the node (the crate compiles on macOS for tests only, §4.1), Windows,
  packages (`.deb`), auto-update.
- A control socket into the running service (§4.4).
- Device removal or key rotation (ADR 0008 is still deferred).
- A restore of the Mac from Time Machine or with Migration Assistant. Spec §4.1 calls that path
  "intent, not yet verified". The manual says only that it is not verified and that the fresh
  install of §4.5 is the supported restore (designer's call).

**Anti-goals (a failure even if it works)**

- A1. The local key, a vault key or any entry content on disk in plaintext. Only the device keys
  and the `topic_key`s are in the key file (§4.2).
- A2. The master password or an invite code on the command line, in an environment variable, in a
  file, on stdout, in the journal or in shell history.
- A3. A core dump or a log line that holds a secret.
- A4. A weaker security model for the existing devices. The desktop app and the wire protocol do
  not change. A small read-only core API for the node is allowed (§4.4).
- A5. A relay in the normal case. The relay policy stays as in ADR 0002 (§4.6).
- A6. A backup that looks current but is not: a stopped service, a paused sync, a fork or an old
  last sync must make `status` fail (G5).

## 3. Constraints and facts

- The core and `net-iroh` already run on Debian 12: plan 1C ran the dev tool `p2pass-node` on the
  test host with a static musl build:
  `cross build --release -p p2pass-net-iroh --features dev-node --bin p2pass-node --target x86_64-unknown-linux-musl`
  (OrbStack Docker, ~3.5 min cold).
- Test host: `user@172.16.16.10`, Debian 12, x86_64, 4 cores, 3.7 GiB RAM, passwordless sudo,
  avahi inactive, IPv6 link-local only. The Claude Code Bash tool has no macOS Local Network
  access; LAN work goes through an Orca terminal (project memory note `lan-test-setup`).
- The dev tool `crates/net-iroh/src/bin/p2pass-node.rs` (feature `dev-node`) already does `init`,
  `invite`, `join`, `serve` and `allow-relay` against the real core. It is "a dev tool, not a
  product binary": it uses `KeyStore::InsecureFile` (behind the `test-keystore` feature, which a
  product must never turn on), the fast test KDF (`KdfParams::TEST`), and a password on the
  command line. It stays as it is, with its name and its warning header. Its `run_node` calls
  `vault().list()` at the start (`p2pass-node.rs:671`), which needs an unlocked core
  (`crates/core/src/vault.rs:315-317`); a locked `run` cannot reuse that part unchanged.
- The desktop invite sheet shows the invite code as selectable text with a Copy button
  (`apps/desktop/ui/invite.slint`), and the join sheet accepts a pasted code
  (`apps/desktop/ui/join.slint`). The desktop app needs no change.
- The master password is per device: local key = Argon2id(master password, per-device salt)
  (§4.1). Both sides of a join must be unlocked: the inviter seals the vault key, and the joiner
  wraps the received vault key with its local key (§6).
- **Every join needs a direct path.** The joiner always connects with `PathPolicy::DirectOnly`
  (`crates/core/src/join.rs:443`); without a direct path the connect fails with `RelayOnly`
  (`crates/core/src/transport.rs:76-78`). The "Allow relayed sync" toggle has no effect on joins;
  it applies only to sync.
- Vault names are in the `VaultMeta` record, which is encrypted with the vault key. A locked
  process knows vault ids, members and peers, not names (§4.5).
- Sync signals in core today:
  - `CoreEvent::SyncStatus` comes only when a vault's status changes
    (`crates/core/src/sync/manager.rs:955-967`). `SyncStatus::InSync` carries no peer and no time
    (`crates/core/src/core.rs:144-155`), and means "every member that is reachable now has
    completed a session".
  - A completed session sets a flag and sends no event (`Manager::completed`,
    `crates/core/src/sync/manager.rs:1591-1600`). After its first completion a session stays open
    in its live phase, with a re-check every 5 minutes (`crates/core/src/sync/session.rs:11-21`).
    A vault can thus stay `InSync` for days with no event.
  - `peers.last_seen` is the time of the last `Hello`, not of a completed sync
    (`crates/core/src/sync/manager.rs:1623-1630`).
  - Records that arrive while the core is locked send no event (`crates/core/src/ingest.rs:4-7`).
  - `CoreEvent::ForkDetected` exists; after a fork the node refuses that author's later records,
    but sessions still complete, so the vault can still show `InSync`.
  - Join events: `JoinConfirm`, `JoinConfirmClosed`, `JoinAdmittedNoAck`. There is no "join
    complete" event: an inviter knows the join is complete from `VaultsChanged` after the admit
    plus no `JoinAdmittedNoAck` in its window. The `JoinAck` means the joiner installed the keys
    and the member chain; the record sync starts only after it (`crates/core/src/join.rs:499-531`).
- `CoreEvent` is not `#[non_exhaustive]` and the desktop's `match` on it is exhaustive
  (`apps/desktop/src/controller/mod.rs:745-826`). A new `CoreEvent` variant would change the
  desktop; a new query method does not.
- The loopback bind for localhost tests (`IrohTransport::bind_with`) exists only with the
  `test-support` feature of `net-iroh` (`crates/net-iroh/src/lib.rs:174-182`).
- `scripts/check.sh` runs `cargo clippy --workspace --all-targets` and `cargo test --workspace`
  on the Mac, and already guards the desktop's `test-seams` feature with `cargo tree`.
- One device key may run in only one iroh endpoint at a time. The dev tool enforces this with an
  exclusive lock on `DIR/node.lock` for every network command.
- The project rule: keep the architecture and the code simple, no overengineering
  (`docs/project.md`).

## 4. Design

### 4.1 Binary, crate and test seams

- New crate `apps/headless`, binary **`p2pass-headless`** (designer's call: the name does not
  collide with the dev tool `p2pass-node`, and it matches ADR 0024's "standalone (headless)"
  wording, so `read` can join it later without a rename).
- It links `p2pass-core` and `p2pass-net-iroh`. The release binary must not enable
  `test-keystore`, `test-support`, `dev-node` or `testutil`.
- The crate compiles on macOS and Linux (designer's call), so `scripts/check.sh` keeps working on
  the Mac. Linux-only calls (`prctl`) are behind `cfg(target_os = "linux")`.
- A test-only cargo feature of the crate (for example `test-seams`, as in the desktop) turns on
  the loopback bind (through `net-iroh/test-support`) and a test input path for the prompts.
  `scripts/check.sh` gets a `cargo tree` guard that the release build does not enable it.
- The builder may lift code from the dev tool (argument parsing, the lock file, the event loop of
  `serve`, the invite/join flows), but the product binary is its own file.
- Build: a static `x86_64-unknown-linux-musl` binary with `cross`, as above, through a script in
  `scripts/`. CI for the Linux target is the builder's call.

### 4.2 Key store

- New product variant `KeyStore::File(PathBuf)` in `crates/core/src/keystore.rs`, compiled on
  `cfg(unix)`. It does **not** reuse `write_private` as it is: that helper uses a predictable temp
  name and `create(true).truncate(true)`, which follows a symlink and keeps an old file's mode
  (`keystore.rs:438`). The new store:
  - checks at open that the data directory and the key directory are owned by the running user,
    are real directories (not symlinks), and have mode 0700; it refuses to start otherwise;
  - works relative to the opened directory handles (`openat`-style), so a path swap after the
    check has no effect;
  - writes each account through a temp file created with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode
    0600, then `fsync` of the file, `rename`, and `fsync` of the directory;
  - reads with `O_NOFOLLOW` and checks on the opened descriptor that the file is a regular file,
    owned by the user, mode 0600;
  - accepts only the account names `device-identity` and `topic-key/<64 hex>`, and **refuses**
    `biometric-local-key` and any other name: on the node that account would be the local key in
    plaintext, which breaks A1. The node never enables biometric unlock.
- Spec impact: §4.5 says "Nothing secret is ever written to disk in plaintext." Add the node's key
  file as the one exception, with the reason (the user's decision on 2026-11-10: a 0600 file is
  enough for now; a copied disk lets an attacker sync ciphertext and act as this device for sync,
  but not read entries without the master password). §4.1 gets a line for where the node keeps
  the device keys.
- The KDF uses the desktop parameters (`KdfParams::DESKTOP`: m=64 MiB, t=3, p=4), never
  `KdfParams::TEST`.

### 4.3 Data directory and service

- One data directory is one device: `DIR/p2pass.db`, `DIR/keys/`, `DIR/node.lock`,
  `DIR/status.json`. Default `DIR`: `/var/lib/p2pass`; `--dir` overrides it.
- A system service with a dedicated user `p2pass` (designer's call). The install step (a script
  or the manual's commands) creates the user and `/var/lib/p2pass` with owner `p2pass` and mode
  0700 **before** `init`; the unit file sets `StateDirectory=p2pass` and `StateDirectoryMode=0700`
  so systemd keeps that mode. The database holds member and peer ids in plaintext, so the
  directory is not world-readable.
- The unit runs `p2pass-headless run`, restarts on failure, and uses the usual systemd hardening
  (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `LimitCORE=0`, and
  `RestrictAddressFamilies` that still allows what iroh needs, AF_NETLINK included). The exact
  list is the builder's call; it must not break mDNS or the iroh path detection.
- **Maintenance wrapper** (designer's call): `join` and `invite` need the service stopped (§4.4).
  A small shell script `p2pass-headless-admin join|invite [ARGS]`, run with sudo, stops the
  service, runs the command as the user `p2pass` on the TTY, and starts the service again on any
  exit (a `trap`), also on Ctrl-C or an error. A lost SSH session can still leave the service
  stopped; `status` then fails on the stale heartbeat (§4.4), so a monitor sees it.
- Swap: the running service holds only the device keys and topic keys, which are on disk anyway.
  `join` and `invite` hold the master password, the local key and vault keys for a short time.
  The manual says: use a host with no swap or with encrypted swap, and no hibernation. Locking
  memory (`mlockall`) in the interactive commands is the builder's call.

### 4.4 Commands

| Command | Unlocks? | Network lock? | What it does |
|---|---|---|---|
| `init [--name NAME]` | sets the password | no | Creates the device identity and the master password (asked twice, on the TTY). `NAME` is the device name that other devices show; default: `p2pass backup (<hostname>)`. Refuses if `DIR` already has a device. |
| `join` | yes | yes | Asks for the invite code on the TTY with echo off (not as an argument), then the master password. Prints the 6-digit code and tells the user to compare it with the desktop's confirm dialog. On success prints the vault id, waits for the first completed sync (bounded), locks and exits. |
| `invite [VAULT_ID]` | yes | yes | Asks for the master password. Without `VAULT_ID` it lists the vaults with their names (now readable) and asks which one. Shows the invite code and the expiry. When a device asks to join, shows its device name and the 6-digit code and asks `Allow? [y/N]`. After the admit it **stays and syncs** until a session with the new device has completed (bounded, default 10 minutes, a flag changes it), then locks and exits. |
| `run` | no | yes | The service: starts the node locked and syncs until SIGTERM. Logs state changes to stderr (journald), never a secret. Writes the status file (below). |
| `status [--max-age HOURS]` | no | no | Prints the device id and name, and for each vault: vault id, member count, record count, the sync state now, and for each other member device its name or id and the time of the last completed session. Exit code below. |
| `allow-relay VAULT_ID on\|off` | no | no | The per-vault "Allow relayed sync" toggle for sync (§4.6). Takes effect at the next start of `run` (as in the dev tool). |

- **Interactive commands need the service stopped** (designer's call). `join` and `invite` take
  the network lock, so they fail while `run` holds it; the error says to use
  `p2pass-headless-admin` or to stop the service first. Joins and restores are rare; a control
  socket into the service is a later item.
- **Secret input and output**:
  - The master password and the invite code are read from the controlling TTY (`/dev/tty`) with
    echo off. If there is no TTY, the command refuses (A2).
  - The invite code that `invite` creates is written to the controlling TTY only, never to stdout
    or stderr, so a redirect or the journal cannot catch it. The manual says that a terminal
    recorder outside the app can still keep what the screen shows.
  - The password buffers (also the second entry of `init`), the typed invite code and the encoded
    invite string are zeroized after use. Today `InviteTicket.code` is a plain `String`
    (`crates/core/src/node.rs:245`); the plan makes it a zeroizing type or zeroizes it in the
    node.
- **Process protection**: at process start, before it reads input or opens the key store, every
  command sets `RLIMIT_CORE` to 0 and (on Linux) `PR_SET_DUMPABLE` to 0, and checks the result.
  `join` and `invite` call `Core::lock` before they exit, also on an error.
- **Restore completion** (G4): `invite` reports one of three outcomes and never reports success
  on a timeout:
  - "admitted, synced": the new device completed a sync session with the node;
  - "admitted, not synced yet": the bound passed after the admit; the message says that the
    records reach the new device when the service runs again and that the new Mac must show its
    entries before the user trusts the restore;
  - "not admitted": declined, timed out before the admit, or failed.
- **Sync health API** (designer's call; it answers G5 without a desktop change): a read-only core
  query, for example `Core::sync_health() -> Vec<VaultHealth>`, that gives for each vault the
  current `SyncStatus`, whether a fork was detected, and for each other member the time of the
  last completed session and whether a live session is open now. The time comes from the place
  that sets the completed flag today (`Manager::completed`). It is a method, not a new
  `CoreEvent` variant, so the desktop's exhaustive `match` does not change. It keeps no new data
  on disk unless the builder needs the times across a restart (then plaintext ids and times in
  the store, as `peers` already has).
- **Status file**: `run` writes `DIR/status.json` (0600, atomic rename) from `sync_health()`
  every 60 seconds (the heartbeat) and on each status change. It holds only ids, states and
  times. `status` reads it and the store.
- **`status` exit code**: `0` only if all of these are true, else `1`:
  - the heartbeat is younger than 5 minutes (the service runs);
  - no vault is `Paused` and no vault has a detected fork;
  - every vault has a completed session with at least one other member, or a live session open
    now, within `--max-age` (default 24 hours).
  A missing or unreadable status file is a failure. The output says "last synced with device X
  at T", not "the backup is current": the node cannot know about writes on a device that it has
  not reached. With one laptop and the node this rule means "the laptop synced in the last 24
  hours"; with more devices later, `--require DEVICE` is a possible addition (not in v1).
- The builder may add `--relay`, `--mdns` and `--pkarr` flags as in the dev tool; the defaults
  are in §4.6.

### 4.5 Restore flow (what the user does after a lost laptop)

1. Install p2pass on the new Mac and create its master password (onboarding).
2. On the node: `sudo p2pass-headless-admin invite`, pick the vault, type the node's master
   password.
3. On the new Mac: **Join**, paste the code. Compare the 6-digit code with the node's terminal,
   type `y` on the node. Wait for "admitted, synced".
4. Repeat steps 2–3 for each vault. The wrapper starts the service again after each one.
5. Check that the new Mac shows the entries.

**The new Mac needs a direct path to the node** (§3): the same LAN (mDNS), or an internet path
where hole punching works. A join never goes through a relay, whatever the toggle says. The manual
says: do the restore on the node's LAN. **Open for the user (Q2)** below.

The user documentation must state two facts:

- The node's master password is needed for a restore. If the user forgets it, the node cannot
  admit a new device and is no backup.
- The lost laptop stays a member of the vault (v1 has no removal, ADR 0008). A finder of the
  laptop needs its master password to read the vaults.

### 4.6 Network and relay policy (sync only)

- Defaults (designer's call, the same as the desktop): n0's public relays on for discovery and
  hole punching, pkarr on, mDNS on, "Allow relayed sync" **off** for each vault. Application data
  goes through a relay only if the toggle is on (ADR 0002).
- Consequence: if the laptop and the node have only a relayed path (for example the laptop on a
  network with a symmetric NAT), sync pauses and the backup becomes stale. G5 makes this visible
  (`Paused`, and `status` exits `1`). Relayed sync needs the toggle on both devices: on the desktop
  in the vault's settings and on the node with `allow-relay` (a side with the toggle off answers a
  relayed `Hello` with no vaults, SQ39).
- **Open for the user (Q1)** below.

### 4.7 A copied node image

A restore of the node's disk image or VM snapshot next to the original gives two endpoints with
one device key. The node writes no records with a `seq` (a member record of a device it admits
goes to the `members` table, which has no `seq`), so a `seq` fork (§5, SQ49) cannot come from
it. The manual tells the user: never run a copied image next to the original; if the node's disk
is lost, run `init` on a new data directory and join again from the desktop.

## 5. Tests and acceptance

- **Unit**: `KeyStore::File` (modes, owner, symlink and non-regular refusal, the account
  allowlist, the refusal of `biometric-local-key`, the round-trip); prompts refuse a non-TTY;
  argument parsing; the `status` exit rule (each failure case).
- **Core**: tests for `sync_health()` (time set on a completed session, live session flag, fork
  flag), with the in-memory transport.
- **Integration (automated, localhost, on the Mac in `scripts/check.sh` or a documented feature
  run)**: real processes, as `crates/net-iroh/tests/two_process.rs` does, through the test
  feature of §4.1. Device A (the dev tool) creates a vault and saves entries;
  `p2pass-headless join`s from A's invite; A saves more entries; the node syncs; A stops; a fresh
  device C (the dev tool) joins from `p2pass-headless invite`; `invite` reports "admitted,
  synced"; C lists the same entries as A. This is the restore drill without A.
- **Manual (Debian test host + Mac)**, in a new `docs/testing/headless-manual.md`:
  - H1 install: the static binary, the user `p2pass`, `/var/lib/p2pass` with mode 0700, the unit
    file and the wrapper, then `init`, then `systemctl start`.
  - H2 join: the desktop invites, the node joins by paste, the 6-digit codes match.
  - H3 sync: an edit on the Mac reaches the node; `status` shows the Mac with a fresh time and
    exits `0`.
  - H4 stale backup: quit the Mac app; with `--max-age` set low, `status` exits `1`. Stop the
    service; `status` exits `1` on the stale heartbeat. Block UDP on one side; `status` shows
    `Paused` and exits `1`.
  - H5 restore drill: with the original laptop off, a fresh desktop device joins from the node's
    invite, `invite` reports "admitted, synced", and the device shows every entry. The fresh
    device is a second macOS user account or Mac B.
  - H6 reboot: the host reboots; the service starts without a person and syncs.
  - H7 secrets: no password or invite code in `journalctl`, the shell history, `ps` output or a
    redirected stdout; key file modes 0700/0600; `cat /proc/<pid>/status` shows the process is not
    dumpable during `invite`.
  - H8 interrupted maintenance: Ctrl-C during `p2pass-headless-admin invite`; the service runs
    again afterwards.

Phase 1.5 is done when the automated tests are green, `scripts/check.sh` passes, and H1–H8 pass.

## 6. Documentation changes (the plan must include them)

- New ADR 0026: "Headless backup node: a full member on Linux with a file key store". It takes
  ADR 0024's option 2 in part (no `read`), and names the `Storage` member as rejected for this
  use.
- ADR 0024: a status note that the headless option is now built as the backup node, without
  `read`.
- ADR 0019: a note that an always-on node is now the recommended backup; encrypted export is
  still later.
- Spec: §4.1 and §4.5 (the key file exception), §5 or §8 (the `sync_health()` query), §10 (the
  "standalone (headless) CLI" line now points to the node; `read` on the node, the TPM key store,
  the control socket, `--require DEVICE` and a macOS build stay "later"), §13 (a new row "1.5 —
  headless backup node" with the "done when" of §5).
- ADR index (`docs/adr/README.md`).

## 7. Open questions for the user

- Q1. The relay default for the node's vaults (§4.6): keep "Allow relayed sync" off, as on the
  desktop, or turn it on for every vault that the node joins. It affects sync only, not joins.
- Q2. The restore needs a direct path (§4.5). Accept this (do the restore on the node's LAN), or
  make joins work over a relay. The second needs a change to the join code in core, which the
  desktop also uses, and a new design for the relay consent of a join.

## 8. Left to the builder

The module layout, sharing code with the dev tool, the argument parser, the exact systemd
hardening list, the field names of `status.json` and of `sync_health()`, the bounded waits in
`join` and `invite`, `mlockall`, CI for the Linux target, and how the integration test drives the
prompts.

## 9. Designer's calls (for the user to check)

1. The binary name `p2pass-headless` in `apps/headless`.
2. No write, create, leave or password-change commands in v1.
3. Time Machine / Migration Assistant restore is not covered; the fresh install is the supported
   restore.
4. The crate compiles on macOS for tests; a test-only feature gives the loopback bind.
5. A new hardened `KeyStore::File`, not a reuse of `InsecureFile`'s writer.
6. A system service with the user `p2pass` and `/var/lib/p2pass` (0700).
7. `join` and `invite` need the service stopped; the `p2pass-headless-admin` wrapper stops and
   starts it.
8. `invite` stays after the admit until the new device has synced (default bound 10 minutes).
9. A read-only core query `sync_health()` instead of a new `CoreEvent` (no desktop change).
10. A 60-second heartbeat in `status.json`, and the `status` exit rule of §4.4 (24 h default).
11. The relay defaults of §4.6 (until the user answers Q1).
