# p2pass headless backup node — design

Date: 2026-11-10 · Status: draft for the user's review · Phase slot: 1.5 (after phase 1, before
phase 2; the user agreed on 2026-11-10 that it comes before the browser extension).

This document says what to build and why. The implementation plan comes after the user approves
it (superpowers:writing-plans). "Designer's call" marks a choice made without the user; the user
can still change it.

## 1. Intent

The user now keeps real passwords in p2pass on one Mac. If that laptop is lost or broken, the
vaults are lost: v1 has no export, and "paired devices are each other's backup" (ADR 0019).

The user wants a **standalone p2pass device that runs on an always-on Linux machine**. It is a
normal, full member of each vault. It syncs all the time, so it always has a current copy. When
the laptop is lost or broken, the user installs p2pass on a new Mac, and the new Mac joins each
vault through an invite that the node creates. After that the new Mac has all entries again.

The node is the first form of the "standalone (headless) CLI" that ADR 0024 deferred (its
option 2), but without the `read` command (the user, 2026-11-10: "let's skip read for now").

## 2. Goals, non-goals, anti-goals

**Goals**

- G1. A headless binary for Linux x86_64 that is a `Full` member of the vaults it joins, with its
  own device identity and its own master password.
- G2. It runs as a systemd service and syncs the encrypted records while it is locked (ADR 0009).
  The master password is not in memory while the service runs.
- G3. It joins a vault from an invite string that the desktop shows (paste, no camera), with the
  SAS check of §6.
- G4. It creates an invite for a new device (the restore), with the SAS check of §6.
- G5. The user can see whether the backup is current: for each vault, the sync state and the time
  of the last completed sync.
- G6. A restore drill is part of the acceptance: a new desktop device joins from the node while
  the original laptop is off, and shows every entry.

**Non-goals (v1 of the node)**

- Reading secrets on the node: no `read`, `list` of values, or export (later; it makes the node a
  second place where secrets are readable and needs its own design).
- Writing entries, creating vaults, leaving a single vault, changing the master password.
  Designer's call: none of them is needed for backup and restore; core already has create, leave
  and password change, so each one is a small later addition.
- A `Storage` ("blind peer") member (§4.2). It holds only ciphertext and cannot seal the vault key
  for a new device, so it cannot do the restore of G4.
- The TPM / `systemd-creds` key store (the user chose the plain 0600 file for now).
- A macOS build of the node, Windows, packages (`.deb`), auto-update.
- A control socket into the running service (see §4.4).
- Device removal or key rotation (ADR 0008 is still deferred).

**Anti-goals (a failure even if it works)**

- A1. The local key, a vault key or any entry content on disk in plaintext. Only the device keys
  and the `topic_key`s are in the key file (§4.2).
- A2. The master password on the command line, in an environment variable, in a file, in the
  journal or in shell history.
- A3. A core dump or a log line that holds a secret.
- A4. A weaker security model for the existing devices. The desktop and the protocol do not
  change.
- A5. A relay in the normal case. The relay policy stays as in ADR 0002 (§4.6).
- A6. A backup that looks current but is not: a paused or failed sync must be visible (G5).

## 3. Constraints and facts

- The core and `net-iroh` already run on Debian 12: plan 1C ran the dev tool `p2pass-node` on the
  test host with a static musl build:
  `cross build --release -p p2pass-net-iroh --features dev-node --bin p2pass-node --target x86_64-unknown-linux-musl`
  (OrbStack Docker, ~3.5 min cold).
- Test host: `user@172.16.16.10`, Debian 12, x86_64, 4 cores, 3.7 GiB RAM, passwordless sudo,
  avahi inactive, IPv6 link-local only. The Claude Code Bash tool has no macOS Local Network
  access; LAN work goes through an Orca terminal (see the project memory note `lan-test-setup`).
- The dev tool `crates/net-iroh/src/bin/p2pass-node.rs` (feature `dev-node`) already does `init`,
  `invite`, `join`, `serve` and `allow-relay` against the real core. It is "a dev tool, not a
  product binary": it uses `KeyStore::InsecureFile` (behind the `test-keystore` feature, which a
  product must never turn on), the fast test KDF (`KdfParams::TEST`), and a password on the
  command line. It stays as it is, with its name and its warning header.
- The desktop invite sheet shows the invite code as selectable text with a Copy button
  (`apps/desktop/ui/invite.slint`), and the join sheet accepts a pasted code
  (`apps/desktop/ui/join.slint`). The desktop needs no change.
- The master password is per device: local key = Argon2id(master password, per-device salt)
  (§4.1). Both sides of a join must be unlocked: the inviter seals the vault key, and the joiner
  wraps the received vault key with its local key (§6).
- Vault names are in the `VaultMeta` record, which is encrypted with the vault key. A locked
  process knows vault ids, members and peers, not names (§4.5).
- One device key may run in only one iroh endpoint at a time. The dev tool enforces this with an
  exclusive lock on `DIR/node.lock` for every network command.
- The project rule: keep the architecture and the code simple, no overengineering
  (`docs/project.md`).

## 4. Design

### 4.1 Binary and crate

- New crate `apps/headless`, binary **`p2pass-headless`** (designer's call: the name does not
  collide with the dev tool `p2pass-node`, and it matches ADR 0024's "standalone (headless)"
  wording, so `read` can join it later without a rename).
- It links `p2pass-core` and `p2pass-net-iroh`. It must not enable `test-keystore`,
  `test-support`, `dev-node` or `testutil`.
- The builder may lift code from the dev tool (argument parsing, the lock file, the event loop of
  `serve`, the invite/join flows), but the product binary is its own file. Sharing a module
  between the two is the builder's call.
- Build: a static `x86_64-unknown-linux-musl` binary with `cross`, as above. Add a script or a
  documented command; CI for the Linux target is the builder's call.

### 4.2 Key store

- New product variant `KeyStore::File(PathBuf)` in `crates/core/src/keystore.rs`, compiled for
  Linux (`cfg(target_os = "linux")`; the builder may also allow it in tests on macOS). It uses the
  same write path as `InsecureFile`: the directory is created 0700, each account is a file written
  0600 through a temp file and a rename. On open it checks that the directory is owned by the
  running user with mode 0700 and each file 0600, and refuses to start otherwise.
- It holds only the accounts `device-identity` and `topic-key/<vault hex>`.
- It **refuses** the account `biometric-local-key` (an error on `put`): on the node that account
  would be the local key in plaintext, which breaks A1. The node never enables biometric unlock.
- Spec impact: §4.5 says "Nothing secret is ever written to disk in plaintext." Add the node's key
  file as the one exception, with the reason (the user's decision on 2026-11-10: a 0600 file is
  enough for now; a copied disk lets an attacker sync ciphertext and act as this device for sync,
  but not read entries without the master password). §4.1 gets a line for where the node keeps
  the device keys.
- The KDF uses the desktop parameters (m=64 MiB, t=3, p=4), never `KdfParams::TEST`.

### 4.3 Data directory and service

- One data directory is one device: `DIR/p2pass.db`, `DIR/keys/`, `DIR/node.lock` (the dev
  tool's layout). Default `DIR`: `/var/lib/p2pass`; `--dir` overrides it.
- A system service with a dedicated user `p2pass` and `StateDirectory=p2pass` (designer's call).
  The repo ships the unit file. It runs `p2pass-headless run`, restarts on failure, and uses the
  usual systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `LimitCORE=0`, and `RestrictAddressFamilies` that still allows what iroh needs, AF_NETLINK
  included). The exact list is the builder's call; it must not break mDNS or the iroh path
  detection.
- The user runs the interactive commands as that user: `sudo -u p2pass p2pass-headless …`.

### 4.4 Commands

| Command | Unlocks? | Network lock? | What it does |
|---|---|---|---|
| `init [--name NAME]` | sets the password | no | Creates the device identity and the master password (asked twice, on the TTY). `NAME` is the device name that other devices show; default: `p2pass backup (<hostname>)`. Refuses if `DIR` already has a device. |
| `join` | yes | yes | Asks for the invite code on the TTY (not as an argument: the code is a secret), then the master password. Prints `Code: 123 456` and tells the user to compare it with the desktop's confirm dialog. On success prints the vault id, waits for the first sync (bounded), locks and exits. |
| `invite [VAULT_ID]` | yes | yes | Asks for the master password. Without `VAULT_ID` it lists the vaults with their names (now readable) and asks which one. Prints the invite code and the expiry. When a device asks to join, prints its device name and `Code: 123 456` and asks `Allow? [y/N]`. On allow, waits for the join to complete (bounded), locks and exits. |
| `run` | no | yes | The service: starts the node locked and syncs until SIGTERM. Logs state changes to stderr (journald). Writes the status file (below). |
| `status` | no | no | Prints the device id and name, and for each vault: vault id, member count, record count, sync state and the time of the last completed sync, from the status file. Says clearly when the service is not running or the status file is stale. |
| `allow-relay VAULT_ID on\|off` | no | no | The per-vault "Allow relayed sync" toggle (§4.6). Takes effect at the next start of `run` (as in the dev tool). |

- **Interactive commands need the service stopped** (designer's call). `join` and `invite` take
  the network lock, so they fail while `run` holds it; the error says
  `stop the service first: sudo systemctl stop p2pass-headless`. Joins and restores are rare, so a
  stop–run–start sequence is acceptable; a control socket into the service is a later item.
- **Password input**: from the controlling TTY with echo off. If there is no TTY, the command
  refuses (A2). The password string is zeroized after the unlock.
- **Unlock window**: `join` and `invite` unlock only for the operation, then call `Core::lock` and
  exit. Before the unlock, the process sets `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0 (A3).
- **Output**: no command prints a vault key, a topic key, the device key, the local key or a wire
  frame. The invite code is printed only by `invite`, because the other device needs it.
- **Status file** (designer's call; it answers G5 without a control socket): `run` writes
  `DIR/status.json` (0600, atomic rename) on each `SyncStatus` change and on each completed sync:
  per vault the state (`NoPeers | Syncing | InSync | Paused relay_only`), the time of the last
  completed sync and with which device, plus the time of the file write. It holds only ids and
  times, which the store already keeps in plaintext. `status` reads it and the store. Exit code of
  `status`: `0` if every vault had a completed sync in the last 24 hours, else `1`, so a cron job
  or a monitor can alert (the threshold is a flag; 24 h is the default).
- The builder may add `--relay`, `--mdns` and `--pkarr` flags as in the dev tool; the defaults
  are below.

### 4.5 Restore flow (what the user does after a lost laptop)

1. Install p2pass on the new Mac and create its master password (onboarding).
2. On the node: `sudo systemctl stop p2pass-headless`, then
   `sudo -u p2pass p2pass-headless invite`, pick the vault, type the node's master password.
3. On the new Mac: **Join**, paste the code. Compare the 6-digit code with the node's terminal,
   type `y` on the node.
4. Repeat steps 2–3 for each vault.
5. `sudo systemctl start p2pass-headless`.

The node must be reachable from the new Mac for the join: on one LAN (mDNS), or over a direct
internet path. A join over a relayed path is refused unless "Allow relayed sync" is on for that
vault (`crates/core/src/join.rs`). The manual says this, and says that the simple way is to do
the restore on the same LAN as the node.

The user documentation must state two facts:

- The node's master password is needed for a restore. If the user forgets it, the node cannot
  admit a new device and is no backup.
- The lost laptop stays a member of the vault (v1 has no removal, ADR 0008). A finder of the
  laptop needs its master password to read the vaults.

### 4.6 Network and relay policy

- Defaults (designer's call, the same as the desktop): n0's public relays on for discovery and
  hole punching, pkarr on, mDNS on, "Allow relayed sync" **off** for each vault. Application data
  goes through a relay only if the toggle is on (ADR 0002).
- Consequence: if the laptop and the node have only a relayed path (for example the laptop on a
  network with a symmetric NAT), sync pauses and the backup becomes stale. G5 makes this visible
  (`Paused relay_only`, and `status` exits `1` after 24 h). Relayed sync needs the toggle on both
  devices: on the desktop in the vault's settings and on the node with `allow-relay` (a side with
  the toggle off answers a relayed `Hello` with no vaults, SQ39).
- **Open for the user (Q1)**: keep "off" as the node's default, or turn relayed sync on for every
  vault that the node joins.

### 4.7 Fork risk of the node itself

A restore of the node's own disk image or VM snapshot creates a second copy of its device
identity. Two copies that write the same next `seq` are a fork (§5); SQ49 says such a fork can
stay undetected. The node writes almost no records (only the member record of a device it
admits), so the risk is small. The manual tells the user: do not run a restored image next to
the original; if the node's disk is lost, run `init` on a new data directory and join again from
the desktop.

## 5. Tests and acceptance

- **Unit**: `KeyStore::File` modes, owner check, refusal of `biometric-local-key`, the
  round-trip; password input refuses a non-TTY; argument parsing.
- **Integration (automated, localhost)**: a test with real processes, as
  `crates/net-iroh/tests/two_process.rs` does. Device A (the dev tool) creates a vault and saves
  entries; `p2pass-headless join`s from A's invite; A saves more entries; the node syncs; A stops;
  a fresh device C (the dev tool) joins from `p2pass-headless invite`; C lists the same entries as
  A. This is the restore drill without A. The test must drive the TTY prompts (a pty) or use a
  test-only input path that is not compiled into the release binary.
- **Manual (Debian test host + Mac)**, in a new `docs/testing/headless-manual.md`:
  - H1 install: the static binary, the user, the unit file, `init`, `systemctl start`.
  - H2 join: the desktop invites, the node joins by paste, SAS matches.
  - H3 sync: an edit on the Mac reaches the node; `status` shows `InSync` and a fresh time.
  - H4 stale backup: stop the Mac or block UDP; `status` shows the pause and exits `1` after the
    threshold (use a short threshold flag for the check).
  - H5 restore drill: with the original laptop off, a fresh desktop device joins from the node's
    invite and shows every entry. The fresh device is a second macOS user account or Mac B.
  - H6 reboot: the host reboots; the service starts without a person and syncs.
  - H7 secrets: no password or code in `journalctl`, the shell history or `ps` output; key file
    modes are 0700/0600.

Phase 1.5 is done when the automated test is green, `scripts/check.sh` passes, and H1–H7 pass.

## 6. Documentation changes (the plan must include them)

- New ADR 0026: "Headless backup node: a full member on Linux with a file key store". It takes
  ADR 0024's option 2 in part (no `read`), and names the `Storage` member as rejected for this
  use.
- ADR 0024: a status note that the headless option is now built as the backup node, without
  `read`.
- ADR 0019: a note that an always-on node is now the recommended backup; encrypted export is
  still later.
- Spec: §4.1 and §4.5 (the key file exception), §10 (the "standalone (headless) CLI" line now
  points to the node; `read` on the node, TPM key store, control socket and a macOS build stay
  "later"), §13 (a new row "1.5 — headless backup node" with the "done when" of §5).
- ADR index (`docs/adr/README.md`).

## 7. Open questions for the user

- Q1. The relay default for the node's vaults (§4.6).

## 8. Left to the builder

The module layout, sharing code with the dev tool, the argument parser, the exact systemd
hardening list, the status file's field names, the bounded waits in `join` and `invite`, CI for
the Linux target, and how the integration test drives the TTY.
