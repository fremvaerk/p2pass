# Headless backup node: install, restore and manual checks

The backup node is `p2pass-headless` (`apps/headless`, ADR 0026, design
`docs/superpowers/specs/2026-11-10-backup-node-design.md`). It is a full member of each vault on an
always-on Linux machine. This document has the install steps, the restore flow, the facts the user
must know, and the checks H1–H9 that the automated tests cannot do (they need a Debian host with
systemd, the real LAN, a UDP block and a Mac).

Record each run on the check's Result table: date, build (commit and how it was built), the
result (pass, or fail with what you saw) and the evidence (the output or the log lines).

Test host: `user@172.16.16.10` (Debian 12, x86_64, passwordless sudo). The Claude Code Bash tool
has no macOS Local Network access, so run the `ssh` and `scp` commands from a normal terminal or
an Orca terminal (project memory `lan-test-setup`).

## Build

On the Mac (Docker through OrbStack must run):

```sh
scripts/build-headless-linux.sh      # prints the path of the binary and its size
file <the path the script printed>   # says "static-pie linked" (a static binary)
```

The script runs `cross build --release -p p2pass-headless --target x86_64-unknown-linux-musl`,
and fails first if `cargo tree` shows a test feature (`test-keystore`, `mem-transport`,
`testutil`, `test-support`, `dev-node`, `test-seams`) for that target. Copy the binary and
`apps/headless/packaging/p2pass-headless.service` to the host.

## Install

On the host, as a user with sudo. The user `p2pass` and `/var/lib/p2pass` (mode 0700) must exist
**before** `init`:

```sh
sudo useradd --system --home-dir /var/lib/p2pass --shell /usr/sbin/nologin p2pass
sudo install -d -o p2pass -m 0700 /var/lib/p2pass
sudo install -m 0755 p2pass-headless /usr/local/bin/p2pass-headless
sudo install -m 0644 p2pass-headless.service /etc/systemd/system/p2pass-headless.service
sudo -u p2pass p2pass-headless init --name "p2pass backup (home server)"
sudo systemctl enable --now p2pass-headless
```

- `init` asks for the node's master password twice on the terminal (echo off). It prints
  `device <64 hex digits>`. It refuses if the data directory already has a device or if the
  service runs (it takes `node.lock`). `--name` is optional; the default is
  `p2pass backup (<hostname>)`. The name is stored in `/var/lib/p2pass/device-name` and the
  service reads it, so other devices show it.
- Use a master password for the node that you do not use elsewhere, and keep it safe: see
  "What you must know" below.
- All commands below run as `sudo -u p2pass p2pass-headless <command>`. `join`, `invite` and
  `init` need a terminal: over SSH use `ssh -t`.
- Global flags (before the command): `--dir DIR` (default `/var/lib/p2pass`), `--relay
  default|disabled`, `--mdns on|off`, `--pkarr on|off`. The defaults match the desktop.
  The unit file passes none of them.

### Commands

| Command | What it does |
|---|---|
| `init [--name NAME]` | Creates the device identity and the master password. Run once, before the service starts. |
| `run` | The service. Starts locked, syncs, serves `control.sock`, stops on SIGTERM. |
| `join` | Asks for the invite code, then the master password (both echo off), so the node unlocks only after you have the code. Shows a 6-digit code to compare with the other device. Asks `y/N` for a relayed path. |
| `invite [VAULT_ID] [--sync-wait SECONDS]` | Asks for the master password, lists the vaults if no id is given, shows the invite code (terminal only) and waits for the new device. `--sync-wait` bounds the wait after the admit (default 600, at most 900). The whole `invite` session has at most 15 minutes: then the service locks again, and an admitted device gets `admitted, not synced yet`. |
| `status [--max-age HOURS]` | Prints the sync health; exit 0 only if the backup is healthy (below). Default 24 hours. |
| `allow-relay VAULT_ID on\|off` | The per-vault "Allow relayed sync" toggle. Applies at once. |

`status` prints, on stdout:

```
device <device id> <device name>
vault <vault id> <NoPeers|Syncing|InSync|Paused> members <n> records <n> fingerprint <8 hex>
  <member name or id> last received all <time>, has all of ours <time>
```

and one line on stderr per failure. It exits `1` if the service does not answer within 10
seconds, the node has no vault yet, a vault is `Paused`, a vault has a detected fork, or no other
member device has "last received all" within `--max-age`. An open session alone never counts. The
line says when the node last held everything the member had offered; it cannot know about edits
on a device it has not reached.

- `records` counts the records the node keeps for the vault, quarantine included.
- `fingerprint` is the first 8 hex digits of a hash over the identities of those records. A
  device that keeps the same records shows the same value (the Mac shows it in "Sync details").
  The values can differ for a few minutes while records are in transfer.
- "has all of ours" is the last time a vector of the member, received at that time, covered the
  node's complete copy. Records that the node added later are not in it. Both times of a member
  survive a restart of the node (`DIR/health.json`).

## Restore flow (after a lost or broken laptop)

1. Install p2pass on the new Mac and create its master password (onboarding).
2. On the node: `sudo -u p2pass p2pass-headless invite`. Type the node's master password. Enter
   the number of the vault. The node shows the invite code and its expiry (10 minutes). The
   service keeps running.
3. On the new Mac: **Join**, paste the code. A dialog may ask for consent to a relay: read
   it, then answer. The new Mac shows a 6-digit code.
4. On the node: the line `<device name> wants to join. Code: NNNNNN` appears. If the code
   matches the one on the new Mac, type `y` at `Does the new device show the same code? Allow?
   [y/N]`. If the join goes through a relay, the node shows the relay line first: "This join
   goes through a relay (end-to-end encrypted). Allow also turns on relayed sync for this vault
   on this device."
5. Wait for the last line. `admitted, synced` normally comes about 5 minutes after the new Mac
   shows its entries: the proof is the new Mac's next re-check of the sync. Do not press Ctrl-C
   before the last line. `invite` ends with one of three outcomes:
   - `admitted, synced`: the new device proved that it holds every record. Exit 0.
   - `admitted, not synced yet: <reason>`: the wait ended after the admit. The records reach the
     new Mac when both run. The new Mac must show its entries before you trust the restore. Exit 1.
     The reasons "a forked device in this vault" and "the node's copy of this vault has gaps"
     mean that the node cannot prove a full copy at all: compare the entries on the new Mac.
   - `not admitted` (or `not admitted: <reason>`): declined, timed out or failed. Exit 1.
6. Repeat steps 2–5 for each vault. Check that the new Mac shows the entries.

The restore needs the node to be running and reachable from the new Mac (same LAN, the internet
through hole punching, or a relay with consent).

## What you must know

- **The node's master password is needed for a restore.** If you forget it, the node cannot admit
  a new device and is no backup. The password is per device: it is not the password of your Mac.
- **The lost laptop stays a member of the vault.** v1 has no device removal (ADR 0008). Whoever
  finds the laptop needs its master password to read the vaults, but the laptop can still sync with
  the node until removal exists.
- **The key file is plaintext on the node's disk (the one exception to "nothing secret is
  written in plaintext", spec §4.5).** `/var/lib/p2pass/keys/` holds the device keys and the
  vault topic keys. With a copy of the disk an attacker can sync the encrypted records and act
  as this device for sync, but cannot read an entry without the master password. Keep the disk
  encrypted if the machine can be stolen.
- **Swap and hibernation.** During `join` and `invite` the service holds the master password, the
  local key and vault keys in memory for a short time. Use a host with no swap or with encrypted
  swap, and no hibernation.
- **Never run a copied image next to the original.** A restore of the node's disk image or VM
  snapshot next to the original gives two endpoints with one device key. If the node's disk is
  lost, run `init` on a new data directory and join again from the desktop.
- **Time Machine and Migration Assistant** restores of the Mac are intent, not verified (spec
  §4.1). The supported restore is the fresh install and join of the flow above.
- **A terminal recorder** outside the app can keep what the screen shows, including the invite
  code. The code is only written to the terminal, never to stdout or the journal.
- Only direct and relayed paths that the desktop allows count: if the desktop's "Allow relayed
  sync" is off and only a relay path exists, sync pauses and `status` exits 1.

## Checks H1–H9

Use throwaway vaults and entries.

### H1 — install

1. Do the Install steps above on the Debian host, up to and including `systemctl enable --now`.
2. `ls -ld /var/lib/p2pass /var/lib/p2pass/keys` and `sudo ls -l /var/lib/p2pass /var/lib/p2pass/keys`.
3. `systemctl status p2pass-headless` and `systemctl show p2pass-headless -p StateDirectoryMode`.
4. Run `sudo -u p2pass p2pass-headless init` again.

Expected: `/var/lib/p2pass` and `keys` are `drwx------` owned by `p2pass`; each file in `keys/` is
`-rw-------`; `control.sock` is `srw-------`; the unit is `active (running)`; the second `init`
fails with "already has a device" or "is held by another process" and changes nothing;
`systemd-analyze verify /etc/systemd/system/p2pass-headless.service` prints nothing.

| Date | Build | Result | Evidence |
|---|---|---|---|

### H2 — join

1. On the Mac, open a vault and create an invite (the code is selectable text with a Copy button).
2. On the host: `ssh -t user@172.16.16.10 sudo -u p2pass p2pass-headless join`. Paste the code,
   then type the node's password.
3. Compare the printed `Code: NNNNNN` with the Mac's confirm dialog. Allow on the Mac.

Expected: the node prints `Code: NNNNNN`, the same six digits as the Mac; after Allow it prints
`joined <vault id>` and then `synced` (or `not synced yet: <reason>`; wait and run H3). The Mac
lists the node in the vault's members. A wrong invite code or password prints an error and exits 1.

| Date | Build | Result | Evidence |
|---|---|---|---|

### H3 — sync

1. Edit an entry on the Mac.
2. On the host: `sudo -u p2pass p2pass-headless status; echo exit $?`.

Expected: the vault line reads `InSync`, the Mac is listed with a recent "last received all" time
and the record count grew; exit 0.

| Date | Build | Result | Evidence |
|---|---|---|---|

### H4 — stale backup

1. Quit the Mac app. Wait, then run `status --max-age 0` (or a short bound after a wait).
2. `sudo systemctl stop p2pass-headless`, then `status; echo exit $?`; start the service again.
3. Turn off "Allow relayed sync" for the vault on the Mac, run the Mac app, block UDP on the host
   (`sudo nft add table inet blk`, then for the `output` chain `sudo nft add chain inet blk out '{ type filter hook output priority 0; }'` and `sudo nft add rule inet blk out meta l4proto udp drop`, and for the `input` chain `sudo nft add chain inet blk in '{ type filter hook input priority 0; }'` and `sudo nft add rule inet blk in meta l4proto udp drop`), wait for the paths to move, run `status`. Remove the table at the end:
   `sudo nft delete table inet blk`.

Expected: step 1 exits 1 with "no member device synced with this node in the last 0 hours"; step
2 prints "p2pass-headless: the service does not run (no /var/lib/p2pass/control.sock)" (a stopped service removes its socket; "the service does not answer" is for a service that hangs) and exits 1; step 3 shows
`Paused`, prints "sync is paused" on stderr and exits 1. After the nft table is removed and the
Mac toggle is back on, `status` exits 0 again.

| Date | Build | Result | Evidence |
|---|---|---|---|

### H5 — restore drill

The original laptop is off (or its app is quit and its network is off). The fresh device is a
second macOS user account or Mac B with no vault.

1. Follow the Restore flow with the fresh device for one vault.
2. Check the entries on the fresh device against the original list.

Expected: `invite` ends with `admitted, synced` and exit 0; the fresh device shows every entry;
the node keeps running and `status` still works.

| Date | Build | Result | Evidence |
|---|---|---|---|

### H6 — reboot

1. `sudo reboot` on the host. Do not log in.
2. After the boot, from the Mac, edit an entry. Then `status`.

Expected: the service starts without a person (`systemctl status`), the edit reaches the node,
`status` exits 0. The node stays locked: a new `invite` asks for the password.

| Date | Build | Result | Evidence |
|---|---|---|---|

### H7 — secrets

During and after H2 and H5:

1. Run `invite > /tmp/out.txt 2>&1` over SSH with a terminal, then read `/tmp/out.txt`. (Step 2
   searches this file, so run this step first.)
2. Search for the real strings without putting them in argv or history. Use bash, and a shell
   whose history does not record the `read` input (type each secret at the `read` prompt, not in a
   command). First run `history -a` so that this session's history is in `~/.bash_history`. Then,
   for each of the master password and the invite code, run this block once and type the secret
   at its `read`:

   ```bash
   IFS= read -rs P
   if [ -n "$P" ]; then
     sudo journalctl -u p2pass-headless --no-pager | grep -cFf <(printf '%s\n' "$P")
     grep -cFf <(printf '%s\n' "$P") ~/.bash_history
     grep -cFf <(printf '%s\n' "$P") /tmp/out.txt
     # The control socket carries the secret as lower-case hex: search the journal for it too.
     H=$(printf '%s' "$P" | od -An -tx1 | tr -d ' \n')
     sudo journalctl -u p2pass-headless --no-pager | grep -cFf <(printf '%s\n' "$H")
     unset H
   else
     echo "EMPTY: type the secret" >&2
   fi
   unset P
   ```

   (`-F` is a fixed string; the string goes through a file descriptor, not argv. An empty `P`
   would match every line, so the block then skips the searches and prints `EMPTY`: run it
   again.) Each count must be 0.
3. Read `ps aux | grep p2pass` during `invite`: no secret in it.
4. `sudo find /var/lib/p2pass -printf '%M %u %p\n'`.
5. While the service runs: `pid=$(systemctl show -p MainPID --value p2pass-headless)`, then
   `grep -i core /proc/$pid/limits` and `cat /proc/sys/kernel/core_pattern`. During `invite`,
   in a second shell: `cpid=$(pgrep -u p2pass -n -f 'p2pass-headless invite')` and
   `grep -i core /proc/$cpid/limits`. Then, still during `invite`, for each of `$pid` and
   `$cpid`: `stat -c %U /proc/<pid>/status`, and `sudo -u p2pass cat /proc/<pid>/environ`.

Expected: no password and no invite code in the journal, history, `ps` output or `/tmp/out.txt`
(the code is on the terminal only); directories `drwx------`, files `-rw-------`; core file size
limit 0 (soft and hard) for both `run` and the client. Both processes are not dumpable: `stat`
prints `root` (the kernel gives the `/proc/<pid>` files of a process that is not dumpable to
root), and `cat .../environ` as `p2pass` fails with "Permission denied".

| Date | Build | Result | Evidence |
|---|---|---|---|

### H8 — interrupted session

1. Start `invite`, type the password, then press Ctrl-C at the code. Run `status`; start `invite`
   again.
2. Start `join` over SSH, paste the code, type the password, then kill the SSH session (close the
   terminal).
3. Start `invite`, type the password and pick the vault. On the Mac, join with the code. When
   the node asks `Does the new device show the same code? Allow? [y/N]`, press Ctrl-C.
4. Read `journalctl -u p2pass-headless`. Run `status`.
5. As another local user: `sudo -u nobody p2pass-headless --dir /var/lib/p2pass status; echo exit $?`
   (`--dir` is a global flag: it comes before the command).

Expected: each time the journal has `session N: locked (<reason>)` and the service keeps syncing;
`status` works (exit 0 if the backup is healthy); a new `invite` asks for the password again.
After step 3 the Mac shows "Join was rejected" and does not list the vault.
Another user cannot reach `control.sock`: step 5 prints an error with "Permission denied" (the directory is 0700) and exits 1.

| Date | Build | Result | Evidence |
|---|---|---|---|

### H9 — relayed join and restore

1. Block UDP on the host with the nft table of H4 step 3 (this leaves only the relay over TCP).
   Turn "Allow relayed sync" on or off on the Mac as you want; the join sets what each side
   consented to.
2. Join the node from the Mac's invite (H2). The node asks `Only a relayed path ... Continue
   through a relay? ... [y/N]`: answer `y`. The Mac's confirm dialog shows the relay line.
   Allow.
3. Edit an entry on the Mac. Run `status` on the node.
4. Run H5 again through the relay (the relay line shows on the node's prompt when the node
   invites).
5. Remove the nft table.

Expected: the join works only after the consent on both sides; the node prints `joined ...`;
the edit reaches the node (`InSync`, exit 0); the restore ends with `admitted, synced`. A decline
of the relay question prints `not joined: ...` and exits 1. Both sides now have "Allow relayed
sync" on for this vault.

| Date | Build | Result | Evidence |
|---|---|---|---|

Phase 1.5 is done when the automated tests are green, `scripts/check.sh` passes, and H1–H9 pass.
