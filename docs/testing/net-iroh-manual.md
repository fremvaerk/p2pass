# net-iroh manual checks (L1–L6)

Checks of the iroh transport (`crates/net-iroh`) that need two Macs, a LAN without internet, two
different networks, or root (pf). The automated tests run on localhost only; these checks cover
what they cannot. Plan 1C Task 7 wrote this list; plan 1D Task 12 runs it again with the app.

All checks use `p2pass-node`, the dev tool of `crates/net-iroh` (feature `dev-node`). It is
**not** a product binary: it keeps the device key in plain files, uses the fast test cost for
Argon2id and takes the master password on the command line (default `p2pass-node`). Never put
real secrets into it, and delete `~/p2pass-dev` when you are done.

## Before you start

**Use Apple Terminal (Terminal.app) for every command.** macOS allows command-line tools started
from Terminal to use the local network without a prompt (Apple TN3179). A terminal inside an IDE,
Orca or another app may not have the Local Network permission; then mDNS and LAN paths fail, the
tool prints `p2pass-node: LanBlocked: macOS denies this process Local Network access; mDNS and LAN
paths fail (run from Apple Terminal)` on stderr, and iroh logs `No route to host` (EHOSTUNREACH).
Plan 1C Task 5 saw exactly this from such a shell. If that line shows, the run is not valid:
start again from Terminal.

On each Mac, in the repository root, build and install the tool once:

```sh
cargo install --locked --path crates/net-iroh --features dev-node --bin p2pass-node --root "$HOME/p2pass-dev"
```

In every new Terminal window, set these first (on Mac 2 use `mac2` instead of `mac1`):

```sh
P="$HOME/p2pass-dev/bin/p2pass-node"
D="$HOME/p2pass-dev/mac1"
ts() { while IFS= read -r l; do printf '%s %s\n' "$(date +%T)" "$l"; done; }
```

After L1 has paired the devices, a new window also needs `V=$(cat "$D/vault-id")`.

`ts` puts the time in front of each status line, so you can read how long a change took.
`"$P" --help` shows every command and flag.

### What the tool prints

stdout has only these lines (stderr has notes, prompts, errors and `RUST_LOG` logs):

| command | stdout |
|---|---|
| `init` | `device <device id, 64 hex digits>` |
| `create-vault NAME` | `<vault id, 64 hex digits>` |
| `invite VAULT_ID` | the code `P2PASS1:...`, then `SAS 123 456` when a device asks to join, then `status` lines as `serve` |
| `join CODE` | `SAS 123 456`, then `joined <vault id>` |
| `put-login VAULT_ID TITLE USERNAME PW` | `saved <entry id>` |
| `list VAULT_ID` | `title<TAB>username` per entry |
| `serve` | `status <vault id> <status>` at start and on each change |

`<status>` is `NoPeers`, `Syncing`, `InSync` or `Paused relay_only=<ids>`, where `<ids>` are the
first 8 hex digits of the device ids (from `init`) that are reachable only through a relay.

When `serve`, `invite` or `join` stops (Ctrl-C, `--seconds`, the end of a join), stderr shows
iroh's relay byte counters of that run: `p2pass-node: relay bytes: sent N, received M` (iroh's
socket metrics `send_relay` and `recv_data_relay`). They count the QUIC packets that this process
sent to and received from peers through a relay, not the relay link's own TLS and pings: sync
data of a vault that allows relayed sync, and iroh's own traffic (the dial before the upgrade to
a direct path, path probes and keep-alives on the relay path; a few KB to a few tens of KB per
run). A killed process (`kill -9`) prints nothing.

### One `--dir`, two processes

- `serve`, `invite` and `join` lock `DIR/node.lock`: one network process per device. A second
  one stops with `another serve, invite or join runs on ...`.
- `put-login`, `list`, `create-vault` and `allow-relay` may run in a second window while `serve`
  runs on the same `--dir`. They open the same SQLite file (WAL mode) and the same key files. If a
  write meets the other process's write lock (`database is locked`), the tool runs the command
  again, at most 5 more times, 200 ms apart. A sync session of the running `serve` whose write
  meets that lock ends and is tried again after 0.5–1 s.
- A running `serve` sees such a change only at its next store read: a new sync session, or its
  5-minute re-check. So a `put-login` made while `serve` runs reaches the other Mac only then. A
  vault created or an `allow-relay` changed in a second process changes what a running `serve`
  dials only after you stop it (Ctrl-C) and start it again. The steps below stop `serve` where
  that matters.

## L1 — one LAN, no internet, `--relay disabled`: sync through mDNS

Network: both Macs on one Wi-Fi or LAN. Unplug the internet uplink (WAN cable) of the router;
the LAN stays up. Check on both Macs that `curl -m 5 -sI https://example.com` fails.

In each window: `F=(--relay disabled)` (mDNS on; pkarr is off with `--relay disabled`).

1. Mac 1, set up the device and a vault, then invite:

   ```sh
   rm -rf "$D"
   "$P" --dir "$D" "${F[@]}" init
   V=$("$P" --dir "$D" "${F[@]}" create-vault Shared); echo "$V" > "$D/vault-id"; echo "$V"
   "$P" --dir "$D" "${F[@]}" invite "$V"
   ```

   Expected: `device <64 hex>`, the vault id (64 hex), then `P2PASS1:...` and
   `status <vault id> NoPeers`. Copy the `P2PASS1:...` line to Mac 2 (Universal Clipboard,
   AirDrop, a USB stick). Leave the invite running.

2. Mac 2, set up the device and join (put the code in single quotes):

   ```sh
   rm -rf "$D"
   "$P" --dir "$D" "${F[@]}" init
   "$P" --dir "$D" "${F[@]}" join 'P2PASS1:...'
   ```

   Expected on Mac 2: `SAS 123 456` (your digits differ). Mac 1 prints the same `SAS` line and,
   on stderr, `p2pass-node: "p2pass-node mac2" asks to join "Shared"` and
   `p2pass-node: allow? Type y and Enter only if the joining device shows SAS ...`. If the digits
   are the same, type `y` and Enter on Mac 1. Then Mac 2 prints `joined <vault id>` (the same id as
   on Mac 1) and ends within about 10 s (at most 20 s); Mac 1 prints `status <vault id> Syncing` and
   `status <vault id> InSync`.

   On Mac 2, keep the vault id: `V=<the id after "joined">; echo "$V" > "$D/vault-id"`.

3. Mac 1: press Ctrl-C in the invite window (stderr: `p2pass-node: stopping`).

4. Save one login on each Mac (`serve` is not running, so the next sessions carry them):

   ```sh
   "$P" --dir "$D" "${F[@]}" put-login "$V" L1-from-mac1 alice pw1    # Mac 1
   "$P" --dir "$D" "${F[@]}" put-login "$V" L1-from-mac2 bob pw2      # Mac 2
   ```

   Expected: `saved <32 hex>`.

5. Both Macs:

   ```sh
   "$P" --dir "$D" "${F[@]}" serve | ts
   ```

   Expected on both, within 60 s: `status <vault id> NoPeers`, then `Syncing` and
   `status <vault id> InSync`. No `LanBlocked` line on stderr.

   On either Mac, in a second window: `dns-sd -B _p2pass._udp` (stop it with Ctrl-C). Expected:
   one `Add` line with the service type `_p2pass._udp.` and the domain `local.` for each Mac's
   running `serve` (the instance name is an encoding of the device id). No line means that
   mDNS does not announce the node: fail.

6. Both Macs, in a second window (set `P`, `D`, `F`, `V` first):

   ```sh
   "$P" --dir "$D" "${F[@]}" list "$V"
   ```

   Expected on both: `L1-from-mac1	alice` and `L1-from-mac2	bob`.

Why this proves mDNS: every `serve` binds a new random UDP port, so the address that Mac 2 keeps
from the invite is stale, and there is no relay and no pkarr. Only mDNS can give each Mac the
other's address. For the address itself, run step 5 as
`RUST_LOG=iroh=debug "$P" --dir "$D" "${F[@]}" serve 2> "$D/iroh.log" | ts` and look at
`grep 'path::selected' "$D/iroh.log"`: `network_path=Ip(...)` with the other Mac's LAN address.

Pass: both `InSync`, both lists show both logins, no `LanBlocked`. Stop both `serve` (Ctrl-C) and
plug the uplink in again.

## L2 — two networks, `--relay default`: a direct path

Network: Mac 1 on the home network (with internet), Mac 2 on a phone hotspot. The devices and the
vault from L1 stay (they are paired). In each window: `F=(--relay default)` (mDNS and pkarr on).

Pairing across networks is optional here. A join uses direct paths only; behind the carrier NAT
of a hotspot hole punching can fail, and `join` then ends with
`p2pass-node: join: transport: peer reachable only via relay`. That is the design (a join never
uses a relay): pair on one LAN, as in L1, and then move a Mac.

Check the network of Mac 2 before step 2:

- The relay name must resolve as on a public resolver: `dig +short euc1-1.relay.n0.iroh.link`
  and `dig +short @1.1.1.1 euc1-1.relay.n0.iroh.link` give the same address (use the relay of
  the `preferred_relay` field in the iroh log if it is another one). Some carrier DNS servers
  answer the n0 relay names with their own server (2026-11-03: `80.63.70.17`, a self-signed and
  expired certificate); iroh then logs `certificate expired` for its relay probes, has no relay,
  and both sides stay `NoPeers`. For the run, set the Wi-Fi DNS with
  `sudo networksetup -setdnsservers Wi-Fi 1.1.1.1`, and after it reset it with
  `sudo networksetup -setdnsservers Wi-Fi empty`.
- If the iroh log has `IPv4 address detected by QAD varies by destination`, the network has a
  symmetric NAT and hole punching usually fails (`Paused relay_only=<other>`, no `Ip(...)` path).
  This check then needs another network for Mac 2 (for example another home network) or IPv6 on
  both networks.

1. Mac 1: `"$P" --dir "$D" "${F[@]}" put-login "$V" L2-from-mac1 alice pw1` → `saved <32 hex>`.
   Then 20 large logins (a 40,000-character password each, about 800 KB of records in all), so
   that a sync through the relay would show in the relay byte counters:

   ```sh
   BIG=$(head -c 40000 /dev/zero | tr '\0' x)
   for i in $(seq 1 20); do "$P" --dir "$D" "${F[@]}" put-login "$V" "L2-big-$i" alice "$BIG" > /dev/null || break; done
   ```

2. Both Macs:

   ```sh
   RUST_LOG=iroh=debug "$P" --dir "$D" "${F[@]}" serve 2> "$D/iroh.log" | ts
   ```

   Expected on both, within 60 s: `status <vault id> InSync`.

3. Mac 2, in a second window: `"$P" --dir "$D" "${F[@]}" list "$V"` shows `L2-from-mac1	alice`
   and the 20 `L2-big-<n>	alice` lines.

4. Both Macs, in a second window:

   ```sh
   grep 'path::selected' "$D/iroh.log" | tail -n 3
   ```

   Expected: the last line for the other device has `network_path=Ip(<local address>-><public
   address of the other network>:<port>)`, often after a line with
   `network_path=Relay(https://...)` (iroh starts on the relay and moves to the direct path after
   hole punching). A `network_path=Relay(` as the last line means no direct path: fail.

5. Both Macs: stop `serve` (Ctrl-C), then `grep 'relay bytes' "$D/iroh.log"`. The vault does not
   allow relayed sync (the default), so on both Macs `sent` and `received` stay at the level of
   iroh's own traffic (expected: below 100,000 each), far below the 800 KB of step 1. A value
   near or above 800,000 means that the sync data crossed the relay: fail.

Pass: both `InSync`, the logins arrive, the last selected path is `Ip(...)`, the relay byte
counters stay below 100,000. L3 starts with `serve` stopped.

## L3 — UDP blocked on one Mac: `Paused`, then "Allow relayed sync" → `InSync`

Network: as in L2. `scripts/block-udp.sh` drops all UDP except DNS on one Mac (pf anchor
`com.apple/p2pass-test`): QUIC direct paths stop, the relay link (HTTPS over TCP) still works.

Dry check, once on each Mac that runs the script, from the repository root. The check really
blocks UDP for a few seconds (between `on` and `off`): do not run it during a call or a video
stream. If `on` fails or stops half-way, run `sudo scripts/block-udp.sh off` before anything
else.

```sh
sudo scripts/block-udp.sh status
sudo scripts/block-udp.sh on
sudo scripts/block-udp.sh status
sudo scripts/block-udp.sh off
sudo scripts/block-udp.sh status
```

Expected: each `pfctl` command is printed with `+ ` first (pfctl may also print
`No ALTQ support in kernel` lines, `pfctl: Use of -f option, could result in flushing of rules
present in the main ruleset ...` and, before the first `on`, `pfctl: DIOCGETRULES: Invalid
argument` for the anchor that does not exist yet; all of these are normal). The `status` after
`on` shows `Status: Enabled ...` and the two rules under `rules in anchor com.apple/p2pass-test:`.
The port shows as `53` (seen on macOS 27.2) or by its service name `domain`; both are correct:

```
block drop out quick proto udp from any to any port != 53
block drop in quick proto udp from any port != 53 to any
```

and `pf reference held: token <number>`. The `status` after `off` shows no rule in the anchor and
`no pf reference of this script held`. If another program already enabled pf, `off` prints
`1 more pf enable reference(s) remaining, pf still enabled`: correct, the script releases only
its own reference. If `on` stops with `no token in the output of pfctl -E`,
or `status` does not show the rules, stop: the script needs a fix first (plan 1C Task 6 could not
run it as root).

1. Both Macs: `serve` is stopped (L2 step 5). Make sure the vault does not allow relays (the default):
   `"$P" --dir "$D" "${F[@]}" allow-relay "$V" off`.

2. Mac 2: `sudo scripts/block-udp.sh on` (run `sudo scripts/block-udp.sh off` after this check
   in any case: DHCP and NTP are UDP too).

3. Mac 1: `"$P" --dir "$D" "${F[@]}" put-login "$V" L3-relayed carol pw3`.

4. Both Macs: `"$P" --dir "$D" "${F[@]}" serve | ts`.

   Expected on both, after the 10 s window for a direct path (about 10–20 s after the start, not
   at once): `status <vault id> Paused relay_only=<8 hex of the other device>`, and no
   `InSync`. Mac 2 `list "$V"` (second window) does not show `L3-relayed`.

5. Both Macs: stop `serve` (Ctrl-C), turn on "Allow relayed sync", start `serve` again:

   ```sh
   "$P" --dir "$D" "${F[@]}" allow-relay "$V" on
   "$P" --dir "$D" "${F[@]}" serve | ts
   ```

   Expected on both, within 30 s: `status <vault id> InSync`. Mac 2 `list "$V"` shows
   `L3-relayed	carol`.

   The restart is needed because a running `serve` reads the setting at its start (see "One
   `--dir`, two processes"). The switch on a running node is covered automatically by
   `nodes_pause_then_sync_after_opt_in_on_both` (`crates/net-iroh/tests/relay.rs`).

6. Mac 2: `sudo scripts/block-udp.sh off`. Both Macs: stop `serve`, then
   `"$P" --dir "$D" "${F[@]}" allow-relay "$V" off` (L4 and L5 need direct-only sync).

Pass: `Paused` under the block without the opt-in, `InSync` with the opt-in on both, the login
arrives through the relay.

## L4 — kill and restart one side during a sync: it converges

Network: as in L2 (or one LAN). `F=(--relay default)`, the vault does not allow relays.

1. Mac 1 (`serve` stopped on both Macs): save 300 logins.

   ```sh
   for i in $(seq 1 300); do "$P" --dir "$D" "${F[@]}" put-login "$V" "bulk-$i" user "pw-$i" > /dev/null || break; done
   ```

2. Mac 1: `"$P" --dir "$D" "${F[@]}" serve | ts` (leave it running).

3. Mac 2: three runs, each killed with SIGKILL soon after its start (each run prints its
   `status` lines until the kill):

   ```sh
   for d in 0.5 1 2; do "$P" --dir "$D" "${F[@]}" serve & sleep "$d"; kill -9 $!; wait $! 2>/dev/null; sleep 10; done
   ```

   Do not kill more often: a killed process leaves its connections open on the other Mac until
   the 30 s idle timeout, and one source may hold at most 8 open connections.

4. Mac 2: `"$P" --dir "$D" "${F[@]}" serve | ts`. Expected within 60 s: `status <vault id> InSync`.

5. Kill the sending side the same way. Mac 1: stop `serve` (Ctrl-C), save 100 more logins
   (`bulk2-$i`, as in step 1 with `seq 1 100`), then run the loop of step 3 on Mac 1, then
   `"$P" --dir "$D" "${F[@]}" serve | ts`. Mac 2's `serve` keeps running.

6. Both Macs, in a second window:

   ```sh
   "$P" --dir "$D" "${F[@]}" list "$V" | grep -c '^bulk'
   "$P" --dir "$D" "${F[@]}" list "$V" | sort | shasum
   ```

   Expected: `400` on both, and the same checksum on both. Both `serve` show
   `status <vault id> InSync`.

7. Both Macs: stop `serve` (Ctrl-C) and read the last `p2pass-node: relay bytes: sent N,
   received M` line on stderr. The vault is direct-only, so both stay at the level of iroh's own
   traffic (expected: below 100,000 each), also after the 400 logins.

Pass: same entries on both Macs after the kills, relay byte counters below 100,000. Write down
which status each killed run showed last (`Syncing` means the kill came during a session).

## L5 — the direct path goes away during a session: `Paused`, then `InSync` by itself

Network: as in L2, `F=(--relay default)`, the vault does not allow relays (L3 step 6).
`policy_table` (plan 1C Task 4) tests the rule automatically ("a path change during a session
under `DirectOnly` closes the stream", spec §12).

1. Both Macs: `"$P" --dir "$D" "${F[@]}" serve | ts`. Expected: `status <vault id> InSync` (direct
   path, as in L2).

2. Mac 2, in a second window: `sudo scripts/block-udp.sh on`. Write down the time. If you stop
   the check before step 3 (or `on` fails), run `sudo scripts/block-udp.sh off` before anything
   else.

   pf lets the packets of a connection through when it has a state entry for it: rules apply
   to new flows. Before you trust the block, run `sudo pfctl -s state | grep -w udp`. If a line
   shows the other Mac's address (the address after `->` in the last `path::selected` line of
   L2), the QUIC flow can go on through that state: remove its states with
   `sudo pfctl -k <that address>` and `sudo pfctl -k 0.0.0.0/0 -k <that address>`, then check
   again.

   Expected on both, within 60 s (a few seconds are expected; write down the time):
   `status <vault id> Paused relay_only=<8 hex of the other device>` (a `Syncing` line may come
   first). The session on the direct path ends; no data goes through the relay.

3. Mac 2: `sudo scripts/block-udp.sh off`. Write down the time. Do nothing else; leave both
   `serve` running.

   Expected on both, within 6 minutes: `status <vault id> InSync`. The relay-only mark lets one
   dial through after 5 minutes (plan 1C Task 1a), and that dial finds the direct path again.

Pass: `Paused` within 60 s of the block, `InSync` within 6 minutes of the unblock, both times
written down.

## L6 — what these checks do not prove

These runs are from Terminal, which macOS allows on the local network without a prompt (Apple
TN3179). They say nothing about the Local Network permission of the signed app: plan 1D Task 13
(D9) checks the app, its prompt and its `LanBlocked` report.

Join path check (1B carry-forward): the inviter checks the path of the join stream once, when it
claims the join request. A path change during the 2-minute confirm dialog is not checked again
(1B ruling: the join carries metadata only until the confirm).

## Results

| check | date | device 1 / device 2 | result | notes |
|---|---|---|---|---|
| L1 | 2026-11-03 | macOS 27.2 (26B123) / Debian 12 x86_64 | pass | internet stayed up (`--relay disabled` turns pkarr off too, so only mDNS gave addresses); SAS equal on both; `InSync` in 2–3 s; `dns-sd -B _p2pass._udp` showed both nodes; `path::selected` `Ip(172.16.16.21->172.16.16.10)`; relay bytes 0 / 0 |
| L2 | 2026-11-03 | same | variant pass | one LAN only (two networks not available): `--relay default`, 21 logins (~800 KB) synced in ~1 s on `Ip(...)` from the start (mDNS); relay bytes Mac 0 / 0, Linux 1,200 / 0. The relay→direct upgrade across NATs is NOT checked |
| L2 (two networks) | 2026-11-03 | macOS 27.2 on an iPhone hotspot / Debian 12 on the office LAN | no direct path (network) | run 1: the hotspot DNS answered the relay name with `80.63.70.17` (note 4): the Mac had no relay, `NoPeers` for 150 s, Mac relay bytes 0 / 0; the host's dials sent 157,200 relay bytes into nothing. Run 2 with Wi-Fi DNS `1.1.1.1`: the Mac reached the host over the relay 6 s after start, `Paused relay_only=<host>` after 16 s and for the rest of the 150 s; the Mac ran 3 hole-punch rounds (`qnt::init`) with the host's public and LAN addresses as remote candidates, but iroh logged `IPv4 address detected by QAD varies by destination` (symmetric carrier NAT) and the office network has no global IPv6, so no `Ip(...)` path came. The 20 large logins stayed on the Mac (fail-closed, correct); Mac relay bytes 9,949 / 8,703; host `NoPeers` (note 5), host relay bytes not recorded (stopped with SIGTERM). The relay→direct upgrade is still NOT checked |
| block-udp dry check | 2026-11-03 | macOS 27.2 | pass | rules load into `com.apple/p2pass-test`, token held, `off` releases only its own reference (pf was already enabled by another program); pfctl prints `port != 53` here, not `domain` (text above corrected) |
| L3 | 2026-11-03 | same | pass | run 1: UDP blocked on the Linux side with nft: `Paused relay_only=<other>` after 16–17 s, `L3-relayed` not delivered; opt-in on both → `InSync` in ~7 s, delivered; relay bytes 20–35 KB per side. Run 2 (as written, `block-udp.sh` on the Mac): `Paused` after 14–16 s, `L3-mac-relayed` not delivered; opt-in → `InSync` in ~7 s, delivered; relay bytes 18–30 KB per side |
| L4 | 2026-11-03 | same | pass | 400 `bulk` logins, same checksum on both, both `InSync`; the sender's relay bytes stayed at 11 KB (data went direct); the receiver sent 92 KB through the relay (dials to killed processes start on the relay); see note 2 |
| L5 | 2026-11-03 | same | pass | run 1 (nft, Linux side): `Paused` on both after 43–44 s (path log: `Ip` → none → `Relay`); unblock → `InSync` after 6 s (the waiting DirectOnly connection reported `PathChanged{Direct}`); relay bytes 35–39 KB per side. Run 2 (`block-udp.sh` on the Mac, 0 pf UDP states to the host before the block): `Paused` after 18 s, `InSync` 1 s after the unblock; relay bytes 34–40 KB per side |

2026-11-03 run: device 1 = this Mac, device 2 = a Debian 12 x86_64 host on the same LAN
(`p2pass-node` cross-compiled with `cross build --target x86_64-unknown-linux-musl`). The Mac
side ran in an Orca terminal (Orca has Local Network access; the Claude Code tool shell of the
same session did not and got `No route to host`). On Linux, UDP was blocked with a temporary nft
table (`udp sport/dport != {53, 67, 68, 123, 5353} drop` on input and output, removed by a
15-minute systemd timer as a fallback) instead of `scripts/block-udp.sh`.

Notes:

1. Still open: the relay→direct upgrade of L2 (the phone hotspot has a symmetric NAT, so it
   needs another second network) and L6 (the signed app); plan 1D Task 12/13 runs them with the
   app. Run 2 of L3/L5 used one `sudo` wrapper that runs only `block-udp.sh` (and pf state
   listing) as root and the rest as the user.
2. L4: when a peer process is killed about 0.5 s into a session, the other side shows
   `Paused relay_only=<killed peer>` about 10 s later (the dial to the dead endpoint ends at the
   10 s direct-path window as `RelayOnly`). The mark cleared at once when the killed side's next
   run dialed in (`Syncing`, `InSync` in the same second); without such a dial it lasts up to
   the 5-minute relay-only retry. For 1D: a peer that quits during the window can show `Paused`
   for up to 5 minutes.
3. The 100,000 relay-byte limit held in every run, but the L4 receiver came close (92 KB) because
   of repeated dials to killed processes. The sender-side counter is the better check that sync
   data stayed off the relay.
4. L2 run 1: the hotspot's DNS (resolver `172.20.10.1`) answered `euc1-1.relay.n0.iroh.link` with
   `80.63.70.17`, a server with a self-signed `localhost.localdomain` certificate that expired on
   2026-10-22; `1.1.1.1` and `8.8.8.8` gave `91.99.237.97` with a valid Let's Encrypt
   certificate. All relay probes failed, and the device showed only `NoPeers`, with no reason.
   For 1D: a network that blocks or hijacks the relays must show a reason (no home relay, empty
   relay latencies in the net report), and the custom relay setting (`RelayChoice::Custom`) is
   the way out for such users.
5. L2 run 2: only the dialing side gets the `RelayOnly` result that sets
   `Paused relay_only=<other>`. The host made no dial while the Mac ran (its dials came at the
   redial interval, before and after the 150 s run); it closed the Mac's relayed incoming
   connection after 21 s and stayed `NoPeers`. For 1D: for up to one redial interval the two
   devices can show different states (`Paused` on one, `NoPeers` on the other).

The automated two-process test
(`cargo test -p p2pass-net-iroh --features dev-node --test two_process`) passed on localhost the
same day.
