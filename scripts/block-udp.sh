#!/usr/bin/env bash
# Blocks UDP on this Mac, for the manual net-iroh checks L3 and L5
# (docs/testing/net-iroh-manual.md): a "strict corporate network" where only the relay works.
#
#   sudo scripts/block-udp.sh on       load the rules and enable pf
#   sudo scripts/block-udp.sh off      flush the rules and release this script's pf reference
#   sudo scripts/block-udp.sh status   show the pf state and the loaded rules
#
# Rules: every UDP packet in or out is dropped, except DNS (port 53). QUIC (direct paths, hole
# punching) and mDNS are UDP, so they stop; the relay link is HTTPS over TCP, so it passes, and
# iroh falls back to the relay. UDP to the relay's QUIC port is blocked too, which costs only
# address discovery. DHCP and NTP are UDP as well: keep the block on for a short check only.
#
# The rules live in the anchor "com.apple/p2pass-test". The main ruleset of macOS
# (/etc/pf.conf) evaluates only anchors under "com.apple/*", so an anchor of another name would
# never be evaluated. pf is enabled with a reference (pfctl -E) and released with that token
# (pfctl -X), as /etc/pf.conf asks, so pf stays enabled if something else enabled it too.
#
# Run again with "on", it reloads the same rules and keeps one reference; "off" twice is
# harmless. Every pfctl command is printed before it runs.

set -euo pipefail

ANCHOR="com.apple/p2pass-test"
TOKEN_FILE="/var/run/p2pass-test-pf.token"

usage() {
    echo "usage: sudo $0 on|off|status" >&2
    exit 2
}

run() {
    echo "+ $*" >&2
    "$@"
}

rules() {
    cat <<'EOF'
block drop out quick proto udp from any to any port != 53
block drop in quick proto udp from any port != 53 to any
EOF
}

block_on() {
    RULES_FILE="$(mktemp -t p2pass-test-pf)"
    trap 'rm -f "$RULES_FILE"' EXIT
    rules >"$RULES_FILE"
    echo "rules for anchor $ANCHOR:" >&2
    sed 's/^/    /' "$RULES_FILE" >&2
    run pfctl -a "$ANCHOR" -f "$RULES_FILE"
    if [[ -s "$TOKEN_FILE" ]]; then
        echo "pf reference already held (token in $TOKEN_FILE)" >&2
    else
        local out token
        echo "+ pfctl -E" >&2
        out="$(pfctl -E 2>&1)"
        echo "$out" >&2
        token="$(sed -n 's/^Token *: *//p' <<<"$out")"
        if [[ -z "$token" ]]; then
            echo "no token in the output of pfctl -E; the rules are loaded, pf may be off" >&2
            exit 1
        fi
        echo "$token" >"$TOKEN_FILE"
    fi
    echo "UDP blocked (DNS excepted). Undo: sudo $0 off" >&2
}

block_off() {
    # The anchor's rules only ("-F all" can also clear global pf state, such as the state table).
    run pfctl -a "$ANCHOR" -F rules || echo "(no rules to flush)" >&2
    if [[ -s "$TOKEN_FILE" ]]; then
        run pfctl -X "$(cat "$TOKEN_FILE")"
        rm -f "$TOKEN_FILE"
    else
        echo "no pf reference of this script held" >&2
    fi
    echo "UDP unblocked." >&2
}

block_status() {
    run pfctl -s info | sed -n '1p'
    echo "rules in anchor $ANCHOR:"
    run pfctl -a "$ANCHOR" -s rules || echo "(none)"
    if [[ -s "$TOKEN_FILE" ]]; then
        echo "pf reference held: token $(cat "$TOKEN_FILE")"
    else
        echo "no pf reference of this script held"
    fi
}

[[ $# -eq 1 ]] || usage
case "$1" in
    on | off | status) ;;
    *) usage ;;
esac
if [[ "$(uname -s)" != Darwin ]]; then
    echo "macOS only (pfctl)" >&2
    exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
    echo "needs root: sudo $0 $1" >&2
    exit 1
fi

case "$1" in
    on) block_on ;;
    off) block_off ;;
    status) block_status ;;
esac
