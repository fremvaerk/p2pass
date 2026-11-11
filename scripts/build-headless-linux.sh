#!/usr/bin/env bash
# Builds the static Linux binary of p2pass-headless (x86_64, musl) with `cross` (needs Docker).
# Prints the path of the binary and its size.
set -euo pipefail
cd "$(dirname "$0")/.."

target=x86_64-unknown-linux-musl

# The release binary must not enable a test feature (the same list as scripts/check.sh).
forbidden='test-keystore|mem-transport|testutil|test-support|dev-node|test-seams'
tree=$(cargo tree -p p2pass-headless --target "$target" --edges normal --format '{p} {f}')
if grep -E "$forbidden" <<<"$tree"; then
    echo "build-headless-linux: p2pass-headless enables a test feature for $target" >&2
    exit 1
fi

CARGO_INCREMENTAL=0 cross build --release -p p2pass-headless --target "$target"

bin="target/$target/release/p2pass-headless"
# CARGO_TARGET_DIR may move the target directory; ask cargo where it is.
if [[ ! -f "$bin" ]]; then
    bin="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/$target/release/p2pass-headless"
fi
[[ -f "$bin" ]] || { echo "build-headless-linux: no binary at $bin" >&2; exit 1; }
echo "$bin"
ls -l "$bin" | awk '{print $5 " bytes"}'
