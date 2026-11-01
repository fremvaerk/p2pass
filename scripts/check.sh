#!/usr/bin/env bash
set -euo pipefail
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy -p p2pass-core --all-targets --features mem-transport -- -D warnings
cargo test -p p2pass-core --features mem-transport
