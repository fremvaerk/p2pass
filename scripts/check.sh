#!/usr/bin/env bash
set -euo pipefail
# Every path below is relative to the repository root.
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy -p p2pass-core --all-targets --features mem-transport -- -D warnings
cargo test -p p2pass-core --features mem-transport
cargo clippy -p p2pass-net-iroh --all-targets --features dev-node -- -D warnings
cargo test -p p2pass-net-iroh --features dev-node --test two_process
# The dev tool's own unit tests: the only tests of ruling R9(2) (`--yes` never gives relay consent).
cargo test -p p2pass-net-iroh --features dev-node --bin p2pass-node
# The opt-in first-frame measurement of the desktop (Task 13, R169): not in a default build, so it is
# built and tested here on its own.
cargo clippy -p p2pass-desktop --features measure-first-frame --lib -- -D warnings
cargo test -p p2pass-desktop --lib --features measure-first-frame first_frame
cargo clippy -p p2pass-headless --all-targets --features test-seams -- -D warnings
cargo test -p p2pass-headless --features test-seams

# p2pass-headless never enables a test feature or its own test seams in a normal build. The
# resolved features of each package are read with `--format '{p} {f}'` (the `-e features` edge
# kind prints no feature nodes together with `--edges normal`, so a grep on it never matches).
# The tree is read first, so a `cargo tree` failure stops the script. The self-check reads the
# tree again with `--features test-seams` and needs the grep to match: a guard that cannot see
# features fails the script.
headless_forbidden='test-keystore|mem-transport|testutil|test-support|dev-node|test-seams'
headless_tree=$(cargo tree -p p2pass-headless --edges normal --format '{p} {f}')
grep -E "$headless_forbidden" <<<"$headless_tree" \
    && { echo "check: p2pass-headless enables a test feature in a normal build" >&2; exit 1; } || true
headless_probe=$(cargo tree -p p2pass-headless --edges normal --format '{p} {f}' --features test-seams)
grep -qE "$headless_forbidden" <<<"$headless_probe" \
    || { echo "check: the feature guard of p2pass-headless cannot see features" >&2; exit 1; }

# p2pass-desktop never enables the core test features (R6) or its own test seams (R183) in a
# non-test build. The tree is read first, so a `cargo tree` failure stops the script instead of
# passing the guard.
desktop_tree=$(cargo tree -p p2pass-desktop --edges normal --format '{p} {f}')
grep -E 'test-keystore|mem-transport|testutil' <<<"$desktop_tree" \
    && { echo "check: p2pass-desktop enables a core test feature in a normal build" >&2; exit 1; } || true
grep -E 'test-seams' <<<"$desktop_tree" \
    && { echo "check: p2pass-desktop enables its test seams in a normal build" >&2; exit 1; } || true
# Self-check: with its test seams on, the desktop tree must show them.
desktop_probe=$(cargo tree -p p2pass-desktop --edges normal --format '{p} {f}' --features test-seams)
grep -qE 'test-seams' <<<"$desktop_probe" \
    || { echo "check: the feature guard of p2pass-desktop cannot see features" >&2; exit 1; }

# The core allowlist of the desktop (§3; plan 1D "Core and net-iroh API as built").
[[ -f apps/desktop/src/core_api.rs ]] \
    || { echo "check: apps/desktop/src/core_api.rs is missing; the allowlist guards cannot run" >&2; exit 1; }
# (a) Only core_api.rs names the core crate.
desktop_core_files=$(grep -rln 'p2pass_core' apps/desktop/src || true)
grep -vx 'apps/desktop/src/core_api.rs' <<<"$desktop_core_files" | grep . \
    && { echo "check: only apps/desktop/src/core_api.rs may name p2pass_core" >&2; exit 1; } || true
# (b) Each line of core_api.rs that names the core crate is `pub use p2pass_core::<path>;` with
# one allowed path.
core_api_allowed='Core|CoreConfig|CoreEvent|LockState|SyncStatus|Sas|JoinRequestId|KdfParams|Clock'
core_api_allowed+='|EntryApi|EntrySummary|FolderFilter|FolderSummary|VaultApi|VaultSummary|MemberInfo'
core_api_allowed+='|SettingsApi|Node|InviteApi|InviteTicket|JoinSession|Invite|VaultId|EntryId|PeerId'
core_api_allowed+='|Error|Result|Transport|TransportError'
core_api_allowed+='|TEST_FEATURES_ENABLED|Diagnostics|BiometricApi|BiometricStatus'
core_api_allowed+='|HealthFloors|Floor|VaultHealth|MemberHealth|not_ahead|AHEAD_LIMIT_MS|Fingerprint'
core_api_allowed+='|keystore::KeyStore'
core_api_allowed+='|ipc::(read_frame|write_frame|MAX_FRAME|HexSecret)|origin::Origin'
core_api_allowed+='|ClientApi|ClientId|ClientKind|ClientToken|ClientInfo|LABEL_LIMIT'
core_api_allowed+='|ConnectedApi|ConnectedError|LoginItem|LoginCheck|CheckStatus|Credential|PreviousPassword'
core_api_allowed+='|model::(Entry|EntryBody|Kind|Login|SshKey|Card|Identity|Passkey|Secret|SecretField|SecretValue|Folder)'
core_api_allowed+='|generator::(generate|Mode)|totp::code|schema::(NAME_LIMIT|FIELD_NAME_LIMIT)|record::RECORD_LIMIT'
core_api_lines=$(grep 'p2pass_core' apps/desktop/src/core_api.rs || true)
grep -vxE "pub use p2pass_core::($core_api_allowed);" <<<"$core_api_lines" | grep . \
    && { echo "check: apps/desktop/src/core_api.rs re-exports a name outside the allowlist" >&2; exit 1; } || true
# (c) The desktop never reads or writes key store items itself.
grep -rnE 'KeyStore::(get|put|delete)|\.(get|put|delete)\("(device-identity|topic-key|biometric-local-key)' apps/desktop/src \
    && { echo "check: apps/desktop/src calls the key store directly" >&2; exit 1; } || true
# (d) Every `entry().list` call of the desktop goes through `list_entries`
# (apps/desktop/src/controller/vaults.rs), so the list-call counter of the tests sees all of them
# (R45). The one allowed line carries the marker below. A call split over two lines (`.entry()`
# at a line end, `.list(` at the start of the next) counts too.
desktop_list_calls=$({
    grep -rnE '\.entry\(\)[[:space:]]*\.list\(' apps/desktop/src || true
    grep -rn -B1 -E '^[[:space:]]*\.list\(' apps/desktop/src | grep -E 'entry\(\)[[:space:]]*$' || true
})
grep -v 'R45: the one entry().list call of the desktop' <<<"$desktop_list_calls" | grep . \
    && { echo "check: call entry().list only through list_entries in apps/desktop/src/controller/vaults.rs" >&2; exit 1; } || true

# The browser extension (design 2026-11-19 §9): a clean install from the lock file without install
# scripts, then the type check, the unit tests and the build.
(cd apps/extension && npm ci --ignore-scripts && npm run typecheck && npm test && npm run build)
# Its end-to-end tests (design §10.5) need the browsers of the pinned Playwright: the full Chromium
# build (the tests with the loaded extension) and its headless shell (the content script and popup
# tests). `install --dry-run` prints where each one goes; Playwright marks a complete install there.
(cd apps/extension && npx playwright --version >/dev/null)
playwright_dirs=$(cd apps/extension && npx playwright install --dry-run chromium | sed -n 's/^ *Install location: *//p')
[[ -n "$playwright_dirs" ]] \
    || { echo "check: cannot read where Playwright keeps its browsers" >&2; exit 1; }
while IFS= read -r playwright_dir; do
    [[ -f "$playwright_dir/INSTALLATION_COMPLETE" ]] \
        || { echo "check: the Playwright Chromium build is missing; run: (cd apps/extension && npx playwright install chromium)" >&2; exit 1; }
done <<<"$playwright_dirs"
(cd apps/extension && npm run e2e)
