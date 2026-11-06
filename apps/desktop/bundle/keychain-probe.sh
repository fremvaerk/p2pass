#!/usr/bin/env bash
# The Touch ID Keychain probe (plan 1D Task 12, Step 3) and the tests of the macOS backend of
# `crates/core/src/biometric/macos.rs`. They need signed code that the provisioning profile authorizes
# for the access group (TN3125), so this script bundles the core's unit-test binary as
# <cargo target directory>/p2pass-probe.app with the app's Info.plist (bundle id
# dk.fremvaerk.p2pass.desktop), embeds the profile, signs it as `make-app.sh --sign` signs the app
# (hardened runtime, bundle/p2pass.entitlements with the profile's Team ID) and runs ignored tests
# of `biometric::macos` in it.
#
#   apps/desktop/bundle/keychain-probe.sh --sign "<identity>" --profile <path>            # no finger
#   apps/desktop/bundle/keychain-probe.sh --sign "<identity>" --profile <path> --read     # by hand
#   apps/desktop/bundle/keychain-probe.sh --sign "<identity>" --profile <path> --cleanup
#
# Default: `keychain_probe_add_status_delete` (the add succeeds, not -34018; the status sees the
# item without a prompt; the delete removes it). --read: `keychain_probe_read_shows_the_prompt`
# (shows the Touch ID prompt and waits for a finger). --cleanup: deletes the app's item only.
# The only Keychain item they create is the app's `biometric-local-key` item; they delete it (also
# on a failure), and they refuse to run unless Touch ID can evaluate and the app has no item. The
# signed p2pass-probe.app is removed at the end of every run.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)

usage() {
    echo "usage: $0 --sign <identity> --profile <provisioning profile> [--read | --cleanup]" >&2
    exit 2
}

identity=""
profile=""
test_name="keychain_probe_add_status_delete"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --sign)
            [[ $# -ge 2 ]] || usage
            identity=$2
            shift 2
            ;;
        --profile)
            [[ $# -ge 2 ]] || usage
            profile=$2
            shift 2
            ;;
        --read)
            test_name="keychain_probe_read_shows_the_prompt"
            shift
            ;;
        --cleanup)
            test_name="keychain_probe_cleanup"
            shift
            ;;
        *) usage ;;
    esac
done
[[ -n "$identity" && -n "$profile" ]] || usage
[[ -f "$profile" ]] || { echo "keychain-probe: no provisioning profile at $profile" >&2; exit 2; }
profile="$(cd "$(dirname "$profile")" && pwd)/$(basename "$profile")"
profile_plist=$(security cms -D -i "$profile")
team=$(plutil -extract TeamIdentifier.0 raw -o - - <<<"$profile_plist")
expires=$(plutil -extract ExpirationDate raw -o - - <<<"$profile_plist")
[[ "$team" =~ ^[A-Z0-9]{10}$ ]] || { echo "keychain-probe: no Team ID in $profile" >&2; exit 2; }
[[ "$expires" > "$(date -u +%Y-%m-%dT%H:%M:%SZ)" ]] \
    || { echo "keychain-probe: the provisioning profile expired at $expires: renew it in Xcode" >&2; exit 2; }

cd "$root"
build_json=$(cargo test -p p2pass-core --lib --no-run --message-format=json-render-diagnostics)
artifact=$(grep '"reason":"compiler-artifact"' <<<"$build_json" \
    | grep '"name":"p2pass_core"' | grep '"test":true' | tail -n 1 || true)
executable=""
[[ -n "$artifact" ]] && executable=$(plutil -extract executable raw -o - - <<<"$artifact" || true)
[[ -n "$executable" && -x "$executable" ]] \
    || { echo "keychain-probe: cargo reported no p2pass-core test executable" >&2; exit 1; }
target_dir=$(cargo metadata --format-version 1 --no-deps | plutil -extract target_directory raw -o - -)

app="$target_dir/p2pass-probe.app"
signed_entitlements="$target_dir/p2pass-probe.entitlements"
rm -rf "$app"
# R154: the signed bundle carries the app's access group; it goes at the end of every run.
trap 'rm -rf "$app" "$signed_entitlements"' EXIT
mkdir -p "$app/Contents/MacOS"
cp "$here/Info.plist" "$app/Contents/Info.plist"
plutil -replace CFBundleExecutable -string p2pass-probe "$app/Contents/Info.plist"
cp "$executable" "$app/Contents/MacOS/p2pass-probe"
cp "$profile" "$app/Contents/embedded.provisionprofile"
sed "s/\$(TEAM_ID)/$team/g" "$here/p2pass.entitlements" >"$signed_entitlements"
codesign --force --options runtime --entitlements "$signed_entitlements" --sign "$identity" "$app"
codesign --verify --strict "$app"
echo "keychain-probe: running biometric::macos::tests::$test_name in $app" >&2
"$app/Contents/MacOS/p2pass-probe" --ignored --exact --nocapture "biometric::macos::tests::$test_name"
