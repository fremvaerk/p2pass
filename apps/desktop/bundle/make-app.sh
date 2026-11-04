#!/usr/bin/env bash
# Builds p2pass.app from a release build of p2pass-desktop and prints its path.
#
#   apps/desktop/bundle/make-app.sh                                       # not signed
#   apps/desktop/bundle/make-app.sh --sign "<identity>" --profile <path>  # signed
#
# The bundle goes to <cargo target directory>/p2pass.app (`cargo metadata` gives the directory).
# A release build has no dev-dependencies, so no software renderer and no core test features.
#
# --sign embeds the provisioning profile as Contents/embedded.provisionprofile and signs with the
# hardened runtime and bundle/p2pass.entitlements (Task 12). `keychain-access-groups` is a
# restricted entitlement on macOS: without an embedded profile that authorizes it, the app does
# not launch or gets errSecMissingEntitlement (-34018) (Apple TN3125). So --sign needs --profile.
#
# Info.plist has no NSBonjourServices (net-iroh does not use the Bonjour APIs), and the app has
# no multicast entitlement, which macOS does not require (Apple TN3179).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
entitlements="$here/p2pass.entitlements"

usage() {
    echo "usage: $0 [--sign <identity> --profile <provisioning profile>]" >&2
    exit 2
}

identity=""
profile=""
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
        *) usage ;;
    esac
done
if [[ -n "$identity" ]]; then
    [[ -n "$profile" ]] || { echo "make-app: --sign needs --profile (TN3125)" >&2; exit 2; }
    [[ -f "$profile" ]] || { echo "make-app: no provisioning profile at $profile" >&2; exit 2; }
    [[ -f "$entitlements" ]] || { echo "make-app: $entitlements is missing" >&2; exit 2; }
    # Absolute, because the script changes to the repository root below.
    profile="$(cd "$(dirname "$profile")" && pwd)/$(basename "$profile")"
elif [[ -n "$profile" ]]; then
    echo "make-app: --profile needs --sign" >&2
    exit 2
fi

cd "$root"
# Bundle the executable this build produced (its path depends on `build.target`, for example),
# taken from Cargo's `compiler-artifact` message for the `p2pass-desktop` binary.
build_json=$(cargo build --release -p p2pass-desktop --message-format=json-render-diagnostics)
artifact=$(grep '"reason":"compiler-artifact"' <<<"$build_json" \
    | grep '"kind":\["bin"\]' | grep '"name":"p2pass-desktop"' | tail -n 1 || true)
executable=""
[[ -n "$artifact" ]] && executable=$(plutil -extract executable raw -o - - <<<"$artifact" || true)
[[ -n "$executable" && -x "$executable" ]] \
    || { echo "make-app: cargo reported no p2pass-desktop executable" >&2; exit 1; }
target_dir=$(cargo metadata --format-version 1 --no-deps | plutil -extract target_directory raw -o - -)
[[ -d "$target_dir" ]] || { echo "make-app: no target directory: '$target_dir'" >&2; exit 1; }
pkgid=$(cargo pkgid p2pass-desktop)
version=${pkgid##*[@#]}

app="$target_dir/p2pass.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$here/Info.plist" "$app/Contents/Info.plist"
plutil -replace CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$version" "$app/Contents/Info.plist"
cp "$executable" "$app/Contents/MacOS/p2pass-desktop"

if [[ -n "$identity" ]]; then
    cp "$profile" "$app/Contents/embedded.provisionprofile"
    codesign --force --options runtime --entitlements "$entitlements" --sign "$identity" "$app"
    codesign --verify --strict "$app"
fi
echo "make-app: bundled $executable" >&2
echo "$app"
