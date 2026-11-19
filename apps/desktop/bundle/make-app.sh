#!/usr/bin/env bash
# Builds p2pass.app from a release build of p2pass-desktop and p2pass-native-host and prints its
# path. The native messaging host of the browser extension (design 2026-11-19 §4.1) goes next to
# the app's executable, as Contents/MacOS/p2pass-native-host.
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
# The entitlements say `$(TEAM_ID)`: the script puts the Team ID of the profile there, so they
# match the profile. A profile that has expired stops the script (a free Personal Team profile
# lasts 7 days: renew it in Xcode). An unsigned build has no entitlements: its Touch ID status is
# Unavailable (the data-protection keychain answers -34018).
# The host is signed first, with the same identity and the hardened runtime but no entitlements
# (it uses no keychain): the signature of the app seals the nested code, so that must be signed
# already. `codesign --verify --deep` checks both.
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
    profile_plist=$(security cms -D -i "$profile")
    team=$(plutil -extract TeamIdentifier.0 raw -o - - <<<"$profile_plist")
    expires=$(plutil -extract ExpirationDate raw -o - - <<<"$profile_plist")
    [[ "$team" =~ ^[A-Z0-9]{10}$ ]] || { echo "make-app: no Team ID in $profile" >&2; exit 2; }
    # Both are ISO 8601 UTC times, so they compare as strings.
    [[ "$expires" > "$(date -u +%Y-%m-%dT%H:%M:%SZ)" ]] \
        || { echo "make-app: the provisioning profile expired at $expires: renew it in Xcode" >&2; exit 2; }
elif [[ -n "$profile" ]]; then
    echo "make-app: --profile needs --sign" >&2
    exit 2
fi

cd "$root"
# Bundle the executables this build produced (their path depends on `build.target`, for example),
# taken from Cargo's `compiler-artifact` messages for the `p2pass-desktop` and
# `p2pass-native-host` binaries.
build_json=$(cargo build --release -p p2pass-desktop -p p2pass-native-host \
    --message-format=json-render-diagnostics)
# Prints the executable of the binary named $1 from the build messages.
executable_of() {
    local artifact executable=""
    artifact=$(grep '"reason":"compiler-artifact"' <<<"$build_json" \
        | grep '"kind":\["bin"\]' | grep "\"name\":\"$1\"" | tail -n 1 || true)
    [[ -n "$artifact" ]] && executable=$(plutil -extract executable raw -o - - <<<"$artifact" || true)
    [[ -n "$executable" && -x "$executable" ]] \
        || { echo "make-app: cargo reported no $1 executable" >&2; exit 1; }
    echo "$executable"
}
executable=$(executable_of p2pass-desktop)
host_executable=$(executable_of p2pass-native-host)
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
cp "$host_executable" "$app/Contents/MacOS/p2pass-native-host"
# The icons are committed assets (made by icon/make-icons.swift); this script does not run Swift.
mkdir -p "$app/Contents/Resources"
cp "$here/AppIcon.icns" "$here/StatusIcon.pdf" "$app/Contents/Resources/"

if [[ -n "$identity" ]]; then
    cp "$profile" "$app/Contents/embedded.provisionprofile"
    signed_entitlements="$target_dir/p2pass.entitlements"
    sed "s/\$(TEAM_ID)/$team/g" "$entitlements" >"$signed_entitlements"
    codesign --force --options runtime --sign "$identity" "$app/Contents/MacOS/p2pass-native-host"
    codesign --force --options runtime --entitlements "$signed_entitlements" --sign "$identity" "$app"
    codesign --verify --strict --deep "$app"
fi
echo "make-app: bundled $executable and $host_executable" >&2
echo "$app"
