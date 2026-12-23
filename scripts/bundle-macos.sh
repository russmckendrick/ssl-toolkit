#!/usr/bin/env bash
# Builds ssl-toolkit.app.
#
#   ./scripts/bundle-macos.sh [release|debug]
#
# Environment:
#   TARGETS        Rust targets to build for, with spaces between. Two make a
#                  universal app. Defaults to this Mac's own.
#   SIGN_IDENTITY  A "Developer ID Application: Name (TEAMID)" identity.
#                  Without one the app runs on this Mac but not on others.
set -euo pipefail
cd "$(dirname "$0")/.."

profile="${1:-release}"
identity="${SIGN_IDENTITY:--}"
flags=(-p ssl-toolkit-desktop --locked)
[[ "$profile" == "release" ]] && flags+=(--release)

programs=()
if [[ -n "${TARGETS:-}" ]]; then
    for target in $TARGETS; do
        cargo build "${flags[@]}" --target "$target"
        programs+=("target/$target/$profile/ssl-toolkit")
    done
else
    cargo build "${flags[@]}"
    programs+=("target/$profile/ssl-toolkit")
fi

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
app="target/bundle/ssl-toolkit.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
lipo -create "${programs[@]}" -output "$app/Contents/MacOS/ssl-toolkit"
cp packaging/macos/AppIcon.icns "$app/Contents/Resources/"
cp crates/ssl-toolkit-desktop/assets/fonts/*-OFL.txt "$app/Contents/Resources/"
sed "s/__VERSION__/$version/g" packaging/macos/Info.plist > "$app/Contents/Info.plist"

# Notarising needs the hardened runtime and a timestamp. The hardened runtime
# is on for local builds too, so that anything it stops is found early.
stamp=(--timestamp)
[[ "$identity" == "-" ]] && stamp=()
codesign --force --options runtime ${stamp[@]+"${stamp[@]}"} --sign "$identity" "$app"
echo "Built $app"
