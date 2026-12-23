#!/usr/bin/env bash
# Puts ssl-toolkit.app into a disk image, and notarises both when it can.
#
#   ./scripts/package-macos.sh OUTPUT.dmg
#
# Run bundle-macos.sh first.
#
# Environment:
#   SIGN_IDENTITY       Signs the disk image. The app must be signed with it.
#   APPLE_API_KEY_PATH  App Store Connect API key (.p8) file,
#   APPLE_API_KEY       its key ID, and
#   APPLE_API_ISSUER    its issuer ID. All three are needed to notarise.
set -euo pipefail
cd "$(dirname "$0")/.."

app="target/bundle/ssl-toolkit.app"
dmg="${1:?usage: package-macos.sh OUTPUT.dmg}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

can_notarise=false
if [[ -n "${APPLE_API_KEY_PATH:-}" && -n "${APPLE_API_KEY:-}" && -n "${APPLE_API_ISSUER:-}" ]]; then
    can_notarise=true
fi

# The app gets its own ticket, so it still opens offline once it is out of
# the disk image.
if $can_notarise; then
    ditto -c -k --keepParent "$app" "$work/app.zip"
    ./scripts/notarise.sh "$work/app.zip"
    xcrun stapler staple "$app"
fi

mkdir "$work/image"
ditto "$app" "$work/image/ssl-toolkit.app"
ln -s /Applications "$work/image/Applications"
hdiutil create -volname ssl-toolkit -srcfolder "$work/image" -fs HFS+ -format UDZO -ov "$dmg" >/dev/null

if [[ -n "${SIGN_IDENTITY:-}" ]]; then
    codesign --force --timestamp --sign "$SIGN_IDENTITY" "$dmg"
fi
if $can_notarise; then
    ./scripts/notarise.sh "$dmg"
    xcrun stapler staple "$dmg"
fi
echo "Packaged $dmg"
