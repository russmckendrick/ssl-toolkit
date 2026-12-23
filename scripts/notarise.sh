#!/usr/bin/env bash
# Sends a .zip or .dmg to Apple and waits. Fails unless Apple accepts it.
#
#   ./scripts/notarise.sh FILE
#
# Needs APPLE_API_KEY_PATH, APPLE_API_KEY and APPLE_API_ISSUER.
set -euo pipefail

key=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER")
answer="$(xcrun notarytool submit "$1" "${key[@]}" --wait --output-format json)"
echo "$answer"
if [[ "$(plutil -extract status raw -o - - <<< "$answer")" != "Accepted" ]]; then
    xcrun notarytool log "$(plutil -extract id raw -o - - <<< "$answer")" "${key[@]}" >&2
    exit 1
fi
