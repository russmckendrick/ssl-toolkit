#!/usr/bin/env bash
# Packs a built ssl-toolkit as a .deb and a .tar.gz.
#
#   ./scripts/package-linux.sh PROGRAM NAME
#
# Writes NAME.deb and NAME.tar.gz. Needs dpkg-dev.
set -euo pipefail
cd "$(dirname "$0")/.."

program="${1:?usage: package-linux.sh PROGRAM NAME}"
name="${2:?usage: package-linux.sh PROGRAM NAME}"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
id=dev.ssl-toolkit.desktop
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

root="$work/ssl-toolkit"
install -Dm755 "$program" "$root/usr/bin/ssl-toolkit"
install -Dm644 "packaging/linux/$id.desktop" "$root/usr/share/applications/$id.desktop"
install -Dm644 packaging/linux/icon.png "$root/usr/share/icons/hicolor/512x512/apps/$id.png"
install -Dm644 assets/brand/icon.svg "$root/usr/share/icons/hicolor/scalable/apps/$id.svg"
install -Dm644 LICENSE "$root/usr/share/doc/ssl-toolkit/copyright"
install -Dm644 -t "$root/usr/share/doc/ssl-toolkit" crates/ssl-toolkit-desktop/assets/fonts/*-OFL.txt

# The archive has the same folders, to copy into ~/.local or /usr/local.
tar -czf "$name.tar.gz" -C "$root/usr" .

# Ask which packages the libraries it links to come from.
mkdir -p "$work/debian"
touch "$work/debian/control"
needs="$(cd "$work" && dpkg-shlibdeps -O ssl-toolkit/usr/bin/ssl-toolkit | sed -n 's/^shlibs:Depends=//p')"
mkdir "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<CONTROL
Package: ssl-toolkit
Version: $version
Architecture: $(dpkg --print-architecture)
Maintainer: Russ McKendrick <russmckendrick@users.noreply.github.com>
Section: net
Priority: optional
Homepage: https://ssl-toolkit.dev
Depends: $needs, libvulkan1
Recommends: mesa-vulkan-drivers
Description: Check, watch and fix TLS from your desktop
 Grades a server, shows what to change, and says which clients would be
 locked out. Watches when certificates run out.
CONTROL
dpkg-deb --build --root-owner-group "$root" "$name.deb"
