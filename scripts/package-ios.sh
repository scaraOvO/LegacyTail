#!/bin/sh
# Package the already built native executable. Never bundle identity files.
set -eu
cd "$(dirname "$0")/.."
version="${1:?usage: $0 VERSION}"
case "$version" in *[!0-9.]*|.*|*..*|*.) echo "Invalid version" >&2; exit 1;; esac
test -f dist/legacytail-armv7
file dist/legacytail-armv7 | grep -q 'Mach-O armv7 executable'
stage=$(mktemp -d)
chmod 755 "$stage"
trap 'rm -rf "$stage"' EXIT HUP INT TERM
mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/share/doc/com.legacytail.probe"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: com.legacytail.probe
Name: LegacyTail (experimental)
Version: $version
Architecture: iphoneos-arm
Description: Tailscale-compatible native iOS 6 client
Maintainer: LegacyTail experimental
Section: Networking
Priority: optional
CONTROL
install -m 755 dist/legacytail-armv7 "$stage/usr/bin/legacytail"
# Fixed root controller and local CLI (no network start on a fresh install).
install -m 755 dist/legacytaild "$stage/usr/bin/legacytaild"
install -m 700 dist/legacytail-approval "$stage/usr/bin/legacytail-approval"
install -m 755 dist/legacytailctl "$stage/usr/bin/legacytailctl"
install -d -m 755 "$stage/Library/LegacyTail"
mkdir -p "$stage/Library/LaunchDaemons"
install -m 644 packaging/Library/LaunchDaemons/com.legacytail.service.plist "$stage/Library/LaunchDaemons/"
install -m 755 packaging/postinst.service "$stage/DEBIAN/postinst"
install -m 755 packaging/prerm.service "$stage/DEBIAN/prerm"
for f in vendor/LICENSE*; do install -m 644 "$f" "$stage/usr/share/doc/com.legacytail.probe/"; done
install -m 644 vendor/mbedtls/LICENSE "$stage/usr/share/doc/com.legacytail.probe/LICENSE-MbedTLS"
install -m 644 NOTICE.md "$stage/usr/share/doc/com.legacytail.probe/NOTICE.md"
deb="dist/LegacyTail_${version}_iphoneos-arm.deb"
dpkg-deb --root-owner-group -Zgzip --build "$stage" "$deb"
(cd dist && sha256sum "$(basename "$deb")" > "SHA256SUMS-${version}.txt")
dpkg-deb --info "$deb"
