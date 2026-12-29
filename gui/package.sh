#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
out="$PWD/dist/LegacyTail-GUI-0.6.2-alpha"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/Payload" "$stage/pkg/Applications" "$stage/pkg/DEBIAN"
chmod 755 "$stage/pkg" "$stage/pkg/DEBIAN"
gui/build.sh "$stage/Payload/LegacyTail.app"
cd "$stage"
cp -R Payload/LegacyTail.app pkg/Applications/
zip -q -X -r client.ipa Payload
mv client.ipa "$out.ipa"
cat > pkg/DEBIAN/control <<CONTROL
Package: com.legacytail.app
Name: LegacyTail GUI
Version: 0.6.2~alpha1
Architecture: iphoneos-arm
Maintainer: LegacyTail experimental
Section: Networking
Depends: com.legacytail.probe (>= 0.6.2~alpha1), firmware (>= 6.0)
Description: UIKit controller for LegacyTail on jailbroken iOS 6
CONTROL
dpkg-deb -Zgzip --root-owner-group -b pkg "$out.deb"
