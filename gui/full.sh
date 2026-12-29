#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
base=${1:?provide original 0.6.0 deb}
echo "228489a17ef6e512c9b861921cd44c1dabf77c8f7a81108d8f2360ae08a063a6  $base" | sha256sum -c -
gui/package.sh
gui/build-service.sh
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
dpkg-deb -R "$base" "$stage"
dpkg-deb -x dist/LegacyTail-GUI-0.6.6-alpha.deb "$stage"
install -d -m 755 "$stage/Library/LegacyTail"
install -m 755 dist/legacytail-armv7 "$stage/usr/bin/legacytail"
install -m 755 dist/legacytailctl "$stage/usr/bin/"
install -m 755 dist/legacytaild "$stage/usr/bin/"
install -m 700 dist/legacytail-approval "$stage/usr/bin/"
sed -i 's/^Version:.*/Version: 0.6.6~alpha1/;s/^Name:.*/Name: LegacyTail/;' "$stage/DEBIAN/control"
cat >> "$stage/DEBIAN/control" <<CONTROL
Conflicts: com.legacytail.app
Replaces: com.legacytail.app
Depends: firmware (>= 6.0)
CONTROL
install -m 755 packaging/postinst.service "$stage/DEBIAN/postinst"
cat >> "$stage/DEBIAN/postinst" <<'SCRIPT'
if [ -x /usr/bin/uicache ] && [ -x /usr/bin/su ]; then
    /usr/bin/su mobile -c /usr/bin/uicache || :
fi
SCRIPT
chmod 755 "$stage"
dpkg-deb --root-owner-group -Zgzip -b "$stage" dist/LegacyTail-Full-0.6.6-alpha.deb
