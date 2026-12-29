#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${TOOLCHAIN:?set TOOLCHAIN to the directory containing clang, classic ld, ldid}"
: "${SDK:?set SDK to an iPhoneOS SDK supporting armv7}"
APP=${1:-../dist/LegacyTail.app}
mkdir -p "$APP"
"$TOOLCHAIN/clang" -target armv7-apple-ios6.0 -isysroot "$SDK" -B"$TOOLCHAIN" -Os -fno-objc-arc -D_DARWIN_C_SOURCE main.m lt_socket.c -framework UIKit -framework Foundation -o "$APP/LegacyTail"
cp Info.plist Icon.png Icon@2x.png "$APP/"
"$TOOLCHAIN/ldid" -S -Icom.legacytail.app "$APP/LegacyTail"
file "$APP/LegacyTail"
