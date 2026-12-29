#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
build(){
    "$TOOLCHAIN/clang" -target armv7-apple-ios6.0 -isysroot "$SDK" -B"$TOOLCHAIN" -D_DARWIN_C_SOURCE -Iinclude -Os -std=c99 "$2" -framework CoreFoundation -o "dist/$1"
    "$TOOLCHAIN/ldid" -S "dist/$1"
}
build legacytail-approval src/approval.c
build legacytaild src/service.c
build legacytailctl src/service_ctl.c
