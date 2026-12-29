#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${TOOLCHAIN:?set TOOLCHAIN to the directory containing clang, classic ld, ldid}"
: "${SDK:?set SDK to an iPhoneOS SDK supporting armv7 (e.g. 6.1 or patched 9.3)}"
: "${MBEDTLS:?set MBEDTLS to cross-built Mbed TLS 3.6.8 directory}"
mkdir -p dist
"$TOOLCHAIN/clang" -target armv7-apple-ios6.0 -isysroot "$SDK" -B"$TOOLCHAIN" \
    -D_DARWIN_C_SOURCE -Iinclude -Ivendor -Ivendor/crypto -Ivendor/wg -Ivendor/derp -I"$MBEDTLS/include" '-DMBEDTLS_USER_CONFIG_FILE="legacy_tls_config.h"' -Os -std=c99 \
    src/ipv6.c src/ipv6_darwin.c src/dns.c src/routeplan.c src/route_darwin.c src/route_runtime.c src/derp.c vendor/derp/nacl_box.c vendor/derp/roots.c src/main.c src/utun.c src/flow.c src/acl.c src/route.c src/mesh.c src/disco.c src/direct.c src/ping.c vendor/wg/wireguard.c vendor/wg/wireguard-filter.c vendor/ml_noise.c vendor/ml_h2.c vendor/cJSON.c \
    vendor/crypto/crypto.c vendor/crypto/x25519.c vendor/crypto/blake2s.c \
    vendor/crypto/chacha20.c vendor/crypto/chacha20poly1305.c vendor/crypto/poly1305-donna.c \
    "$MBEDTLS/library/libmbedtls.a" "$MBEDTLS/library/libmbedx509.a" "$MBEDTLS/library/libmbedcrypto.a" -framework CoreFoundation -lm -o dist/legacytail-armv7
"$TOOLCHAIN/ldid" -S dist/legacytail-armv7
file dist/legacytail-armv7
"$TOOLCHAIN/clang" -target armv7-apple-ios6.0 -isysroot "$SDK" -B"$TOOLCHAIN" -D_DARWIN_C_SOURCE -Iinclude -Os -std=c99 src/approval.c -framework CoreFoundation -o dist/legacytail-approval
"$TOOLCHAIN/ldid" -S dist/legacytail-approval
for tool in legacytaild legacytailctl; do
    src=src/service.c
    [ "$tool" = legacytaild ] || src=src/service_ctl.c
    "$TOOLCHAIN/clang" -target armv7-apple-ios6.0 -isysroot "$SDK" -B"$TOOLCHAIN" \
        -D_DARWIN_C_SOURCE -Iinclude -Os -std=c99 "$src" -o "dist/$tool"
    "$TOOLCHAIN/ldid" -S "dist/$tool"
    file "dist/$tool"
done
