#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT HUP INT TERM
${CC:-cc} -std=c99 -O2 -D_DEFAULT_SOURCE -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -Iinclude -Ivendor -Ivendor/crypto -Ivendor/wg -Ivendor/derp \
    tests/test_peer_ui.c src/direct.c src/disco.c src/flow.c src/acl.c src/ipv6.c src/routeplan.c \
    vendor/derp/nacl_box.c vendor/wg/wireguard.c vendor/wg/wireguard-filter.c vendor/cJSON.c \
    vendor/crypto/crypto.c vendor/crypto/x25519.c vendor/crypto/blake2s.c vendor/crypto/chacha20.c \
    vendor/crypto/chacha20poly1305.c vendor/crypto/poly1305-donna.c -lm -o "$out/test-direct"
"$out/test-direct"
