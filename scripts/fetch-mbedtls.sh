#!/bin/sh
set -eu
BASE="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${1:-$BASE/build}"
mkdir -p "$DEST"
cd "$DEST"
curl -fL --retry 2 https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2 -o mbedtls-3.6.8.tar.bz2
echo 'bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b  mbedtls-3.6.8.tar.bz2' | sha256sum -c -
tar xjf mbedtls-3.6.8.tar.bz2
cp "$BASE/vendor/mbedtls/legacy_tls_config.h" mbedtls-3.6.8/include/
