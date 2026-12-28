#!/bin/sh
# Run the full host protocol/packet-policy regression suite.
set -eu
cd "$(dirname "$0")/.."
: "${MBEDTLS:?set MBEDTLS to a native-built Mbed TLS 3.6.8 source directory}"
CC="${CC:-cc}"
NATIVE_LIBDIR="${NATIVE_LIBDIR:-$MBEDTLS/library}"
TLSLIBS="$NATIVE_LIBDIR/libmbedtls.a $NATIVE_LIBDIR/libmbedx509.a $NATIVE_LIBDIR/libmbedcrypto.a"
export CC
make clean all MBEDTLS="$MBEDTLS" TLSLIBS="$TLSLIBS" CFLAGS="-O2 -Wno-stringop-overread"
# These flags deliberately match the tested build configuration.
# shellcheck disable=SC2086
compile(){
    "$CC" -O2 -Wno-stringop-overread -std=c99 -D_DEFAULT_SOURCE \
      -Iinclude -Ivendor -Ivendor/crypto -Ivendor/wg -Ivendor/derp \
      -I"$MBEDTLS/include" '-DMBEDTLS_USER_CONFIG_FILE="legacy_tls_config.h"' "$@" $TLSLIBS -lm
}
CRYPTO="vendor/crypto/crypto.c vendor/crypto/x25519.c vendor/crypto/blake2s.c vendor/crypto/chacha20.c vendor/crypto/chacha20poly1305.c vendor/crypto/poly1305-donna.c"
WGC="vendor/wg/wireguard.c vendor/wg/wireguard-filter.c"
DERP="src/derp.c vendor/derp/nacl_box.c vendor/derp/roots.c"
FLOW="src/flow.c src/acl.c"
# shellcheck disable=SC2086
compile tests/ping_driver.c src/ping.c src/utun.c $FLOW $DERP $WGC $CRYPTO vendor/cJSON.c -o ping-driver
compile tests/derp_driver.c src/ping.c src/utun.c $FLOW $DERP $WGC $CRYPTO vendor/cJSON.c -o derp-driver
compile tests/disco_driver.c src/disco.c vendor/derp/nacl_box.c $CRYPTO -o disco-driver
compile tests/test_flow.c $FLOW vendor/cJSON.c -o flow-driver
compile tests/test_inbound.c $FLOW vendor/cJSON.c -o inbound-driver
compile tests/test_mesh_keys.c $WGC $CRYPTO -o mesh-keys-test
compile tests/test_control_delta.c src/ping.c src/utun.c src/route.c src/mesh.c src/disco.c src/direct.c src/ipv6.c src/ipv6_darwin.c src/dns.c src/routeplan.c src/route_darwin.c src/route_runtime.c $FLOW $DERP $WGC $CRYPTO vendor/cJSON.c vendor/ml_noise.c vendor/ml_h2.c -o delta-driver
python3 tests/test_control.py
python3 tests/test_ping.py
python3 tests/test_derp.py
python3 tests/test_disco.py
./flow-driver
./inbound-driver
./mesh-keys-test
./delta-driver

compile tests/test_ipv6.c src/ipv6.c src/ipv6_darwin.c vendor/cJSON.c -o ipv6-test
compile tests/test_dns.c src/dns.c vendor/cJSON.c -o dns-test
compile tests/test_routeplan.c src/routeplan.c src/route_darwin.c vendor/cJSON.c -o routeplan-test
./ipv6-test
./dns-test
./routeplan-test
./tests/run_direct.sh
"$CC" -Wall -Wextra -Werror -std=c99 -Iinclude tests/test_service_unit.c -o service-unit-test
./service-unit-test
python3 tests/test_service_process.py
if [ "${SKIP_UNIX_SOCKET_TEST:-0}" = 1 ]; then
    echo "SKIPPED: Unix-domain control socket integration (explicit sandbox option)"
else
    python3 tests/test_service.py
fi
