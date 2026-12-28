# Build and test

## iOS 6 ARMv7

A compatible pre-Xcode-27 classic ld64 toolchain is required. Build tested with LLVM 11.1.0 / ld64-609 (L1ghtmann toolchain) and the patched Theos iPhoneOS9.3 SDK, armv7 target minimum iOS 6.0. Use a legitimately obtained SDK; SDK and toolchain not redistributed.

On a Linux host:
```sh
./scripts/fetch-mbedtls.sh
export TOOLCHAIN=/path/to/iphone/bin
export SDK=/path/to/iPhoneOS.sdk
export MBEDTLS="$PWD/build/mbedtls-3.6.8"
make -C "$MBEDTLS/library" -j4 CC="$TOOLCHAIN/clang" AR="$TOOLCHAIN/llvm-ar" \
  CFLAGS="-target armv7-apple-ios6.0 -isysroot $SDK -D_DARWIN_C_SOURCE -Os -DMBEDTLS_USER_CONFIG_FILE=\\\"legacy_tls_config.h\\\""
./build-ios.sh
```
The particular patched 9.3 SDK used lacked liblaunch.tbd and certain standard libc symbols in stub exports; fix/ios93-liblaunch branch and local declaration fixes for memcpy/memmove/memset/memcmp/strcmp/strncmp/strchr/memchr/memccpy were used for cross-linking; the executable imports libSystem and CoreFoundation. No runtime library was added.

## Linux tests
Using a separate native-built Mbed TLS tree, build with:
```sh
make MBEDTLS=/path/to/mbedtls TLSLIBS="/path/to/mbedtls/library/libmbedtls.a /path/to/mbedtls/library/libmbedx509.a /path/to/mbedtls/library/libmbedcrypto.a"
python3 tests/test_control.py
```
Additional tests exercise flow filtering, WireGuard rekey, DERP, and DISCO; see source in tests/. Python cryptography, OpenSSL and libsodium are test dependencies only.

To run the entire regression suite after compiling Mbed TLS natively:

```sh
MBEDTLS=/path/to/native/mbedtls ./scripts/test-host.sh
```

After cross-building the iOS executable, create a signed-binary Debian package with:
```sh
./scripts/package-ios.sh 0.6.0
```
The package script stages only application executables and license notices; it never copies private identities.
### Direct UDP host integration

Run `./tests/run_direct.sh` on Linux. The test runs the same mesh DISCO and
WireGuard packet handlers used by `legacytail up` with two independent nodes
and real local UDP sockets. Test-only loopback permission is isolated to its
mesh translation unit; production endpoint validation still rejects loopback,
Tailnet addresses, multicast and link-local addresses. It also checks a
malformed STUN response, unchallenged PONG rejection, encrypted system IPv4
ACL allow/deny and DERP fallback after path expiry. The DERP transport is a
capture stub in this test; it does not require a Tailnet account.

Direct IPv4 is experimental: one shared UDP socket advertises local interfaces
and up to three coordinator-provided STUN servers' mapped addresses, refreshes
every 30 seconds, uses encrypted DISCO PING/PONG and DERP CallMeMaybe, and
requires a matching unexpired challenge from the exact candidate source before
selecting it. The normal authenticated WireGuard and ACL checks remain in place.
A failed/expired direct path falls back to DERP; WireGuard retries stay bounded.
Direct UDP itself does not install default routes or DNS settings. IPv6 underlay, UPnP/PCP/NAT-PMP,
symmetric NAT traversal and live public-server interoperability are not proven
by this host test. An iOS ARMv7 cross-build is not a physical-device test.

### Alpha integration validation

The host suite covers IPv6 validation/flows, DNS wire/local resolver, route
planner/rollback, actual local UDP WireGuard/DISCO, and service unit/process
supervision. The full controller Unix-domain socket integration requires a
host where AF_UNIX bind is permitted. Set `SKIP_UNIX_SOCKET_TEST=1` only when
the sandbox rejects it (the test is explicitly marked skipped).
The cross-build targets iOS 6.0 ARMv7 for the main CLI and service helpers.
The Darwin-only route, scoped DNS, launchd and utun operations still need
physical-device validation. No IPA is generated.
