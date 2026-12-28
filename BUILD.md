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
The particular patched 9.3 SDK used lacked liblaunch.tbd and certain standard libc symbols in stub exports; fix/ios93-liblaunch branch and local declaration fixes for memcpy/memmove/memset/memcmp/strcmp/strncmp/strchr/memchr/memccpy were used for cross-linking; the executable imports only libSystem. No runtime library was added.

## Linux tests
Using a separate native-built Mbed TLS tree, build with:
```sh
make MBEDTLS=/path/to/mbedtls TLSLIBS="/path/to/mbedtls/library/libmbedtls.a /path/to/mbedtls/library/libmbedx509.a /path/to/mbedtls/library/libmbedcrypto.a"
python3 tests/test_control.py
```
Additional tests exercise flow filtering, WireGuard rekey, DERP, and DISCO; see source in tests/. Python cryptography, OpenSSL and libsodium are test dependencies only.
