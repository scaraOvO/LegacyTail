CC ?= cc
CFLAGS ?= -O2 -g
CPPFLAGS += -Ivendor/derp -I$(MBEDTLS)/include -DMBEDTLS_USER_CONFIG_FILE=\"legacy_tls_config.h\" -Iinclude -Ivendor -Ivendor/crypto -Ivendor/wg
SRC = src/disco.c src/acl.c src/route.c src/mesh.c src/flow.c src/derp.c vendor/derp/nacl_box.c vendor/derp/roots.c src/ping.c vendor/wg/wireguard.c vendor/wg/wireguard-filter.c src/main.c src/utun.c vendor/ml_noise.c vendor/ml_h2.c vendor/cJSON.c vendor/crypto/crypto.c vendor/crypto/x25519.c vendor/crypto/blake2s.c vendor/crypto/chacha20.c vendor/crypto/chacha20poly1305.c vendor/crypto/poly1305-donna.c
all: legacytail
legacytail: $(SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -std=c99 -D_DEFAULT_SOURCE $(SRC) $(TLSLIBS) -lm -o $@
clean:
	rm -f legacytail
.PHONY: all clean
