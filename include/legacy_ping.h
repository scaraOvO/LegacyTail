#pragma once
#include <stdint.h>
#include <stddef.h>
#include "cJSON.h"
/* One selected peer, direct IPv4 endpoints only. Never installs routes. */
int legacy_ping_map(const cJSON *map,const uint8_t *node_priv,const char *target,int derp_only,int tun_mode,int (*set_region)(void*,int),void *ctx);
int legacy_ping_direct(const uint8_t private_key[32],const uint8_t remote_key[32],const char *src,const char *dst,const char *endpoint);

int legacy_ping_via_derp(const uint8_t priv[32],const uint8_t peer[32],const char *src,const char *dst,const char *host,int port,const unsigned char *ca,size_t ca_len);

int ping_via_derp_config(const uint8_t priv[32],const uint8_t peer[32],const char *src,const char *dst,const char *host,const char *dial,const char *cert,const char *pin,int allow_insecure,int port,const unsigned char *ca,size_t ca_len);
