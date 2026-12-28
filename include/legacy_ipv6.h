#pragma once
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

typedef struct {
    uint8_t proto, state, initiator;
    uint16_t src, dst;
    uint32_t timestamp;
} LegacyIPv6Flow;
typedef struct {
    LegacyIPv6Flow entries[64];
    uint8_t local[16], remote[16];
} LegacyIPv6FlowTable;

/* Strict IPv6 packets (MTU 1280), with no extension headers/fragments.
 * Returns the unpadded IP length or zero. allow_padding is for decrypted WG
 * payloads only; the caller must pass the returned length to flow_allow. */
size_t legacy_ipv6_packet_length(const uint8_t *p,size_t n,int allow_padding);
int legacy_ipv6_match_ip(const char *spec,const uint8_t address[16],const cJSON *bits);
int legacy_ipv6_acl_allow(const cJSON *map,const uint8_t source[16],const uint8_t destination[16],uint8_t proto,uint16_t port);
int legacy_ipv6_flow_allow(LegacyIPv6FlowTable *f,const uint8_t *p,size_t n,int out,uint32_t now,const cJSON *map);
/* Strict node addresses: neither unspecified, mapped, multicast nor link-local. */
int legacy_ipv6_node_addr(const char *str,uint8_t addr[16]);
/* Darwin utun framing: family is a 32-bit network-order AF_INET6=30.
 * These functions do not read/write an fd, so one dispatcher can handle both families. */
int legacy_ipv6_utun_decode(const uint8_t *frame,size_t n,uint8_t *packet,size_t cap);
int legacy_ipv6_utun_encode(const uint8_t *packet,size_t n,uint8_t *frame,size_t cap);
/* Add one /128 local point-to-point address to an existing utun. Additional
 * peers use the route helper; remove only routes successfully created by us. */
int legacy_ipv6_utun_config(const char *name,const char *local,const char *peer);
int legacy_ipv6_route_host(const char *name,const char *ip,int add);
