#pragma once
#include "cJSON.h"
#include <netinet/in.h>
#include <stdint.h>
#include <stddef.h>
#define LEGACY_ENDPOINTS 8
typedef struct {
    struct sockaddr_in addr[LEGACY_ENDPOINTS];
    unsigned count;
} LegacyEndpoints;
int legacy_endpoint_valid(const struct sockaddr_in *a);
int legacy_endpoint_equal(const struct sockaddr_in *a,const struct sockaddr_in *b);
int legacy_endpoint_add(LegacyEndpoints *e,const struct sockaddr_in *a);
int legacy_endpoint_parse(const char *s,struct sockaddr_in *a);
int legacy_endpoint_wire(const uint8_t data[18],struct sockaddr_in *a);
void legacy_endpoint_encode(uint8_t data[18],const struct sockaddr_in *a);
int legacy_stun_response(const uint8_t *b,size_t n,const uint8_t tx[12],struct sockaddr_in *out);
int legacy_direct_open(void);
typedef struct {
    struct sockaddr_in server[3];
    uint8_t tx[3][12],pending[3];unsigned count;
} LegacyDiscovery;
void legacy_direct_discover(int fd,const cJSON *map,LegacyEndpoints *out,LegacyDiscovery *state);
void legacy_discovery_start(int fd,LegacyEndpoints *out,LegacyDiscovery *state);
int legacy_discovery_receive(LegacyEndpoints *out,LegacyDiscovery *state,const struct sockaddr_in *from,const uint8_t *packet,size_t n);
