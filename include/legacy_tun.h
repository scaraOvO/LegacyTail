#pragma once
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"
int legacy_utun_open(const char *src,const char *dst,char *name,size_t cap);
int legacy_tun_recv(int fd,uint8_t *packet,size_t max);
int legacy_tun_send(int fd,const uint8_t *packet,size_t len);
typedef struct {uint8_t proto,state,initiator;uint16_t src,dst;uint32_t timestamp;uint8_t remote[4];} LegacyFlow;
typedef struct {LegacyFlow entries[64];uint8_t local[4],remote[4];} LegacyFlowTable;
/* Strict one-peer IPv4, outbound-initiated only. */
int legacy_flow_allow(LegacyFlowTable *f,const uint8_t *packet,size_t len,int outbound,uint32_t now);
int legacy_route_host(const char *name,const char *ip,int add);

int legacy_flow_allow_acl(LegacyFlowTable *f,const uint8_t *packet,size_t len,int outbound,uint32_t now,const cJSON *map);

int legacy_tun_recv_any(int fd,uint8_t *packet,size_t max);
int legacy_tun_send_any(int fd,const uint8_t *packet,size_t len);
