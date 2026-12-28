#pragma once
#include <stdint.h>
#define LWIP_IPV4 1
#define LWIP_IPV6 0
typedef struct { uint32_t addr; } ip_addr_t;
#define IP_IS_V4(a) (1)
#define ip_2_ip4(a) (a)
#define ip4_addr_get_u32(a) ((a)->addr)
#include <arpa/inet.h>
#define PP_NTOHL(v) ntohl(v)
