#pragma once
#include "legacy_routeplan.h"
/* Kernel route operations: exact identity checks before removal, refuse changes
   to existing routes. Darwin only; Linux returns failure. */
int legacy_route_add_checked(void *,const legacy_rp_route *);
int legacy_route_remove_checked(void *,const legacy_rp_route *);
int legacy_route_lookup_ipv4(uint32_t ip,legacy_rp_route *out);
int legacy_route_local_prefixes(legacy_prefix4 *out,size_t cap,size_t *count,int *global_v6);
int legacy_route_socket_bypass(int fd,legacy_rp_route *out);
