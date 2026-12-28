#pragma once
#include "legacy_routeplan.h"
/* Darwin little-endian routing socket ABI v5, independent of SDK headers.
 * Caller uses kernel reply sequence checks and verifies identity before deletion.
 * This encoder never sends anything. Returns length or 0 on invalid route. */
#define LEGACY_DARWIN_RTM_ADD 1
#define LEGACY_DARWIN_RTM_DELETE 2
#define LEGACY_DARWIN_RTM_GET 4
size_t legacy_darwin_route_encode(uint8_t *out,size_t cap,int action,const legacy_rp_route *r,int32_t pid,int32_t seq);
/* Low-level exchange; returns 0 for a validated kernel response, negative on
 * I/O/format failure, positive for kernel errno. Never called by planner/tests.
 * reply may be used to verify route identity before any attempted removal.
 * For mutations, negative result is ambiguous: do not assume route absent. */
int legacy_darwin_route_exchange(const uint8_t *request,size_t request_len,uint8_t *reply,size_t reply_cap,size_t *reply_len);
