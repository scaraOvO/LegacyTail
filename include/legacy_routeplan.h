#pragma once
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

/* Addresses are numeric host order, not network order. Caller supplies a full,
 * authenticated, current map and complete underlay snapshot; this is not ACL. */
#define LEGACY_RP_MAX 256
typedef struct { uint32_t ip; uint8_t bits; } legacy_prefix4;
enum legacy_rp_kind { LEGACY_RP_BYPASS, LEGACY_RP_PEER, LEGACY_RP_SUBNET, LEGACY_RP_EXIT };
typedef struct {
    legacy_prefix4 prefix;
    enum legacy_rp_kind kind;
    char peer_key[73]; /* nodekey: + 64 hex + NUL */
    uint16_t ifindex;
    uint32_t gateway; /* zero = directly connected */
} legacy_rp_route;
typedef struct {
    int accept_routes;
    const char *exit_node; /* exact tailnet IPv4, NULL = none */
    uint16_t tunnel_ifindex;
    const legacy_prefix4 *local;
    size_t nlocal;
    const legacy_rp_route *bypass; /* pre-resolved underlay /32s, not arbitrary user IPs */
    size_t nbypass;
    int underlay_complete; /* caller attests ALL active/control/DERP endpoints protected */
} legacy_rp_options;
typedef struct { size_t n; legacy_rp_route routes[LEGACY_RP_MAX]; } legacy_routeplan;
int legacy_prefix4_parse(const char *, legacy_prefix4 *);
int legacy_prefix4_contains(legacy_prefix4, uint32_t);
int legacy_routeplan_build(const cJSON *, const legacy_rp_options *, legacy_routeplan *);
const legacy_rp_route *legacy_routeplan_lookup(const legacy_routeplan *, uint32_t);
typedef struct {
    /* add returns 0 only on newly installed route, -1 otherwise (including EEXIST).
     * remove_owned must verify exact route identity before conditional removal;
     * never delete mismatches or existing routes. Both operations serialized. */
    int (*add)(void *, const legacy_rp_route *);
    int (*remove_owned)(void *, const legacy_rp_route *);
    void *ctx;
} legacy_rp_ops;
typedef struct { legacy_routeplan installed; } legacy_rp_txn;
/* 0 success, -1 failure fully rolled back, -2 failure with residual ownership.
 * Keep transaction on -2 and retry cleanup; don't discard journal. */
int legacy_routeplan_install(const legacy_routeplan *, const legacy_rp_ops *, legacy_rp_txn *);
int legacy_routeplan_cleanup(const legacy_rp_ops *, legacy_rp_txn *);
