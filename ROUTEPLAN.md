# Experimental IPv4 route planner and mesh integration
This host-testable preflight/transaction module is wired into explicitly opted-in foreground CLI modes in v0.6.0 alpha. Darwin runtime behavior is unverified.
It makes no OS route changes by itself. The Darwin encoder uses the routing
socket ABI from [XNU 2050.18.24 route.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-2050.18.24/bsd/net/route.h).
Host tests never open a route socket.

## CLI (alpha)
* No options: only peer IPv4 host routes, never advertise or install a default.
* `--accept-routes`: explicitly accept only IPv4 prefixes in a peer's
  authenticated `PrimaryRoutes` **and** its `AllowedIPs`. See [tailcfg.Node](https://github.com/tailscale/tailscale/blob/main/tailcfg/tailcfg.go).
  A backup router's advertised AllowedIPs alone does not select it.
* `LEGACYTAIL_EXPERIMENTAL_EXIT=1` with `--exit-node 100.x.y.z`: explicitly select the peer by its exact assigned
  IPv4 address. It must have 0.0.0.0/0 in AllowedIPs. Do not conflate
  subnet acceptance with exit selection. Never fall back to a different exit.
  Create split default routes 0/1 and 128/1, never replace the physical default.

Supply a complete, authenticated *merged* map, excluding expired keys and
verifying freshness/expiry in the control layer. Node keys identify routes;
they do not replace per-packet ACL checks. An absent/null AllowedIPs means self
addresses (capability 112+; caller must negotiate this behavior). Older
control planes without PrimaryRoutes cannot provide accepted subnet routes.
The planner fails closed on invalid, duplicate conflicting, overlapping local
or CGNAT subnet prefixes. Distinct nested remote subnet prefixes can coexist
and longest-prefix lookup selects the destination. Unknown CGNAT IPs never
select an exit. IPv6 routing, local exceptions, route failover, automatic
LAN-overlap overrides, DNS, and exit node advertising are not implemented.

Before enabling exit route planning, resolve **every** active control-plane,
DERP, and direct UDP underlay destination to concrete host routes, with physical
interface and gateway captured before touching utun. Include local network
prefixes in options; exit split-defaults rely on retaining more-specific
local routes (kernel table). Planner lookup is a tunnel selector, not a
replacement for kernel routing. The caller must maintain and verify that local
routes remain more specific. Bypass options are IPv4 /32 only and installed
before any split defaults. Changes in endpoints, interfaces or DHCP must force
teardown and a newly verified snapshot; don't silently resolve via the tunnel.
A complete snapshot must be attested by the caller; the planner cannot know
future destinations. Policy must deny accidental leakage of unknown/tailnet-local
destinations through exit nodes, and IPv6 may require explicit no-leak policy
before enabling a user-visible exit feature.

The transaction journal contains only routes added successfully by this
process. It rolls back in reverse order; cleanup stops on any failure so
underlay bypass dependencies remain installed. Existing routes are never
claimed or removed. An adapter must handle timeout/ambiguous writes with a
fresh kernel lookup (do not report success without proof), and must verify
prefix/mask/gateway/interface ownership before conditional removal. XNU
RTM_GET followed by RTM_DELETE is not an atomic compare-and-delete; a future
adapter must address concurrent external modifications or fail closed and
leave uncertain routes for manual cleanup. The Darwin adapter in src/route_runtime.c checks route identity; concurrent kernel changes and cleanup uncertainty are still limitations.

## Runtime integration and limitations
The mesh installs extra routes only after peer routes and relay preflight.
It normalizes installed peers into a snapshot, selects the same authenticated
peer key for outbound destination and inbound source, and tracks flows per
remote address. Unsolicited exit traffic is denied. Subnet/exit modes use
DERP-only transport, preconnect relay regions, capture coordinator/relay
bypasses and refuse reopening sockets until teardown. Exit mode rejects
detected physical global IPv6, checks bypass identity and periodically
rechecks interface prefixes. It is not a kill switch: DNS, existing local
routes and network changes can bypass it. No physical iOS test has validated
kernel route behavior, cleanup, actual exit traffic, or DHCP transitions.
Use only a controlled test network with an independent recovery path.

## Host tests
```sh
cc -std=c99 -Wall -Wextra -Werror -Iinclude -Ivendor \
  src/routeplan.c src/route_darwin.c vendor/cJSON.c tests/test_routeplan.c \
  -lm -o /tmp/test-routeplan
/tmp/test-routeplan
```
