# IPv6 data-plane module

This module is independent of mesh transport. It supports IPv6 peer addresses,
strict direct TCP/UDP/ICMPv6 echo packets, resolved IPv6 ACLs and per-peer flow
state. Both DERP and direct UDP can carry the same authenticated IP packet via
WireGuard. It rejects extension chains, fragments, jumbograms, ICMPv6 errors and
neighbor discovery. It does not implement subnet routing, DNS, exit nodes or
IPv6 UDP *transport* endpoints.

The following integration is present in v0.6.0 alpha, enabled with `--ipv6`; the physical iOS 6 kernel operations remain unverified.

Integration checklist:
1. Read local and remote IPv6 /128 addresses from the authenticated map. Reject
   invalid node addresses using legacy_ipv6_node_addr; check duplicates. Keep a
   LegacyIPv6FlowTable per peer, set local/remote and clear the table whenever the
   peer identity/address or ACL policy changes. Do not forward IPv6 packets
   between peers.
2. Open the existing IPv4 utun as before. For the first IPv6 peer, call
   legacy_ipv6_utun_config(ifname, local6, remote6) to configure a /128 address
   and point-to-point destination. For subsequent IPv6 peers call
   legacy_ipv6_route_host(ifname, remote6, 1). Check results; do not mark IPv6
   enabled if configuration fails. Delete only successfully installed routes
   (same interface/address) at shutdown. Existing /128 routes are not replaced.
3. A single read of utun provides a 4-byte network-order family header:
   AF_INET=2, AF_INET6=30 on Darwin. Dispatch by family, not by two separate reads.
   IPv6 helper legacy_ipv6_utun_decode validates the frame and copies its IP data;
   legacy_ipv6_utun_encode adds the family header for outgoing utun writes.
4. Before WireGuard encryption on outbound traffic, select peer by exact IPv6
   destination, then call legacy_ipv6_flow_allow with out=1. After authenticated
   WG decryption, calculate legacy_ipv6_packet_length(p,n,1) for zero padding,
   reject on zero, trim to that length, then call legacy_ipv6_flow_allow with
   out=0 and the current resolved ACL map. Only inject admitted packets.
   Both crypto and routing require the same authenticated peer identity.
5. Include src/ipv6.c and src/ipv6_darwin.c in host and armv7 build source lists.
   Check the upstream filter's IPv6/ICMP behavior against actual target ACLs.
   Current IPv6 flow tracking mirrors IPv4 behavior (ICMP echo ignores port
   when an IP grant exists); no generic ICMPv6, extension headers or fragments.
   Transport checksums are validated by the receiving IP stack, not this filter.

Test:
    cc -std=c99 -Wall -Wextra -Iinclude -Ivendor tests/test_ipv6.c src/ipv6.c src/ipv6_darwin.c vendor/cJSON.c -lm -o /tmp/test_ipv6 && /tmp/test_ipv6

The Darwin ABI declaration is derived from XNU 2050.18.24
bsd/netinet6/in6_var.h (armv7 size 120, ioctl 0x8078691a), and the
route message from bsd/net/route.h; armv7 compile-time assertions cover the
alias ioctl. The kernel helper compiles for armv7 iOS 6.0 against iPhoneOS9.3 SDK,
but actual iOS 6 utun IPv6 address installation, routing and application traffic
have not been tested on physical hardware. No runtime claim is made.
