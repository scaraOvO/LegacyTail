# MagicDNS integration (experimental, local-only)

This independently developed module reads only the already authenticated
coordinator map. It does not perform authentication itself; do not pass arbitrary
JSON or maps which failed Tailnet Lock verification.

- Requires `DNSConfig.Proxied: true`; uses suffix of `Node.Name`, confirmed by
  `DNSConfig.Domains` or an empty/null local resolver entry in `DNSConfig.Routes`.
  Does not use the MapResponse.Domain login identifier or assume a suffix.
- Node and peer host /32 Tailnet IPv4 and /128 Tailscale IPv6 only; skips expired
  peers and out-of-domain names. DNSConfig.ExtraRecords only supports explicit
  A/AAAA or omitted type records in this namespace. Authenticated address
  records do not bypass the mesh packet filter; address publication need not
  imply an active route (particularly IPv6 on IPv4-only builds).
- One question per UDP request; uncompressed DNS question, IN class, A, AAAA,
  PTR (for known actual node addresses). NXDOMAIN for unknown tailnet names,
  NODATA for unsupported record types, REFUSED for other domains. No forwarding,
  global DNS resolver, subnet route, or public DNS change; no TCP or DNSSEC.
  PTR can be queried explicitly at loopback, but no reverse-DNS global suffix
  is registered with the OS. TTL zero avoids persistent map-derived records.
- Explicit loopback fallback uses an available ephemeral UDP port, listening
  exclusively on 127.0.0.1. The DNS server prints the port at startup.
- Darwin experimental system mode creates a **temporary**, uniquely named
  DNS-only state service `State:/Network/Service/LegacyTail-MagicDNS-<pid>-<port>/DNS`
  with `ServerAddresses = [127.0.0.1]`, `ServerPort` set to the real UDP port,
  and `SupplementalMatchDomains = [tailnet suffix]`. No empty match domain,
  `Global/DNS`, `Setup` service, DNS default route, default resolver, or external
  resolver modification is performed. On failure falls back to loopback.
  The dynamic store session owns the temporary value, removed on close even
  after a crash (normal teardown also explicitly removes it).
- Apple SDK headers mark dynamic-store APIs unavailable on iOS, so load the
  SystemConfiguration framework and resolve its symbols dynamically, only
  when opted in; if absent/rejected, nothing is published. A successful
  publication means the state entry was added, **not** that iOS 6 honors it.
  Until hardware test succeeds, use explicit opt-in `--magic-dns`. Source evidence:
  [Apple 10.8-era configd DNS-only service handling](https://github.com/apple-oss-distributions/configd/blob/configd-453.19/Plugins/IPMonitor/ip_plugin.c#L2102-L2265),
  [supplemental matching and server port](https://github.com/apple-oss-distributions/configd/blob/configd-453.19/Plugins/IPMonitor/dns-configuration.c#L187-L255),
  [Tailscale DNSConfig schema](https://github.com/tailscale/tailscale/blob/main/tailcfg/tailcfg.go).
  Public-source behavior is not direct evidence of iOS 6 runtime behavior.

## Mesh integration (v0.6.0 alpha)

Add `src/dns.c` to host and iOS source lists, add `-framework CoreFoundation`
to Darwin linker invocation. Include `legacy_dns.h`. Instantiate:
`LegacyDNS *dns = legacy_dns_start(map, install_system);` **after** successful
mesh route setup; a NULL result should not bring the tunnel down. Add
`legacy_dns_fd(dns)` to mesh read fd_set and maxfd only when >=0. Call
`legacy_dns_handle(dns)` once when readable (bounded to eight datagrams per
iteration). Always run `legacy_dns_stop(dns)` before closing routes and before
refreshing the map. Include `DNSConfig` in route_map_changed policy fields and
`Name` in changed_node fields. Never retain a prior map after changed authorizations.
Enable optional CLI `legacytail resolve <port> <fqdn> [A|AAAA|PTR]` by calling
`legacy_dns_query_cli(port, fqdn, type)`. The CLI falls back to exact FQDN, not
a system-suffix search. PTR takes a dotted reverse FQDN, not a raw IP address.
`dig @127.0.0.1 -p <port> host.tailnet.ts.net` is an equivalent external client.

## Verification

Native: `cc -Wall -Wextra -Werror -std=c99 -Iinclude -Ivendor src/dns.c vendor/cJSON.c tests/test_dns.c -lm -o /tmp/legacy-dns-test && /tmp/legacy-dns-test`.
Covers typed records, case and trailing dots, suffix boundaries, duplicate and
expired peers, extra records, in-domain NXDOMAIN/out-of-scope REFUSED,
PTR IPv4/IPv6, malformed/truncated packets, random datagrams, UDP and CLI.
Also tested with ASan/UBSan (LSan disabled for ptrace-incompatible sandbox).

iOS armv7 deployment target 6.0 object and executable compile/link against
patched iPhoneOS9.3.sdk and CoreFoundation. Device testing not yet possible.
On real iOS 6, start with system mode disabled, verify the printed loopback
port with the explicit fallback, then enable system mode:
compare ordinary public-domain resolution before/during/after; resolve exact
tailnet FQDN with system getaddrinfo/ping and test short hostname separately;
inspect temporary DNS service using available scutil tooling. Verify
Ctrl-C/SIGTERM and forced termination remove the temporary state service;
must not persist any default DNS change. If resolver or cleanup doesn't work,
leave it opt-in and continue with explicit loopback fallback.
