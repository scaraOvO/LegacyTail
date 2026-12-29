# LegacyTail

A native, experimental **32-bit Tailscale-compatible VPN client for jailbroken iOS 6** (ARMv7, including iPhone 4/4S). C control plane, WireGuard data plane, Darwin utun; no Go or NetworkExtension. Independent project, not affiliated with Tailscale.

[中文说明](README.zh-CN.md) · [Releases](https://github.com/scaraOvO/LegacyTail/releases) · [Build and tests](BUILD.md)

**[UIKit GUI 0.6.1 alpha](gui/README.md)** controls the v0.6.0 service. ARMv7 IPA and GUI Debian build instructions are included. No device verification yet.

## Releases and verification

**v0.5.2** is the last version tested on a physical iPhone 4S. Interactive login to the official coordinator, Tailnet address assignment, real DERP/WireGuard, IPv4 system tunnel, multi-peer routes, system ping, SSH host-key exchange, bidirectional connectivity, and official Tailscale DISCO ping were observed.

**v0.6.0** is an alpha prerelease. The following new code is cross-built for iOS 6/ARMv7 and tested on Linux, but has not been tested on a physical device:

| Feature | v0.6.0 status |
| --- | --- |
| Direct UDP | Authenticated DISCO, STUN, endpoint refresh, CallMeMaybe, WireGuard and DERP fallback; two-node local UDP tests |
| Background management | launchd controller, start/stop/status/peers, opt-in autostart and reconnect; unit/process tests, full Unix socket test constrained by build sandbox |
| IPv6 | Opt-in Tailnet /128 routes and TCP/UDP/ICMPv6 packet filtering, host tests |
| MagicDNS | Authenticated map-derived A/AAAA/PTR loopback resolver; optional experimental scoped iOS DNS service |
| Subnet routes | Opt-in IPv4 PrimaryRoutes/AllowedIPs intersection, longest-prefix selection, route ownership/rollback; host planner tests |
| Exit node | Opt-in **experimental IPv4-only** split-default routing with underlay preflight; host planner tests, no real exit-path verification |
| Native UIKit app | Deferred; no IPA in this release |

**Not audited or production-ready.** Use only a test device/network. No full capabilities/grants, Tailnet Lock, IPv6 subnet/exit routing, IPv6 direct underlay, route advertisement or complete Tailscale parity. Legacy iOS cannot provide a modern security baseline. Do not rely on this for sensitive data or as a privacy/kill-switch VPN.

## Install and connect

Download the ARMv7 .deb from Releases. On a jailbroken device, in a root terminal:

```sh
dpkg -i LegacyTail_0.6.0_iphoneos-arm.deb
legacytail utun-probe
legacytail register /var/root/legacytail.keys
```

Authorize the displayed login URL in a modern browser and rerun registration with the same identity. Never share the private keys. If upgrading an existing test identity, use `legacytailctl migrate-test-identity` instead of enrolling a new node (safe copy, original retained).

```sh
legacytail up /var/root/legacytail.keys
# Stop foreground session with Ctrl-C before using service management.
legacytailctl start
legacytailctl status
legacytailctl peers
legacytailctl stop
# Optional, root only:
legacytailctl autostart-on
legacytailctl autostart-off
```

Fresh installation starts only the local controller, not a network tunnel. See [SERVICE.md](SERVICE.md). Use ordinary system ping/SSH to permitted nodes; official Tailscale clients can use `tailscale ping <device-tailnet-ip>`. Never run two tunnel instances simultaneously.

## Foreground options (experimental)

```sh
legacytail up /var/root/legacytail.keys --derp-only
legacytail up /var/root/legacytail.keys --ipv6 --magic-dns
legacytail up /var/root/legacytail.keys --accept-routes
legacytail resolve <printed-loopback-port> <node-fqdn> A
```

No default-route change or system DNS publication occurs in default mode. Direct UDP is attempted with DERP fallback; use `--derp-only` for the old relay-only path. MagicDNS uses a local resolver when advertised by the authenticated map; `--magic-dns` asks iOS to install a temporary scoped DNS-only service, which iOS 6 might not honor. It never replaces global DNS. The `resolve` command works with the printed loopback UDP port. IPv6 supports only individual Tailnet peers and a restricted set of IP packets. Subnet mode is disabled by default, requires non-overlapping approved routes, and currently uses DERP-only transport.

Exit node support is a guarded experimental implementation, **not a proven exit-node VPN**. Do not use it for privacy or on a remotely administered device without an independent recovery path:

```sh
LEGACYTAIL_EXPERIMENTAL_EXIT=1 legacytail up /var/root/legacytail.keys --exit-node <approved-exit-node-tailnet-ip>
```

Requires a visible approved IPv4 exit node with default AllowedIPs, already-connected IPv4 control/DERP sockets and verified underlay bypasses. Refuses detectable global physical IPv6 and cannot combine with --ipv6. Installs two split-default routes, not a kill switch; local network, DNS and unexpected network changes may bypass the tunnel. Stop with Ctrl-C and verify routes after experiments. Extended modes are foreground only; the supervisor launches the default peer mode. See [ROUTEPLAN.md](ROUTEPLAN.md), [IPV6-INTEGRATION.md](IPV6-INTEGRATION.md), [MAGICDNS-INTEGRATION.md](MAGICDNS-INTEGRATION.md).

## Custom DERP certificates

For a test-only relay explicitly advertised by the authenticated map with `InsecureForTests: true`, `LEGACYTAIL_ALLOW_INSECURE_DERP=1` permits skipping only that relay's TLS identity verification. The service can enable/disable the same test opt-in using `legacytailctl insecure-on` / `insecure-off` (root only). This is unsafe on untrusted networks. Explicit CA or fingerprint verification takes precedence. Prefer trusted certificates or `CertName: sha256-raw:<fingerprint>`. WireGuard peer authentication is always required.

## Build

See [BUILD.md](BUILD.md). Requires a compatible ARMv7 SDK, classic ld64, clang, ldid, and Mbed TLS 3.6.8 with upstream checksum verification. Keys and local configuration are not bundled.

## Attribution

Uses MicroLink, wireguard-lwip, cJSON, Tailscale protocol references and Mbed TLS. See [NOTICE.md](NOTICE.md) and upstream licenses in `vendor/`.
