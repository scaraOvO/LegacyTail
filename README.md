# LegacyTail

An experimental **32-bit Tailscale-compatible VPN client for jailbroken iOS 6**. It runs natively on ARMv7 using a C control plane and WireGuard data plane, without Go or NetworkExtension. Not affiliated with or endorsed by Tailscale.

## Current status: v0.5.2

Tested on an actual iPhone 4S: Tailscale interactive authorization, assigned Tailnet address, real DERP connections, WireGuard encryption, utun system traffic, multi-peer IPv4, bidirectional ICMP/TCP/UDP subject to the supported resolved ACL rules, and Tailscale's default DERP DISCO ping responder.

**Experimental, not audited, not for production or sensitive traffic.** Current limitations: foreground CLI; DERP-only data path; no direct P2P/NAT traversal, GUI, full ACL/capability evaluation, Tailnet Lock, IPv6 data plane, MagicDNS, subnet routes or exit nodes. No system default route changes.

## Install

Download the ARMv7 .deb from [Releases](https://github.com/scaraOvO/LegacyTail/releases). On a jailbroken iOS 6 device with root terminal:

```sh
dpkg -i LegacyTail_0.5.2_iphoneos-arm.deb
legacytail utun-probe
legacytail register /var/root/legacytail.keys
```

Open the displayed login URL on a modern browser, authorize the test device, and rerun the command with the same identity file. The identity file contains private keys; never share it.

```sh
legacytail up /var/root/legacytail.keys
```

Use system ping or SSH to an authorized peer. On another official Tailscale client, use `tailscale ping <device-tailnet-ip>`. Stop the foreground daemon with Ctrl+C.

For an explicitly configured test-only DERP, `LEGACYTAIL_ALLOW_INSECURE_DERP=1` permits skipping **only** relay TLS identity verification for a relay whose authenticated map has `InsecureForTests: true`; this is unsafe on untrusted networks. Explicit CA or certificate fingerprint verification takes precedence. Use a trusted certificate or `CertName: sha256-raw:<fingerprint>` for normal operation. WireGuard peer authentication is still mandatory. Never enable the test switch for production.

## Build

See [BUILD.md](BUILD.md). The build requires a compatible ARMv7 iPhoneOS SDK, classic ld64, clang and ldid (not included). TLS uses Mbed TLS 3.6.8 with verified upstream source checksum. All device keys and configuration are generated locally and excluded from this repository.

## Roadmap
- [ ] Direct P2P: UDP DISCO, STUN, endpoint updates and DERP fallback
- [ ] Long-lived foreground/background service, up/down/status and recovery
- [ ] Native iOS 6 UIKit GUI
- [ ] MagicDNS, IPv6, subnet routes, exit nodes
- [ ] Broader interoperability/security validation, including full access rules

## Attribution

The experimental protocol implementation builds on MicroLink, wireguard-lwip, cJSON, Tailscale protocol references and Mbed TLS. See [NOTICE.md](NOTICE.md) and upstream licenses in `vendor/`.
