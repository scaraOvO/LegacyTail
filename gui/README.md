# LegacyTail UIKit 0.6.1 alpha

Install [LegacyTail 0.6.0](https://github.com/scaraOvO/LegacyTail/releases/tag/v0.6.0) first as root with `dpkg -i LegacyTail_0.6.0_iphoneos-arm.deb`. Check `legacytailctl status`. Choose one GUI package on jailbroken iOS 6.

* Recommended for socket access: as root run `dpkg -i LegacyTail-GUI-0.6.1-alpha.deb`. Run `uicache` as mobile and respring. This puts the app in /Applications without setuid.
* Alternatively install LegacyTail-GUI-0.6.1-alpha.ipa with an iOS 6 jailbreak installer supporting ad hoc signatures. If the CLI works but the app reports unavailable, remove the IPA and use the GUI deb. Do not loosen socket permissions.

Open Setup. Unless already enrolled, run `legacytail register /var/root/legacytail.keys` in a root terminal and open the private approval link on a trusted modern browser. See [SERVICE.md](../SERVICE.md) for migration. Stop any foreground tunnel before turning VPN on. Boot preferences are read-only here. Use `legacytailctl autostart-on` or `legacytailctl autostart-off` as root. Stop affects only the current session.

The app uses the mobile account and checks root ownership, socket mode 0660 and peer UID. Other mobile processes with socket access can also start/stop and view addresses. PEERS supplies status and observed addresses/routes every four seconds while active. Connected means tunnel and relay ready. No credentials, shell invocation or TLS overrides in the app.

## Build and verify

Set absolute TOOLCHAIN and SDK as in [BUILD.md](../BUILD.md), including the SDK libc stub correction for _strcmp. Run `gui/package.sh` then `python3 gui/verify.py` from the repository root with zip and modern dpkg-deb. Outputs are in dist. Verification covers architecture, minimum OS, entry command, matching bundle files and executable page hashes. Run `python3 gui/test_socket.py` on a host permitting Unix sockets. Physical launch, layout, launchd, sandbox access and live tunnel operation remain unverified.
