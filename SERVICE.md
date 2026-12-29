# Persistent service (jailbroken iOS 6)

LegacyTail's foreground `legacytail up` remains available. For persistent use
the new root controller `legacytaild` runs under launchd and supervises a fixed
`/usr/bin/legacytail up /var/root/legacytail.keys` child. On unexpected exit
it retries with bounded exponential backoff (1–60 seconds). The core also
refreshes the control map and relay itself. A stopped service never starts
networking merely because the package was installed.

## Install/uninstall packaging

The package should install `dist/legacytaild` and `dist/legacytailctl` at
`/usr/bin/` mode 0755, root ownership alongside the existing legacytail
binary, and `packaging/Library/LaunchDaemons/com.legacytail.service.plist`
at the same absolute path mode 0644, root ownership. Merge
`packaging/postinst.service` and `packaging/prerm.service` into the package's
maintainer scripts. Launchd starts the controller, not the VPN. On an
upgrade, a previously explicit autostart setting continues to apply.

From an iOS root shell, enroll once:

    legacytail register /var/root/legacytail.keys

Open the printed authorization URL on a trusted modern browser. Start the
service with the same identity after authorization. If you already enrolled
using the old demonstration identity, explicitly copy it instead (does not
overwrite, does not delete the original):

    legacytailctl migrate-test-identity

Never run the same identity concurrently in a foreground `legacytail up`
process and the daemon.

    legacytailctl start
    legacytailctl status
    legacytailctl peers
    legacytailctl stop

Optional boot startup, root only:

    legacytailctl autostart-on
    legacytailctl autostart-off

STOP stops this session and does not alter the boot preference. Turn
autostart off separately if you do not want a subsequent reboot to reconnect.

The insecure DERP transport test override remains OFF by default. For the
user's deliberately insecure test-only DERP, while stopped:

    legacytailctl insecure-on
    legacytailctl start
    legacytailctl stop
    legacytailctl insecure-off

The controller passes the test opt-in only to the fixed child. Core policy
still requires the authenticated coordinator's map to mark the relay
`InsecureForTests`. TLS verification must remain enabled for other relays.
This is for testing only, not a way to validate an unknown DERP server. The
controller does not inherit arbitrary environment variables.

## Local control protocol

The socket `/Library/LegacyTail/control.sock` must be root-owned with mode
0660, group of the iOS mobile account. The controller accepts root and that
specific mobile UID only, checked using Unix peer credentials. Mobile apps
share the mobile account, so another app under that account may view
non-secret status/peer addresses and start or stop this tunnel. Root alone
can modify persistent autostart and insecure test opt-in. An app is not
permitted to supply paths, arguments, keys, environment or execute commands.
No credential bytes, login URLs or raw control logs appear in replies. CLI
and GUI must also validate the socket's root ownership before connecting.

Send one ASCII command ending in LF, maximum 63 bytes, over a new
connection. Supported commands: STATUS, START, STOP, PEERS. Root only:
AUTOSTART ON/OFF, INSECURE ON/OFF. Input and replies have bounded lengths
and timeouts. A single JSON line reports `ok`, `state`, `pid`, `address`,
`message`, `autostart`, `insecureDerp`; PEERS additionally returns an
array of observed peer addresses and route when known. The list is
best-effort observations from trusted foreground client logs, not a complete
online-presence list or latency probe. Missing fields should remain unknown.
Connected indicates utun/relay readiness from the child's MESH READY event,
not confirmed reachability to every peer. The Unix socket's verified owner
and peer credentials provide local authority; no separate signature keys.

## Tests

    make legacytaild legacytailctl CFLAGS='-O2 -Wall -Wextra -Werror'
    cc -Wall -Wextra -Werror -Iinclude -std=c99 tests/test_service_unit.c -o /tmp/lt-service-unit
    /tmp/lt-service-unit
    make service-test

The last command uses a temporary Unix socket and mock child to exercise
real CLI operations, retry, migration, permission checks, TLS isolation and
autostart. Run on a host that allows local Unix sockets. Cross-build via
`build-ios.sh` and install only the resulting signed ARMv7 executables.
Physical-device launchd operation remains unverified for this version.

## 0.6.2 graphical requests

LOGIN, ASK ON and ASK OFF request a separate root confirmation dialog.
Only the fixed helper's successful approval permits a persistent change.
All mobile processes with socket access can request prompts (one active at a
time, at least eight seconds between launches). Reject unexpected requests.
Login links are displayed by the helper only, never returned to the app.
Status adds pending, identity (local file present, not proof of authorization)
and notice. The original privileged commands remain root-only.

The 0.6.3 full package installs a root-owned 0755 directory at /Library/LegacyTail. This avoids relying on the group-write policy of /var/run. The control socket remains 0660. Update the service and UI together.

0.6.4 checks the controller after launchctl load and displays the last install and startup stages when the GUI cannot read status. Records contain only fixed messages and error numbers. An install check does not establish tunnel readiness.

## 0.6.5 settings and live events

LOGS returns up to 80 newest-first [Unix timestamp, fixed label] pairs in events.
Labels are selected in the controller. Raw lines, login URLs and peer lists
are excluded. The in-memory ring disappears on service restart. As with
STATUS, other mobile processes that can reach the socket may read events.

TLS STRICT and TLS TEST request root confirmation while stopped. The helper
and controller recheck the decision and stopped state before changing the
existing persistent test flag. Normal relays still require verification.
Only coordinator-marked InsecureForTests relays without custom pins or CA
files can use the test exception. The GUI refreshes events once per second
while visible and provides pause/resume. Physical iOS 6 behavior is untested.

## 0.6.6 peer list and DISCO ping

PEERS returns address, name, owner, online (nullable) and canPing. The controller
uses private inherited pipes to receive a maximum of 256 visible Tailnet IPv4
records per map from the supervised mesh. The GUI groups by display name
(falling back to login name). Other processes with mobile socket access can
also see these fields. No device metadata is kept on disk by the controller.

PING followed by a space and an exact listed IPv4 address is accepted only
while ready, with one request in flight and at most one per second. The
child checks the installed route and DISCO key again. STATUS provides
pingIP, pingID and pingResult. An empty result means pending. Only a matching
authenticated DISCO Pong within six seconds counts. The controller times
out at 6.5 seconds. Tests in tests/run_peer_ui.sh use a simulated relay.
