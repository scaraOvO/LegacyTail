#ifndef LEGACYTAIL_SERVICE_H
#define LEGACYTAIL_SERVICE_H
/* Production paths are fixed at build time; only the isolated mock tests
 * override them. No environment variable can change the daemon executable. */
#ifndef LT_SOCKET
#define LT_SOCKET "/Library/LegacyTail/control.sock"
#define LT_IDENTITY "/var/root/legacytail.keys"
#define LT_TEST_IDENTITY "/var/root/legacytail-test.keys"
#define LT_AUTOSTART "/var/root/legacytail.autostart"
#define LT_INSECURE "/var/root/legacytail.insecure-derp"
#define LT_LOCK "/var/root/legacytail-supervisor.lock"
#define LT_EXEC "/usr/bin/legacytail"
#endif
#endif
