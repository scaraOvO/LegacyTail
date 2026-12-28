#pragma once
#include <stddef.h>
#include <stdint.h>
#include "cJSON.h"

typedef struct LegacyDNS LegacyDNS;
/* Only pass a full, authenticated coordinator map after Tailnet Lock checks.
 * NULL means disabled/unavailable; the VPN should keep running.
 * install_system requests scoped SystemConfiguration publication on Darwin,
 * never changes default DNS, and falls back to loopback-only on failure. */
LegacyDNS *legacy_dns_start(const cJSON *map, int install_system);
int legacy_dns_fd(const LegacyDNS *dns);
unsigned legacy_dns_port(const LegacyDNS *dns);
const char *legacy_dns_suffix(const LegacyDNS *dns);
int legacy_dns_system_published(const LegacyDNS *dns);
void legacy_dns_handle(LegacyDNS *dns);
void legacy_dns_stop(LegacyDNS *dns);
/* Pure in-memory API for tests and direct embedding. Return NULL if MagicDNS
 * disabled, unsupported or malformed. No sockets or system settings touched. */
LegacyDNS *legacy_dns_from_map(const cJSON *map);
/* Return response length (0 means drop). Max DNS reply size is 512 bytes. */
size_t legacy_dns_answer(const LegacyDNS *dns, const uint8_t *query, size_t query_len,
                         uint8_t *reply, size_t capacity);
/* Query the explicitly selected loopback fallback. Type is A, AAAA, PTR. */
int legacy_dns_query_cli(unsigned port, const char *name, const char *type);
