#pragma once
#include <stdint.h>
#include <stddef.h>
/* Decode an authenticated DERP discovery PING and construct its encrypted PONG.
   The sender's node key and discovery key must both come from the same peer
   in the authenticated control map. */
int legacy_disco_pong(const uint8_t priv[32],const uint8_t peer_disco[32],const uint8_t peer_node[32],uint16_t region,const uint8_t *packet,size_t n,uint8_t *reply,size_t cap);
int legacy_disco_key_decode(const char *s,uint8_t out[32]);
void legacy_disco_key_derive(const uint8_t node_private[32],uint8_t disco_private[32]);
/* Authenticated wrapper primitives. Payload starts with message type/version. */
int legacy_disco_open(const uint8_t priv[32],const uint8_t peer[32],const uint8_t *packet,size_t n,uint8_t *plain,size_t cap);
int legacy_disco_seal(const uint8_t priv[32],const uint8_t peer[32],const uint8_t *plain,size_t n,uint8_t *packet,size_t cap);
int legacy_disco_valid_ping(const uint8_t *plain,size_t n,const uint8_t peer_node[32]);
