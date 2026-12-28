#pragma once
#include <stdint.h>
#include <stddef.h>
typedef struct LegacyDerp LegacyDerp;
LegacyDerp *legacy_derp_open(const char *host,const char *dial_host,const char *cert_name,const char *pin,int allow_insecure,int preferred_relay,int port,const uint8_t private_key[32],const uint8_t remote_key[32],const unsigned char *ca,size_t ca_len);
int legacy_derp_send(LegacyDerp *d,const void *packet,size_t n);
int legacy_derp_recv(LegacyDerp *d,void *packet,size_t cap,unsigned wait_ms);
void legacy_derp_close(LegacyDerp *d);
extern const unsigned char legacy_ca_roots[];
extern const size_t legacy_ca_roots_size;

int legacy_derp_fd(LegacyDerp *d);
int legacy_derp_pending(LegacyDerp *d);
int legacy_derp_failed(LegacyDerp *d);

int legacy_derp_send_to(LegacyDerp*,const uint8_t peer[32],const void*,size_t);
int legacy_derp_recv_from(LegacyDerp*,uint8_t peer[32],void*,size_t,unsigned);
