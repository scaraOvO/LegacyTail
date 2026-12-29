#pragma once
#include <stdint.h>
#include <signal.h>
#include "cJSON.h"
#include "legacy_direct.h"
#define LEGACY_MESH_REFRESH 2
extern volatile sig_atomic_t legacy_mesh_stopping;
typedef struct {int ipv6,magic_dns,accept_routes,derp_only,control_fd;const char *exit_node;} LegacyMeshOptions;
/* Return 2 for control-plane refresh; 0 for user stop, -1 on local error. */
int legacy_mesh_run(const cJSON *map,const uint8_t *priv,int (*set_region)(void*,int,const LegacyEndpoints*),int (*pump)(void*),void *ctx,const LegacyMeshOptions *opts);
extern int legacy_presence_changed;
