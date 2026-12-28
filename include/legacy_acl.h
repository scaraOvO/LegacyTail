#pragma once
#include <stdint.h>
#include "cJSON.h"
int legacy_acl_allow(const cJSON *map,const uint8_t source[4],const uint8_t destination[4],uint8_t protocol,uint16_t port);
