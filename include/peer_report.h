#ifndef LT_REPORT_H
#define LT_REPORT_H
#include <stdint.h>
/* Private inherited pipes only. No command strings cross into the tunnel. */
typedef struct { uint32_t token; uint8_t ip[4]; } LTProbe;
typedef struct {
    uint32_t token,ms;
    uint8_t ip[4],online,can_ping,result;
    char host[64],owner[64];
} LTReport;
#endif
