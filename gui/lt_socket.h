#ifndef LT_SOCKET_H
#define LT_SOCKET_H
#include <stddef.h>
/* Returns a complete newline-delimited response; error is suitable for display. */
int lt_request(const char *path, const char *command, char *output, size_t capacity, char *error, size_t errorcap);
#endif
