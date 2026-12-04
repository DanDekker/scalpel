/* core.h - minimal core types for the first-party font engine.
   Provides ONLY the Buffer type the FNT1 builder/face need;
   app_core.h is the shell's core. */
#ifndef APP_SHELL_CORE_H
#define APP_SHELL_CORE_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    char *data;
    size_t len;
    size_t capacity;
    bool fixed;
    bool truncated;
} Buffer;

void buffer_append(Buffer *buffer, const void *data, size_t length);
void buffer_free(Buffer *buffer);

#endif
