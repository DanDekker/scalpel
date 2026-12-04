/* core.c - Buffer support for the vendored font engine. 1P C99. */
#include "core.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void buffer_append(Buffer *buffer, const void *data, size_t length) {
    if (!buffer || (!data && length)) return;
    if (buffer->fixed) {
        size_t room = buffer->capacity > buffer->len ? buffer->capacity - buffer->len : 0;
        if (length > room) { buffer->truncated = true; return; }
    } else if (length > SIZE_MAX - buffer->len) {
        buffer->truncated = true; return;
    } else if (buffer->len + length > buffer->capacity) {
        size_t need = buffer->len + length;
        size_t cap = buffer->capacity ? buffer->capacity : 256;
        char *p;
        while (cap < need) {
            if (cap > SIZE_MAX / 2) { cap = need; break; }
            cap *= 2;
        }
        p = (char *)realloc(buffer->data, cap);
        if (!p) { buffer->truncated = true; return; }
        buffer->data = p; buffer->capacity = cap;
    }
    if (length) memcpy(buffer->data + buffer->len, data, length);
    buffer->len += length;
}
void buffer_free(Buffer *buffer) {
    if (!buffer) return;
    if (!buffer->fixed) free(buffer->data);
    buffer->data = NULL; buffer->len = buffer->capacity = 0;
    buffer->fixed = false; buffer->truncated = false;
}
