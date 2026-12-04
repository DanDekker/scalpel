/* app_core.h - logging, arena, strings, files, time. 1P C99. */
#ifndef APP_CORE_H
#define APP_CORE_H

#include "app_types.h"
#include <stdio.h>

/* --- log --- */
typedef enum { LOG_INFO, LOG_WARN, LOG_ERROR } LogLevel;
void log_msg(LogLevel lvl, const char *fmt, ...);
#define LOGI(...) log_msg(LOG_INFO, __VA_ARGS__)
#define LOGW(...) log_msg(LOG_WARN, __VA_ARGS__)
#define LOGE(...) log_msg(LOG_ERROR, __VA_ARGS__)

/* --- arena: bump allocator, freed all at once. No per-object free. --- */
typedef struct { uint8_t *base; size_t cap; size_t used; } Arena;
bool  arena_init(Arena *a, size_t cap);
void  arena_reset(Arena *a);
void  arena_free(Arena *a);
void *arena_alloc(Arena *a, size_t size, size_t align);
char *arena_strdup(Arena *a, const char *s);

/* --- fixed string buffer helpers (no heap, C99) --- */
typedef struct { char *buf; size_t cap; size_t len; } StrBuf;
void sb_init(StrBuf *sb, char *buf, size_t cap);
void sb_clear(StrBuf *sb);
bool sb_append(StrBuf *sb, const char *s);
bool sb_appendf(StrBuf *sb, const char *fmt, ...);
const char *sb_str(StrBuf *sb);

/* --- files (returns arena-owned bytes, or NULL) --- */
uint8_t *file_read_all(Arena *a, const char *path, size_t *out_len);
bool file_exists(const char *path);

/* --- time / hashing --- */
double time_seconds(void);          /* monotonic seconds */
uint32_t hash_str(const char *s);   /* FNV-1a, for UI ids */
uint32_t hash_mix(uint32_t h, const void *data, size_t len);

#endif
