/* app_core.c - 1P C99: log, arena, strings, files, time. */
#if !defined(_WIN32) && !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L /* clock_gettime under strict C99 on glibc */
#endif
#include "app_core.h"
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

void log_msg(LogLevel lvl, const char *fmt, ...) {
    const char *tag = lvl == LOG_ERROR ? "ERROR" : lvl == LOG_WARN ? "WARN " : "INFO ";
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    fprintf(stderr, "[%s] %s\n", tag, buf);
    fflush(stderr);
}

bool arena_init(Arena *a, size_t cap) {
    a->base = (uint8_t *)malloc(cap);
    a->cap = a->base ? cap : 0; a->used = 0;
    return a->base != NULL;
}
void arena_reset(Arena *a) { a->used = 0; }
void arena_free(Arena *a) { free(a->base); a->base = NULL; a->cap = a->used = 0; }
void *arena_alloc(Arena *a, size_t size, size_t align) {
    size_t p;
    if (!a || !a->base) return NULL;
    p = a->used;
    /* align must be a power of two; mask math is meaningless otherwise */
    if (align > 1 && (align & (align - 1)) != 0) return NULL;
    if (align > 1) {
        if (p > SIZE_MAX - (align - 1)) return NULL;
        p = (p + align - 1) & ~(align - 1);
    }
    if (p > a->cap || size > a->cap - p) return NULL;
    a->used = p + size;
    return a->base + p;
}
char *arena_strdup(Arena *a, const char *s) {
    size_t n = strlen(s) + 1;
    char *p = (char *)arena_alloc(a, n, 1);
    if (p) memcpy(p, s, n);
    return p;
}

void sb_init(StrBuf *sb, char *buf, size_t cap) {
    sb->buf = buf; sb->cap = cap; sb->len = 0;
    if (cap) buf[0] = '\0';
}
void sb_clear(StrBuf *sb) { sb->len = 0; if (sb->cap) sb->buf[0] = '\0'; }
bool sb_append(StrBuf *sb, const char *s) {
    size_t n;
    if (!sb || !s || !sb->buf) return false;
    if (sb->len >= sb->cap) return false;
    n = strlen(s);
    if (n >= sb->cap - sb->len) return false; /* need n bytes + NUL, wrap-free */
    memcpy(sb->buf + sb->len, s, n + 1); sb->len += n; return true;
}
bool sb_appendf(StrBuf *sb, const char *fmt, ...) {
    if (sb->len >= sb->cap) return false;
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
    va_end(ap);
    if (n < 0) return false;
    size_t room = sb->cap - sb->len - 1;
    sb->len += (size_t)n < room ? (size_t)n : room;
    return (size_t)n <= room;
}
const char *sb_str(StrBuf *sb) { return sb->buf ? sb->buf : ""; }

uint8_t *file_read_all(Arena *a, const char *path, size_t *out_len) {
    FILE *f;
    long sz;
    if (!a || !path) return NULL;
    f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz < 0 || (size_t)sz >= SIZE_MAX) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *p = (uint8_t *)arena_alloc(a, (size_t)sz + 1, 1);
    if (!p) { fclose(f); return NULL; }
    size_t rd = sz > 0 ? fread(p, 1, (size_t)sz, f) : 0;
    fclose(f);
    p[rd] = 0;
    if (out_len) *out_len = rd;
    (void)rd;
    return p;
}
bool file_exists(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f) { fclose(f); return true; }
    return false;
}

double time_seconds(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq; static int have_freq = 0;
    LARGE_INTEGER now;
    if (!have_freq) { QueryPerformanceFrequency(&freq); have_freq = 1; }
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
#endif
}
uint32_t hash_str(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) { h ^= (uint8_t)*s++; h *= 16777619u; }
    return h;
}
uint32_t hash_mix(uint32_t h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data; size_t i;
    for (i = 0; i < len; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}
