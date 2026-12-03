/* app_types.h - core value types. Proprietary, first-party, C99. */
#ifndef APP_TYPES_H
#define APP_TYPES_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct { uint8_t r, g, b, a; } Color;
typedef struct { float x, y; } Vec2;
typedef struct { float x, y, w, h; } Rect;
typedef struct { int x, y, w, h; } RectI;

static inline Color color_rgb(uint8_t r, uint8_t g, uint8_t b) {
    Color c; c.r = r; c.g = g; c.b = b; c.a = 255; return c;
}
static inline Color color_rgba(uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    Color c; c.r = r; c.g = g; c.b = b; c.a = a; return c;
}
static inline Color color_gray(uint8_t v) { return color_rgb(v, v, v); }
static inline Color color_gray_a(uint8_t v, uint8_t a) { return color_rgba(v, v, v, a); }
static inline Color color_mix(Color a, Color b, float t) {
    Color c;
    if (t != t) t = 0.0f; /* NaN fails safe */
    if (t < 0.0f) t = 0.0f; if (t > 1.0f) t = 1.0f;
    c.r = (uint8_t)(a.r + (b.r - a.r) * t);
    c.g = (uint8_t)(a.g + (b.g - a.g) * t);
    c.b = (uint8_t)(a.b + (b.b - a.b) * t);
    c.a = (uint8_t)(a.a + (b.a - a.a) * t);
    return c;
}
static inline Color color_with_alpha(Color c, uint8_t a) { c.a = a; return c; }

static inline Rect rect_make(float x, float y, float w, float h) {
    Rect r; r.x = x; r.y = y; r.w = w; r.h = h; return r;
}
static inline Rect rect_inset(Rect r, float p) {
    return rect_make(r.x + p, r.y + p, r.w - 2.0f * p, r.h - 2.0f * p);
}
static inline bool rect_contains(Rect r, float px, float py) {
    return px >= r.x && px < r.x + r.w && py >= r.y && py < r.y + r.h;
}
static inline Vec2 vec2_make(float x, float y) { Vec2 v; v.x = x; v.y = y; return v; }

static inline float clampf(float v, float lo, float hi) {
    if (v != v) return lo; /* NaN fails safe to lo */
    if (v < lo) return lo; if (v > hi) return hi; return v;
}
static inline int clampi(int v, int lo, int hi) {
    if (v < lo) return lo; if (v > hi) return hi; return v;
}
static inline float lerpf(float a, float b, float t) { return a + (b - a) * t; }

#endif
