/* raster.h - minimal pixel types for the first-party font engine.
   Provides ONLY what the glyph painter needs: premultiplied 0xAARRGGBB
   colors, clip, and the surface struct. */
#ifndef APP_SHELL_RASTER_H
#define APP_SHELL_RASTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "coverage.h"

typedef uint32_t RasterColor;
typedef struct { int x, y, width, height; } RasterClip;
typedef struct { double x, y; } RasterPoint;
typedef struct {
    RasterColor *pixels;
    int width, height;
    RasterClip clip;
} Raster;

/* Exact integer premultiply/over. */
static inline RasterColor raster_scale8(RasterColor color, unsigned value) {
    const uint64_t mask = UINT64_C(0x00ff00ff00ff00ff);
    uint64_t lanes = (color & UINT32_C(0x00ff00ff)) | ((uint64_t)((color >> 8) & UINT32_C(0x00ff00ff)) << 32);
    lanes = lanes * value + UINT64_C(0x007f007f007f007f);
    lanes = ((lanes + UINT64_C(0x0001000100010001) + ((lanes >> 8) & mask)) >> 8) & mask;
    return (RasterColor)((lanes & UINT32_C(0x00ff00ff)) | ((lanes >> 24) & UINT32_C(0xff00ff00)));
}
static inline RasterColor raster_rgba(uint32_t rgb, unsigned alpha) {
    if (alpha > 255) alpha = 255;
    return ((RasterColor)alpha << 24) | raster_scale8(rgb & UINT32_C(0x00ffffff), alpha);
}
static inline RasterColor raster_over(RasterColor source, RasterColor destination) {
    const unsigned inverse = 255 - (source >> 24);
    if (!inverse) return source;
    if (inverse == 255) return destination;
    const uint64_t mask = UINT64_C(0x00ff00ff00ff00ff);
    uint64_t lanes = (destination & UINT32_C(0x00ff00ff)) | ((uint64_t)((destination >> 8) & UINT32_C(0x00ff00ff)) << 32);
    lanes = lanes * inverse + UINT64_C(0x007f007f007f007f);
    lanes = ((lanes + UINT64_C(0x0001000100010001) + ((lanes >> 8) & mask)) >> 8) & mask;
    lanes += (source & UINT32_C(0x00ff00ff)) | ((uint64_t)((source >> 8) & UINT32_C(0x00ff00ff)) << 32);
    return (RasterColor)((lanes & UINT32_C(0x00ff00ff)) | ((lanes >> 24) & UINT32_C(0xff00ff00)));
}

#endif
