/* First-party FNT1 decode/build (container spec in fnt1.h). */
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <math.h>
#include "fnt1.h"

#include "checksum.h"

#include <stdlib.h>
#include <string.h>

#define FNT1_VERSION 1
#define FNT1_UNITS 1000u
#define FNT1_HEADER 42u

static uint16_t u16le(const unsigned char *p) { return (uint16_t)((unsigned)p[0] | (unsigned)p[1] * 256); }
static int16_t s16le(const unsigned char *p) { const uint16_t v = u16le(p); return (int16_t)(v < 32768 ? (int)v : (int)v - 65536); }
static uint32_t u32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static bool span(size_t length, size_t offset, size_t count) { return offset <= length && count <= length - offset; }
static bool fail(char error[256], const char *reason) { if (error) (void)snprintf(error, 256, "FNT1: %s", reason ? reason : "?"); return false; }

void fnt1_free(Fnt1Face *f)
{
    if (!f) return;
    if (f->glyphs) for (uint16_t i = 0; i < f->nglyphs; ++i) { free(f->glyphs[i].points); free(f->glyphs[i].ends); }
    free(f->glyphs);
    free(f->cmap);
    free(f->kerns);
    *f = (Fnt1Face){0};
}

static bool decode_cmap(Fnt1Face *f, const unsigned char *p, size_t bytes, char error[256])
{
    if (bytes % 8) return fail(error, "cmap size is not a whole entry count");
    const size_t n = bytes / 8;
    if (n > SIZE_MAX / sizeof(*f->cmap)) return fail(error, "cmap allocation size overflow");
    f->cmap = n ? calloc(n, sizeof(*f->cmap)) : NULL;
    if (n && !f->cmap) return fail(error, "cmap allocation failed");
    uint32_t previous = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint32_t scalar = u32le(p + i * 8);
        const uint16_t gid = u16le(p + i * 8 + 4);
        if ((scalar >= 0xd800 && scalar <= 0xdfff) || scalar > 0x10ffff) { return fail(error, "cmap scalar outside Unicode scalar range"); }
        if (gid >= f->nglyphs) return fail(error, "cmap glyph outside face");
        if (i && scalar <= previous) return fail(error, "cmap scalars not strictly increasing");
        if (u16le(p + i * 8 + 6)) return fail(error, "cmap pad must be zero");
        f->cmap[i] = (Fnt1CmapEntry){scalar, gid};
        previous = scalar;
    }
    f->ncmap = n;
    return true;
}

static bool decode_glyph(Fnt1Glyph *g, const unsigned char *record, size_t nbytes, char error[256])
{
    if (nbytes < 4) return fail(error, "short outline record");
    const uint16_t contours = u16le(record), points = u16le(record + 2);
    if (!contours && !points) return true; /* space-like: no geometry */
    if (!contours || !points) return fail(error, "outline contour/point count mismatch");
    if (4u + (size_t)contours * 2 + (size_t)points * 6 > nbytes) return fail(error, "outline record overruns its span");
    g->ends = calloc(contours, sizeof(*g->ends));
    g->points = calloc(points, sizeof(*g->points));
    if (!g->ends || !g->points) return fail(error, "outline allocation failed");
    uint16_t previous = 0;
    for (uint16_t c = 0; c < contours; ++c) {
        const uint16_t end = u16le(record + 4 + (size_t)c * 2);
        if (c && end <= previous) return fail(error, "unordered contour endpoints");
        if (end >= points) return fail(error, "contour endpoint outside points");
        g->ends[c] = end;
        previous = end;
    }
    if (previous != points - 1) return fail(error, "last contour must end at the last point");
    const unsigned char *pp = record + 4 + (size_t)contours * 2;
    for (uint16_t i = 0; i < points; ++i) {
        const uint8_t flags = pp[i * 6 + 4];
        if (flags & 0xfc) return fail(error, "outline point reserved flag bits set");
        if ((flags & 2) && (flags & 1)) return fail(error, "cubic flag requires an off-curve point");
        if (pp[i * 6 + 5]) return fail(error, "outline point pad must be zero");
        g->points[i] = (Fnt1Point){s16le(pp + i * 6), s16le(pp + i * 6 + 2), flags};
    }
    g->contours = contours;
    g->npoints = points;
    return true;
}

static bool decode_kern(Fnt1Face *f, const unsigned char *p, size_t bytes, char error[256])
{
    if (bytes % 8) return fail(error, "kern size is not a whole entry count");
    const size_t n = bytes / 8;
    if (n > UINT16_MAX || n > SIZE_MAX / sizeof(*f->kerns)) return fail(error, "kern allocation size overflow");
    f->kerns = n ? calloc(n, sizeof(*f->kerns)) : NULL;
    if (n && !f->kerns) return fail(error, "kern allocation failed");
    uint16_t pleft = 0, pright = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint16_t left = u16le(p + i * 8), right = u16le(p + i * 8 + 2);
        const int16_t adjust = s16le(p + i * 8 + 4);
        if (left >= f->nglyphs || right >= f->nglyphs) return fail(error, "kern pair outside face");
        if (i && (left < pleft || (left == pleft && right <= pright))) return fail(error, "kern pairs not strictly increasing");
        if (u16le(p + i * 8 + 6)) return fail(error, "kern pad must be zero");
        f->kerns[i] = (Fnt1KernEntry){left, right, adjust};
        pleft = left;
        pright = right;
    }
    f->nkerns = (uint16_t)n;
    return true;
}

bool fnt1_decode(Fnt1Face *face, const void *bytes, size_t length, char error[256])
{
    if (!face || !bytes) return fail(error, "no face or blob");
    if (length < FNT1_HEADER) return fail(error, "short header");
    const unsigned char *p = bytes;
    if (memcmp(p, "FNT1", 4)) return fail(error, "bad magic");
    if (u16le(p + 4) != FNT1_VERSION) return fail(error, "unsupported version");
    const int16_t ascent = s16le(p + 6), descent = s16le(p + 8);
    const uint16_t glyphs = u16le(p + 10);
    if (ascent <= descent) return fail(error, "ascender must exceed descender");
    if (!glyphs) return fail(error, "face needs at least .notdef");
    if (u16le(p + 12)) return fail(error, "reserved header field must be zero");
    const size_t cmap_off = u32le(p + 14), cmap_len = u32le(p + 18);
    const size_t adv_off = u32le(p + 22);
    const size_t out_off = u32le(p + 26);
    const size_t kern_off = u32le(p + 30), kern_len = u32le(p + 34);
    if (!span(length, cmap_off, cmap_len)) return fail(error, "cmap table outside blob");
    if (!span(length, adv_off, (size_t)glyphs * 2)) return fail(error, "advances table outside blob");
    if (!span(length, out_off, (size_t)glyphs * 8)) return fail(error, "outline directory outside blob");
    if (!span(length, kern_off, kern_len)) return fail(error, "kern table outside blob");
    /* Corrupt bytes rejected before any allocation past this point. */
    uint32_t crc = checksum_crc32_update(0, p, 38);
    crc = checksum_crc32_update(crc, p + 42, length - 42);
    if (crc != u32le(p + 38)) return fail(error, "CRC32 mismatch");
    Fnt1Face f = {.nglyphs = glyphs, .ascent = ascent, .descent = descent};
    f.glyphs = calloc(glyphs, sizeof(*f.glyphs));
    if (!f.glyphs) return fail(error, "glyph directory allocation failed");
    for (uint16_t i = 0; i < glyphs; ++i)
        f.glyphs[i].advance = u16le(p + adv_off + (size_t)i * 2);
    if (!decode_cmap(&f, p + cmap_off, cmap_len, error)) { fnt1_free(&f); return false; }
    for (uint16_t i = 0; i < glyphs; ++i) {
        const size_t off = u32le(p + out_off + (size_t)i * 8), nbytes = u32le(p + out_off + (size_t)i * 8 + 4);
        if (!span(length, off, nbytes)) { fnt1_free(&f); return fail(error, "outline record outside blob"); }
        if (!decode_glyph(&f.glyphs[i], p + off, nbytes, error)) { fnt1_free(&f); return false; }
    }
    if (!decode_kern(&f, p + kern_off, kern_len, error)) { fnt1_free(&f); return false; }
    fnt1_free(face);
    *face = f;
    return true;
}

static void w16le(unsigned char *p, uint16_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void w32le(unsigned char *p, uint32_t v) { w16le(p, (uint16_t)v); w16le(p + 2, (uint16_t)(v >> 16)); }

bool fnt1_build(const Fnt1Authored *src, Buffer *blob, char error[256])
{
    if (!src || !blob) return fail(error, "no authoring or blob");
    if (!src->nglyphs || !src->glyphs) return fail(error, "face needs at least .notdef");
    if (src->ascent <= src->descent) return fail(error, "ascender must exceed descender");
    if (src->ncmap && !src->cmap) return fail(error, "cmap count without entries");
    if (src->nkerns && !src->kerns) return fail(error, "kern count without entries");
    if (src->ncmap > SIZE_MAX / 8 || src->nkerns > UINT16_MAX) return fail(error, "table size overflow");
    /* Validate authoring with decoder-grade strictness before writing a byte. */
    uint32_t previous_scalar = 0;
    for (size_t i = 0; i < src->ncmap; ++i) {
        const uint32_t s = src->cmap[i].scalar;
        if (s > 0x10ffff || (s >= 0xd800 && s <= 0xdfff)) return fail(error, "cmap scalar outside Unicode scalar range");
        if (src->cmap[i].gid >= src->nglyphs) return fail(error, "cmap glyph outside face");
        if (i && s <= previous_scalar) return fail(error, "cmap scalars not strictly increasing");
        previous_scalar = s;
    }
    uint16_t pleft = 0, pright = 0;
    for (size_t i = 0; i < src->nkerns; ++i) {
        const uint16_t l = src->kerns[i].left, r = src->kerns[i].right;
        if (l >= src->nglyphs || r >= src->nglyphs) return fail(error, "kern pair outside face");
        if (i && (l < pleft || (l == pleft && r <= pright))) return fail(error, "kern pairs not strictly increasing");
        pleft = l;
        pright = r;
    }
    size_t outlines = 0;
    for (uint16_t i = 0; i < src->nglyphs; ++i) {
        const Fnt1AuthoredGlyph *g = &src->glyphs[i];
        if (!g->ncontours && !g->npoints) { outlines += 4; continue; }
        if (!g->ncontours || !g->npoints || !g->points || !g->ends) return fail(error, "outline contour/point count mismatch");
        uint16_t previous = 0;
        for (uint16_t c = 0; c < g->ncontours; ++c) {
            if (c && g->ends[c] <= previous) return fail(error, "unordered contour endpoints");
            if (g->ends[c] >= g->npoints) return fail(error, "contour endpoint outside points");
            previous = g->ends[c];
        }
        if (previous != g->npoints - 1) return fail(error, "last contour must end at the last point");
        for (uint16_t p = 0; p < g->npoints; ++p) {
            if (g->points[p].flags & 0xfc) return fail(error, "outline point reserved flag bits set");
            if ((g->points[p].flags & 2) && (g->points[p].flags & 1)) return fail(error, "cubic flag requires an off-curve point");
        }
        outlines += 4u + (size_t)g->ncontours * 2 + (size_t)g->npoints * 6;
    }
    if (outlines > UINT32_MAX) return fail(error, "outline payload size overflow");
    /* Exact-size-first layout, then a single fill. */
    const size_t dir = 42 + src->ncmap * 8 + (size_t)src->nglyphs * 2;
    const size_t records = dir + (size_t)src->nglyphs * 8;
    const size_t kern_at = records + outlines;
    const size_t total = kern_at + src->nkerns * 8;
    if (total > UINT32_MAX) return fail(error, "blob size overflow");
    unsigned char *p = malloc(total ? total : 1);
    if (!p) return fail(error, "blob allocation failed");
    memcpy(p, "FNT1", 4);
    w16le(p + 4, FNT1_VERSION);
    w16le(p + 6, (uint16_t)src->ascent);
    w16le(p + 8, (uint16_t)src->descent);
    w16le(p + 10, src->nglyphs);
    w16le(p + 12, 0);
    w32le(p + 14, 42);
    w32le(p + 18, (uint32_t)(src->ncmap * 8));
    w32le(p + 22, (uint32_t)(42 + src->ncmap * 8));
    w32le(p + 26, (uint32_t)dir);
    w32le(p + 30, (uint32_t)kern_at);
    w32le(p + 34, (uint32_t)(src->nkerns * 8));
    for (size_t i = 0; i < src->ncmap; ++i) {
        w32le(p + 42 + i * 8, src->cmap[i].scalar);
        w16le(p + 42 + i * 8 + 4, src->cmap[i].gid);
        w16le(p + 42 + i * 8 + 6, 0);
    }
    for (uint16_t i = 0; i < src->nglyphs; ++i)
        w16le(p + 42 + src->ncmap * 8 + (size_t)i * 2, src->glyphs[i].advance);
    size_t at = records;
    for (uint16_t i = 0; i < src->nglyphs; ++i) {
        const Fnt1AuthoredGlyph *g = &src->glyphs[i];
        w32le(p + dir + (size_t)i * 8, (uint32_t)at);
        const size_t head = at;
        w16le(p + at, g->ncontours);
        w16le(p + at + 2, g->npoints);
        at += 4;
        for (uint16_t c = 0; c < g->ncontours; ++c) { w16le(p + at, g->ends[c]); at += 2; }
        for (uint16_t n = 0; n < g->npoints; ++n) {
            w16le(p + at, (uint16_t)g->points[n].x);
            w16le(p + at + 2, (uint16_t)g->points[n].y);
            p[at + 4] = g->points[n].flags;
            p[at + 5] = 0;
            at += 6;
        }
        w32le(p + dir + (size_t)i * 8 + 4, (uint32_t)(at - head));
    }
    for (size_t i = 0; i < src->nkerns; ++i) {
        w16le(p + kern_at + i * 8, src->kerns[i].left);
        w16le(p + kern_at + i * 8 + 2, src->kerns[i].right);
        w16le(p + kern_at + i * 8 + 4, (uint16_t)src->kerns[i].adjust);
        w16le(p + kern_at + i * 8 + 6, 0);
    }
    uint32_t crc = checksum_crc32_update(0, p, 38);
    crc = checksum_crc32_update(crc, p + 42, total - 42);
    w32le(p + 38, crc);
    buffer_free(blob);
    blob->data = (char *)p;
    blob->len = total;
    blob->capacity = total;
    return true;
}

uint16_t fnt1_map(const Fnt1Face *f, uint32_t scalar)
{
    if (!f || !f->glyphs || scalar > 0x10ffff || (scalar >= 0xd800 && scalar <= 0xdfff)) return 0;
    size_t low = 0, high = f->ncmap;
    while (low < high) {
        const size_t mid = low + (high - low) / 2;
        if (scalar < f->cmap[mid].scalar) high = mid;
        else if (scalar > f->cmap[mid].scalar) low = mid + 1;
        else return f->cmap[mid].gid;
    }
    return 0;
}

double fnt1_advance(const Fnt1Face *f, uint16_t glyph, double em)
{
    if (!f || !f->glyphs || glyph >= f->nglyphs || !isfinite(em) || em <= 0) return 0;
    return f->glyphs[glyph].advance * em / (double)FNT1_UNITS;
}

double fnt1_kerning(const Fnt1Face *f, uint16_t left, uint16_t right, double em)
{
    if (!f || !f->glyphs || left >= f->nglyphs || right >= f->nglyphs || !isfinite(em) || em <= 0) return 0;
    size_t low = 0, high = f->nkerns;
    while (low < high) {
        const size_t mid = low + (high - low) / 2;
        const Fnt1KernEntry *k = &f->kerns[mid];
        if (left < k->left || (left == k->left && right < k->right)) high = mid;
        else if (left > k->left || (left == k->left && right > k->right)) low = mid + 1;
        else return k->adjust * em / (double)FNT1_UNITS;
    }
    return 0;
}

bool fnt1_bounds(const Fnt1Face *f, uint16_t glyph, Fnt1Bounds *box)
{
    if (!f || !f->glyphs || glyph >= f->nglyphs || !box) return false;
    const Fnt1Glyph *g = &f->glyphs[glyph];
    if (!g->npoints) {
        *box = (Fnt1Bounds){0, 0, 0, 0};
        return true;
    }
    int16_t x0 = g->points[0].x, y0 = g->points[0].y, x1 = x0, y1 = y0;
    for (uint16_t i = 1; i < g->npoints; ++i) {
        if (g->points[i].x < x0) x0 = g->points[i].x;
        if (g->points[i].y < y0) y0 = g->points[i].y;
        if (g->points[i].x > x1) x1 = g->points[i].x;
        if (g->points[i].y > y1) y1 = g->points[i].y;
    }
    *box = (Fnt1Bounds){x0 / (double)FNT1_UNITS, y0 / (double)FNT1_UNITS, x1 / (double)FNT1_UNITS, y1 / (double)FNT1_UNITS};
    return true;
}
