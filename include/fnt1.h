#ifndef APP_SHELL_FNT1_H
#define APP_SHELL_FNT1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "core.h"

/* First-party owned font container (whitepaper Phase C), shaped for embedding
 * rather than for interchange. What stays is the irreducible content of a
 * Latin text system (scalar map, advances, outlines, pair kerning,
 * ascender/descender, .notdef, integrity seal). What conventional formats
 * carry that we cut, with cause:
 *
 * - units_per_em: deleted. FNT1 units are fixed at 1000 per em, our rule.
 *   Variable units exist for interchange; we author and consume our own
 *   bytes. A future TTF->FNT1 converter quantizes once, explicitly.
 * - Bearings: deleted. No consumer reads LSB/RSB anywhere in the engine
 *   (verified); layout is advance-only and ink bounds derive exactly from
 *   outlines via fnt1_bounds. Advances carry the side space.
 * - Speculative extension tables: absent. Header layouts are version-gated;
 *   v2 will carry per-glyph motion programs (native kinetic type for our
 *   time system) and cell-geometry strikes (native to our cell engine)
 *   when those consumers ship — not before.
 * - Clock math (77/CRT/ternary) in glyph storage: rejected. Fonts are not
 *   temporal; the lattice has no consumer here. Native-ness that matters
 *   is renderer-authored outlines, cache-quantized keys, fabric materials.
 *
 * Y-up s16 coordinates stay: that is our own internal em-space convention
 * (font.c), not a foreignism. Compiled-in starter faces ship as C byte
 * arrays through this same decoder: one representation, one strict path.
 *
 * Layout v1 (little-endian, offsets from blob start):
 *
 *   Header (42 bytes):
 *     magic[4]      "FNT1"                                        @0
 *     version       1 (selects this layout)                       @4
 *     ascent        s16, > descent                              @6
 *     descent       s16                                          @8
 *     glyphs        u16, >= 1 (glyph 0 is .notdef)              @10
 *     reserved      0                                            @12
 *     cmap_offset, cmap_bytes      sorted entries: scalar u32, gid u16, pad u16  @14,@20
 *     advances_offset              glyphs * advance u16 (1/1000 em)             @22
 *     outlines_offset              glyph directory + outline data (below)       @26
 *     kern_offset, kern_bytes       sorted entries: left u16, right u16, adjust s16, pad u16  @30,@36
 *     crc32         over every blob byte EXCEPT these 4 (header field itself)   @38
 *
 *   Outline directory at outlines_offset:
 *     glyphs * { data_offset u32 (absolute), data_bytes u32 }
 *   Each outline record:
 *     contours u16, points u16
 *     contours * end_index u16 (ordered, last == points-1)
 *     points * { x s16, y s16 (Y up, 1/1000 em), flags u8, pad u8 }
 *       flags bit 0: on-curve (else quadratic off-curve: consecutive
 *         off-curve points imply an on-curve midpoint)
 *       flags bit 1: cubic (valid only when bit 0 is clear; spans run
 *         on, cubic-off, cubic-off, on and flatten by de Casteljau)
 *       bits 2..7: reserved, must be 0
 *     Empty glyphs (space): contours == 0, points == 0.
 *
 * Decode is strict and total: unknown version, bad magic, out-of-range
 * metrics, unordered tables, malformed spans, nonzero reserved bits, or
 * CRC mismatch fails with the face untouched. */

typedef struct {
    int16_t x, y; /* Y up, 1/1000 em */
    uint8_t flags;
} Fnt1Point;

typedef struct {
    Fnt1Point *points;
    uint16_t *ends;
    uint16_t contours, npoints;
    uint16_t advance; /* 1/1000 em, side space included */
} Fnt1Glyph;

typedef struct {
    uint32_t scalar;
    uint16_t gid;
} Fnt1CmapEntry;

typedef struct {
    uint16_t left, right;
    int16_t adjust; /* 1/1000 em */
} Fnt1KernEntry;

typedef struct {
    Fnt1Glyph *glyphs;
    Fnt1CmapEntry *cmap;
    Fnt1KernEntry *kerns;
    uint16_t nglyphs, nkerns;
    size_t ncmap;
    int16_t ascent, descent;
} Fnt1Face;

/* Ink bounds, unit-normalized (extrema of stored points divided by units;
 * exact: curves stay inside their control hull, so bounds hold for rendered
 * ink too). Empty glyphs report a zero box at the origin. */
typedef struct {
    double x0, y0, x1, y1;
} Fnt1Bounds;

/* Decode + validate + copy. The blob is never retained. */
bool fnt1_decode(Fnt1Face *face, const void *bytes, size_t length, char error[256]);
void fnt1_free(Fnt1Face *face);
/* Authoring form: tables (emitted by tools/ttf_to_fnt1.py) compiled to a
 * sealed blob. The builder enforces the same grammar as the decoder
 * (sorted tables, ordered ends, flag discipline, gid bounds), so authored
 * data can never produce a blob the decoder rejects. */
typedef struct {
    uint16_t advance;
    uint16_t npoints;
    const Fnt1Point *points;
    uint16_t ncontours;
    const uint16_t *ends;
} Fnt1AuthoredGlyph;
typedef struct {
    int16_t ascent, descent;
    uint16_t nglyphs;
    const Fnt1AuthoredGlyph *glyphs;
    size_t ncmap;
    const Fnt1CmapEntry *cmap;
    size_t nkerns;
    const Fnt1KernEntry *kerns;
} Fnt1Authored;
bool fnt1_build(const Fnt1Authored *src, Buffer *blob, char error[256]);
uint16_t fnt1_map(const Fnt1Face *face, uint32_t scalar);
double fnt1_advance(const Fnt1Face *face, uint16_t glyph, double em);
double fnt1_kerning(const Fnt1Face *face, uint16_t left, uint16_t right, double em);
bool fnt1_bounds(const Fnt1Face *face, uint16_t glyph, Fnt1Bounds *box);

#endif
