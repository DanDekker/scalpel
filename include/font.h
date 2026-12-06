#ifndef APP_SHELL_FONT_H
#define APP_SHELL_FONT_H
#include <stdbool.h>
#include "core.h"
#include "fnt1.h"
#include "raster.h"

typedef struct FontGlyph FontGlyph;
/* A glyph and its placement within a shaped cluster or cursive group,
 * in Y-up em units. sx/sy scale before translation; zero means one.
 * Positive finite scales retain contour winding. */
typedef struct { uint16_t glyph; double x,y,sx,sy; } FontComponent;
#define FONT_CACHE_MAX_GLYPHS 4096u
#define FONT_CACHE_MAX_BYTES (8u * 1024u * 1024u)
/* Outline point. Cubic spans run on, cubic-off, cubic-off, on and flatten
 * by de Casteljau; quad spans use implied-midpoint semantics for off-off
 * runs. Author rules (enforced fail-closed at flatten): cubic implies
 * off-curve, cubic spans are explicit (no wraparound, no implied
 * midpoints), and contours containing cubics start and end on-curve. */
typedef struct { double x,y; bool on,cubic; } FontPoint;
typedef struct {
    FontPoint *points;
    size_t count,capacity;
    size_t *ends,contours,end_capacity;
    double advance;
} FontOutline;
typedef struct {
    double xx,xy,yx,yy,x,y; /* affine map from em-space (Y up) to device pixels */
    double grade; /* horizontal optical expansion in device pixels */
} FontTransform;
typedef struct {
    FontPoint *points;
    size_t point_capacity;
    CoverageEdge *edges;
    size_t edge_count,edge_capacity;
    CoverageWork coverage;
} FontOutlineRenderer;
/* Owns its input bytes and reusable glyph coverage cache. No platform text,
 * FreeType, stb, font interpreter, or third-party rasterizer is used.
 * Every face is FNT1: decode runs once into fnt1 (the working copy) and
 * the blob stays in bytes (the provenance copy: loaded-checks and the
 * identity digest read one uniform field). */
typedef struct {
    Buffer bytes;
    Fnt1Face fnt1;
    uint16_t units, glyphs;
    int16_t ascent, descent;
    uint64_t generation; /* instance identity for layout invalidation on decode */
    FontGlyph *cache;
    size_t count, capacity;
    size_t *cache_index;
    size_t index_capacity;
    uint64_t cache_hits, rasterized;
    size_t cache_bytes, cache_limit, cache_byte_limit;
    uint64_t cache_evictions, cache_clock;
    CoverageWork coverage;
} FontFace;

/* Decodes one FNT1 blob. There is exactly one font format. */
bool font_decode(FontFace *face, const void *bytes, size_t length, char error[256]);
void font_free(FontFace *face);
/* Tighten the default 4096-entry / 8 MiB coverage/composition budget. Zero and limits
 * above the defaults are rejected. Evicts least recently used entries;
 * invalidates borrowed glyph pointers. Metadata/workspace are separate.
 * An individual glyph exceeding the byte budget fails before allocation. */
bool font_cache_set_limits(FontFace *face,size_t glyphs,size_t bytes,char error[256]);
uint16_t font_map(const FontFace *face, uint32_t scalar);
double font_advance(const FontFace *face, uint16_t glyph, double em);
double font_kerning(const FontFace *face,uint16_t left,uint16_t right,double em);
/* Owned, editable, normalized em-space geometry including off-curve controls
 * and contour endpoints. */
bool font_outline_extract(const FontFace *face,uint16_t glyph,FontOutline *outline,char error[256]);
/* Append to a valid outline, translated in normalized Y-up em space. Retains storage
 * and contour roles; does not change the caller's logical advance. This
 * lets a shaped cluster share one coverage integration and one effect. */
bool font_outline_append(const FontFace *face,uint16_t glyph,FontOutline *outline,double x,double y,char error[256]);
bool font_outline_valid(const FontOutline *outline);
bool font_outline_mix(FontOutline *output,const FontOutline *from,const FontOutline *to,double amount,char error[256]);
bool font_outline_flatten(FontOutline *output,const FontOutline *input,double tolerance,char error[256]);
bool font_outline_draw(FontOutlineRenderer *renderer,Raster *target,const FontOutline *outline,FontTransform transform,uint32_t color,char error[256]);
void font_outline_free(FontOutline *outline);
void font_outline_renderer_free(FontOutlineRenderer *renderer);
/* Nonzero winding, analytic pixel area integration, subpixel phase cache,
 * an optional optical grade, and an oblique shear in 1/64 px-per-px steps
 * (0 upright, at most 64). Shear anchors at the baseline: ink above it
 * leans right, advances never move. Returned cache pointers are borrowed:
 * any later prepare, trim, limit change, or decode may evict and move
 * them, so callers never retain across prepares and re-prepare per pass. */
const FontGlyph *font_prepare(FontFace *face, uint16_t glyph, double em,
                              unsigned phase_x, unsigned phase_y, bool grade, unsigned shear, char error[256]);
/* Continuous placement is quantized to 1/64 of a device pixel. Phase 64
 * is the rounding carry (fractional >= 63.5/64) and renders at +1 px. The
 * original quarter-phase entry point remains with its existing semantics. */
const FontGlyph *font_prepare_fractional(FontFace *face,uint16_t glyph,double em,double phase_x,double phase_y,bool grade,unsigned shear,char error[256]);
/* Integrate a complete cluster or cursive group once, including overlapping antialias
 * footprints. Shares the normal glyph LRU, byte budget and phase contract.
 * Components are copied on a miss; callers retain their own storage. */
const FontGlyph *font_prepare_components(FontFace *face,const FontComponent *components,size_t count,double em,double phase_x,double phase_y,bool grade,unsigned shear,char error[256]);
/* Reflect a cluster around half its base advance before shear and grade.
 * UAX #9 uses this for mirrored characters with no encoded counterpart.
 * Reflection participates in the same bounded coverage cache key. */
const FontGlyph *font_prepare_reflected(FontFace *face,const FontComponent *components,size_t count,double em,double phase_x,double phase_y,bool grade,unsigned shear,char error[256]);
void font_paint(Raster *target, const FontGlyph *glyph, int x, int baseline, uint32_t color);
/* Borrowed coverage bitmap for one
 * glyph at integer placement, for texture upload. Pointer is cache-
 * borrowed; do not retain across other prepares. x/y are the bitmap's
 * offset from the pen origin at the baseline (y is up-negative). */
typedef struct {
    int x, y, width, height;
    const unsigned char *alpha;
    double advance;
} FontGlyphBitmap;
bool font_glyph_bitmap(FontFace *face, uint16_t glyph, double em, FontGlyphBitmap *out, char error[256]);
/* Synthetic embolden for UI emphasis without a bold face: paints the cached
 * coverage twice with a 1px stem offset. Deterministic for fixed inputs. */
void font_paint_bold(Raster *target, const FontGlyph *glyph, int x, int baseline, uint32_t color);
#endif
