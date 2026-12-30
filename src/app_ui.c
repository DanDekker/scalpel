/* app_ui.c - gfx + immediate-mode widgets. 1P C99, SDL3 shim only. */
#include "app_ui.h"
#include "app_font_blob.h"
#include "shaders_spv.h"
#include "app_core.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <math.h>

/* ================= SDL_GPU backend =================
   One blended pipeline batches every primitive as triangles:
   solid quads sample a white atlas texel, glyph quads sample the
   glyph atlas, glass quads sample the blurred backdrop texture.
   Shaders are embedded MSL (Metal). SPIRV/DXIL builds need
   precompiled binaries - see README. */
typedef struct { float x, y, r, gg, b, a, u, v; } Vert;
typedef struct { int kind; int page; size_t start, count; } Batch; /* kind 0 atlas, 1 glass */
#define MAX_BATCHES 512
#define ATLAS_W 2048
#define ATLAS_H 1024
#define MAX_PAGES 4
typedef struct {
    SDL_Window *win;
    SDL_GPUGraphicsPipeline *pipe, *glass_pipe, *blur_pipe, *pipe_bd;
    SDL_GPUSampler *sampler;
    SDL_GPUTexture *pages[MAX_PAGES]; int page_count;
    int atlas_x, atlas_y, atlas_rowh;
    float white_u, white_v;
    Vert *verts; size_t vcount, vcap;
    Batch batches[MAX_BATCHES]; int bcount;
    Color clear;
    SDL_GPUTexture *bd_raw, *bd_blur; int bd_w, bd_h, bd_logical_w, bd_logical_h;
    int frame_w, frame_h;
    SDL_GPUBuffer *vbuf; size_t vbuf_cap;             /* persistent, grows only */
    SDL_GPUTransferBuffer *xfer; size_t xfer_cap;
} GpuState;

static const char *MSL_MAIN =
"#include <metal_stdlib>\nusing namespace metal;\n"
"struct U { float2 viewport; };\n"
"struct In { float2 pos [[attribute(0)]]; float4 col [[attribute(1)]]; float2 uv [[attribute(2)]]; };\n"
"struct Out { float4 clip [[position]]; float4 col; float2 uv; float2 screen; };\n"
"vertex Out vs_main(In in [[stage_in]], constant U &u [[buffer(0)]]) {\n"
"  Out o; float2 ndc = float2(in.pos.x / u.viewport.x * 2.0 - 1.0, 1.0 - in.pos.y / u.viewport.y * 2.0);\n"
"  o.clip = float4(ndc, 0, 1); o.col = in.col; o.uv = in.uv;\n"
"  o.screen = float2(ndc.x * 0.5 + 0.5, 0.5 - ndc.y * 0.5); return o; }\n"
"fragment float4 fs_main(Out in [[stage_in]], texture2d<float> tex [[texture(0)]], sampler smp [[sampler(0)]]) {\n"
"  return in.col * tex.sample(smp, in.uv); }\n"
"fragment float4 fs_glass(Out in [[stage_in]], texture2d<float> tex [[texture(0)]], sampler smp [[sampler(0)]]) {\n"
"  float4 bg = tex.sample(smp, in.screen);\n"
"  return float4(mix(bg.rgb, in.col.rgb, in.col.a), 1.0); }\n";
static const char *MSL_BLUR =
"#include <metal_stdlib>\nusing namespace metal;\n"
"struct U { float2 texel; };\n"
"struct Out { float4 clip [[position]]; float2 uv; };\n"
"vertex Out vs_blur(uint vid [[vertex_id]]) {\n"
"  float2 p = float2(float((vid << 1) & 2), float(vid & 2));\n"
"  Out o; o.clip = float4(p * 2.0 - 1.0, 0, 1); o.uv = float2(p.x, 1.0 - p.y); return o; }\n"
"fragment float4 fs_blur(Out in [[stage_in]], texture2d<float> tex [[texture(0)]], sampler smp [[sampler(0)]], constant U &u [[buffer(0)]]) {\n"
"  float4 c = tex.sample(smp, in.uv) * 0.227027;\n"
"  c += tex.sample(smp, in.uv + float2(u.texel.x, 0)) * 0.1945946;\n"
"  c += tex.sample(smp, in.uv - float2(u.texel.x, 0)) * 0.1945946;\n"
"  c += tex.sample(smp, in.uv + float2(0, u.texel.y)) * 0.1945946;\n"
"  c += tex.sample(smp, in.uv - float2(0, u.texel.y)) * 0.1945946;\n"
"  c += tex.sample(smp, in.uv + float2(u.texel.x, u.texel.y) * 0.5) * 0.068;\n"
"  c += tex.sample(smp, in.uv - float2(u.texel.x, u.texel.y) * 0.5) * 0.068;\n"
"  c += tex.sample(smp, in.uv + float2(u.texel.x, -u.texel.y) * 0.5) * 0.068;\n"
"  c += tex.sample(smp, in.uv - float2(u.texel.x, -u.texel.y) * 0.5) * 0.068;\n"
"  return c; }\n";

static GpuState *GS(Gfx *g) { return (GpuState *)g->gpu; }
static void batch_push(Gfx *g, int kind, int page, Vert v) {
    GpuState *s = GS(g);
    if (!s) return;
    if (s->bcount == 0 || s->batches[s->bcount - 1].kind != kind || s->batches[s->bcount - 1].page != page) {
        if (s->bcount >= MAX_BATCHES) return;
        s->batches[s->bcount].kind = kind; s->batches[s->bcount].page = page;
        s->batches[s->bcount].start = s->vcount; s->batches[s->bcount].count = 0;
        s->bcount++;
    }
    if (s->vcount >= s->vcap) {
        size_t nc = s->vcap ? s->vcap * 2 : 8192;
        Vert *nv;
        if (nc < s->vcap || nc > SIZE_MAX / sizeof(Vert)) return; /* doubling wrapped */
        nv = (Vert *)realloc(s->verts, nc * sizeof(Vert));
        if (!nv) return;
        s->verts = nv; s->vcap = nc;
    }
    s->verts[s->vcount++] = v;
    s->batches[s->bcount - 1].count++;
}
static Vert vert_make(float x, float y, Color c, float u, float v) {
    Vert t; t.x = x; t.y = y; t.r = c.r / 255.0f; t.gg = c.g / 255.0f; t.b = c.b / 255.0f; t.a = c.a / 255.0f; t.u = u; t.v = v; return t;
}
static void quad(Gfx *g, Rect r, Color c, float u0, float v0, float u1, float v1, int kind, int page) {
    GpuState *s = GS(g); if (!s || r.w <= 0 || r.h <= 0) return;
    float x0 = r.x, y0 = r.y, x1 = r.x + r.w, y1 = r.y + r.h;
    batch_push(g, kind, page, vert_make(x0, y0, c, u0, v0));
    batch_push(g, kind, page, vert_make(x1, y0, c, u1, v0));
    batch_push(g, kind, page, vert_make(x1, y1, c, u1, v1));
    batch_push(g, kind, page, vert_make(x0, y0, c, u0, v0));
    batch_push(g, kind, page, vert_make(x1, y1, c, u1, v1));
    batch_push(g, kind, page, vert_make(x0, y1, c, u0, v1));
}
static void quad_white(Gfx *g, Rect r, Color c) {
    GpuState *s = GS(g); if (!s) return;
    quad(g, r, c, s->white_u, s->white_v, s->white_u, s->white_v, 0, 0);
}
void gfx_set_color(Gfx *g, Color c) { (void)g; (void)c; /* batch carries color per-vertex */ }
void gfx_clear(Gfx *g, Color c) { GpuState *s = GS(g); if (s) s->clear = c; }
void gfx_fill_rect(Gfx *g, Rect r, Color c) { if (r.w > 0 && r.h > 0) quad_white(g, r, c); }
void gfx_stroke_rect(Gfx *g, Rect r, Color c, int width) {
    int i;
    for (i = 0; i < width; i++) {
        Rect o = rect_make(r.x + i, r.y + i, r.w - 2 * i, r.h - 2 * i);
        if (o.w <= 0 || o.h <= 0) break;
        gfx_fill_rect(g, rect_make(o.x, o.y, o.w, 1), c);
        gfx_fill_rect(g, rect_make(o.x, o.y + o.h - 1, o.w, 1), c);
        gfx_fill_rect(g, rect_make(o.x, o.y, 1, o.h), c);
        gfx_fill_rect(g, rect_make(o.x + o.w - 1, o.y, 1, o.h), c);
    }
}
/* rounded-rect outline, shared by fills and strokes. Segments scale
   with radius (~1 per 1.2px of arc) so corners stay round at any size
   instead of faceting into visible chords. */
#define RR_MAX_PTS 96
static int rounded_seg_for(float rad) {
    int seg = rad <= 2 ? 3 : (int)(rad * 0.9f) + 3;
    return seg > 20 ? 20 : seg;
}
static int rounded_pts_seg(Rect r, float rad, float pts[][2], int seg) {
    int n = 0, c;
    float cx[4], cy[4];
    if (rad > r.w / 2) rad = r.w / 2;
    if (rad > r.h / 2) rad = r.h / 2;
    if (rad < 0) rad = 0;
    cx[0] = r.x + r.w - rad; cy[0] = r.y + rad;
    cx[1] = r.x + r.w - rad; cy[1] = r.y + r.h - rad;
    cx[2] = r.x + rad;       cy[2] = r.y + r.h - rad;
    cx[3] = r.x + rad;       cy[3] = r.y + rad;
    for (c = 0; c < 4; c++) {
        int i;
        for (i = 0; i <= seg; i++) {
            float a = (float)(-90 + c * 90) + (float)i / seg * 90.0f;
            float ra = a * 3.14159265f / 180.0f;
            pts[n][0] = cx[c] + cosf(ra) * rad;
            pts[n][1] = cy[c] + sinf(ra) * rad;
            n++;
        }
    }
    return n;
}
static int rounded_pts(Rect r, int rad, float pts[][2]) {
    return rounded_pts_seg(r, (float)rad, pts, rounded_seg_for((float)rad));
}
static void rounded_fan(Gfx *g, Rect r, Color fill, int rad, int kind);
static void fill_rounded_solid(Gfx *g, Rect r, Color fill, int rad) {
    rounded_fan(g, r, fill, rad, 0);
}
static void rounded_fan(Gfx *g, Rect r, Color fill, int rad, int kind) {
    float pts[RR_MAX_PTS][2]; int n, k;
    if (!GS(g) || r.w <= 0 || r.h <= 0) return;
    if (rad > (int)r.w / 2) rad = (int)r.w / 2;
    if (rad > (int)r.h / 2) rad = (int)r.h / 2;
    if (rad <= 0) {
        if (kind == 1) quad(g, r, fill, 0, 0, 0, 0, 1, 0);
        else gfx_fill_rect(g, r, fill);
        return;
    }
    n = rounded_pts(r, rad, pts);
    {
        float mx = r.x + r.w / 2, my = r.y + r.h / 2;
        GpuState *s = GS(g);
        for (k = 0; k < n; k++) {
            int k2 = (k + 1) % n;
            batch_push(g, kind, 0, vert_make(mx, my, fill, s->white_u, s->white_v));
            batch_push(g, kind, 0, vert_make(pts[k][0], pts[k][1], fill, s->white_u, s->white_v));
            batch_push(g, kind, 0, vert_make(pts[k2][0], pts[k2][1], fill, s->white_u, s->white_v));
        }
    }
}
void gfx_fill_rounded(Gfx *g, Rect r, Color fill, Color border, int radius) {
    int rad = radius;
    if (rad > (int)r.w / 2) rad = (int)r.w / 2;
    if (rad > (int)r.h / 2) rad = (int)r.h / 2;
    if (rad <= 0) {
        gfx_fill_rect(g, r, fill);
        if (border.a) gfx_stroke_rect(g, r, border, 1);
        return;
    }
    if (border.a) {
        fill_rounded_solid(g, r, border, rad);
        fill_rounded_solid(g, rect_inset(r, 1), fill, rad - 1);
    } else {
        fill_rounded_solid(g, r, fill, rad);
    }
}
void gfx_stroke_rounded(Gfx *g, Rect r, Color c, int radius) {
    /* True 1px ring mesh: outer outline (+0.5px) and inner outline
       (-0.5px) share one angular sampling and are triangulated as a
       closed band, so the rim is continuous at every join. */
    float po[RR_MAX_PTS][2], pi[RR_MAX_PTS][2];
    int n, k, seg;
    GpuState *s = GS(g);
    if (!s || r.w <= 0 || r.h <= 0) return;
    if (radius > (int)r.w / 2) radius = (int)r.w / 2;
    if (radius > (int)r.h / 2) radius = (int)r.h / 2;
    if (radius <= 0) { gfx_stroke_rect(g, r, c, 1); return; }
    seg = rounded_seg_for(radius + 0.5f);
    n = rounded_pts_seg(rect_make(r.x - 0.5f, r.y - 0.5f, r.w + 1, r.h + 1), radius + 0.5f, po, seg);
    rounded_pts_seg(rect_make(r.x + 0.5f, r.y + 0.5f, r.w - 1, r.h - 1), radius - 0.5f, pi, seg);
    for (k = 0; k < n; k++) {
        int k2 = (k + 1) % n;
        batch_push(g, 0, 0, vert_make(po[k][0], po[k][1], c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(po[k2][0], po[k2][1], c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(pi[k2][0], pi[k2][1], c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(po[k][0], po[k][1], c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(pi[k2][0], pi[k2][1], c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(pi[k][0], pi[k][1], c, s->white_u, s->white_v));
    }
}
void gfx_glass_panel(Gfx *g, Rect r, int radius) {
    /* Liquid glass: shader samples the blurred backdrop (fs_glass),
       tinted by the panel color; rim + specular drawn over it. */
    Theme *th = &g->theme;
    GpuState *s = GS(g);
    Color tint = color_with_alpha(th->bg_panel, 90); /* mostly backdrop: glass, not a new shade */
    if (s && s->bd_blur) {
        rounded_fan(g, r, tint, radius, 1);
    } else {
        gfx_fill_rounded(g, r, color_with_alpha(th->bg_panel, 205), color_rgba(0,0,0,0), radius);
    }
    /* specular: brightest at the top edge, fading down + floor bounce.
       Always white - a light reflection, not a text tone, in both modes */
    gfx_fill_rect(g, rect_make(r.x + radius, r.y + 1, r.w - 2 * radius, 1), color_rgba(255, 255, 255, 72));
    gfx_fill_rect(g, rect_make(r.x + radius, r.y + 2, r.w - 2 * radius, 1), color_rgba(255, 255, 255, 36));
    gfx_fill_rect(g, rect_make(r.x + radius, r.y + 3, r.w - 2 * radius, 1), color_rgba(255, 255, 255, 16));
    gfx_fill_rect(g, rect_make(r.x + radius, r.y + r.h - 2, r.w - 2 * radius, 1), color_rgba(255, 255, 255, 20));
    /* true 1px rim (the old border-fill repainted the whole panel) */
    gfx_stroke_rounded(g, rect_inset(r, 0.5f), color_with_alpha(th->border_strong, 140), radius);
}
void gfx_canvas(Gfx *g, int w, int h) {
    /* Three-stop falloff: panel at the top (matches menu bar + title
       bar), through the canvas tone, to a deeper floor tone at the
       bottom. Per-vertex colors interpolate per pixel on the GPU -
       no band steps. The floor stop keeps the sheet from feeling
       like a flat fill on tall windows. */
    Theme *th = &g->theme;
    GpuState *s = GS(g);
    Color top = th->bg_panel, mid = th->bg_canvas;
    Color bot = color_mix(th->bg_canvas, th->border, 0.45f);
    float y0 = 0.0f, y1 = (float)h * 0.42f, y2 = (float)h;
    if (!s || w <= 0 || h <= 0) return;
    batch_push(g, 0, 0, vert_make(0, y0, top, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make((float)w, y0, top, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make((float)w, y1, mid, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make(0, y0, top, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make((float)w, y1, mid, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make(0, y1, mid, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make(0, y1, mid, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make((float)w, y1, mid, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make((float)w, y2, bot, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make(0, y1, mid, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make((float)w, y2, bot, s->white_u, s->white_v));
    batch_push(g, 0, 0, vert_make(0, y2, bot, s->white_u, s->white_v));
}
void gfx_line(Gfx *g, int x0, int y0, int x1, int y1, Color c) {
    /* 1px quad along the segment */
    float dx = (float)(x1 - x0), dy = (float)(y1 - y0);
    float len = sqrtf(dx * dx + dy * dy);
    float nx, ny;
    if (!GS(g)) return;
    if (len < 0.001f) { gfx_fill_rect(g, rect_make((float)x0, (float)y0, 1, 1), c); return; }
    nx = -dy / len * 0.5f; ny = dx / len * 0.5f;
    {
        GpuState *s = GS(g);
        batch_push(g, 0, 0, vert_make(x0 + nx, y0 + ny, c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(x1 + nx, y1 + ny, c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(x1 - nx, y1 - ny, c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(x0 + nx, y0 + ny, c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(x1 - nx, y1 - ny, c, s->white_u, s->white_v));
        batch_push(g, 0, 0, vert_make(x0 - nx, y0 - ny, c, s->white_u, s->white_v));
    }
}

/* ---- GPU init / upload / present ---- */
static SDL_GPUShader *make_shader(SDL_GPUDevice *dev, SDL_GPUShaderFormat fmt, const void *code, size_t size, SDL_GPUShaderStage stage, const char *entry, Uint32 samplers, Uint32 uniforms) {
    SDL_GPUShaderCreateInfo ci; memset(&ci, 0, sizeof ci);
    ci.code = (const Uint8 *)code; ci.code_size = size;
    ci.entrypoint = entry; ci.format = fmt;
    ci.stage = stage; ci.num_samplers = samplers; ci.num_uniform_buffers = uniforms;
    return SDL_CreateGPUShader(dev, &ci);
}
static SDL_GPUGraphicsPipeline *make_pipe(SDL_GPUDevice *dev, SDL_GPUShader *vs, SDL_GPUShader *fs, bool vertex_input, SDL_GPUTextureFormat fmt) {
    SDL_GPUGraphicsPipelineCreateInfo ci; memset(&ci, 0, sizeof ci);
    SDL_GPUColorTargetDescription ct; memset(&ct, 0, sizeof ct);
    SDL_GPUVertexBufferDescription vb; SDL_GPUVertexAttribute at[3];
    ct.format = fmt; ct.blend_state.enable_blend = true;
    ct.blend_state.src_color_blendfactor = SDL_GPU_BLENDFACTOR_SRC_ALPHA;
    ct.blend_state.dst_color_blendfactor = SDL_GPU_BLENDFACTOR_ONE_MINUS_SRC_ALPHA;
    ct.blend_state.color_blend_op = SDL_GPU_BLENDOP_ADD;
    ct.blend_state.src_alpha_blendfactor = SDL_GPU_BLENDFACTOR_ONE;
    ct.blend_state.dst_alpha_blendfactor = SDL_GPU_BLENDFACTOR_ONE_MINUS_SRC_ALPHA;
    ct.blend_state.alpha_blend_op = SDL_GPU_BLENDOP_ADD;
    ci.vertex_shader = vs; ci.fragment_shader = fs;
    ci.primitive_type = SDL_GPU_PRIMITIVETYPE_TRIANGLELIST;
    ci.target_info.color_target_descriptions = &ct; ci.target_info.num_color_targets = 1;
    ci.rasterizer_state.fill_mode = SDL_GPU_FILLMODE_FILL;
    ci.rasterizer_state.cull_mode = SDL_GPU_CULLMODE_NONE;
    if (vertex_input) {
        memset(&vb, 0, sizeof vb); vb.slot = 0; vb.pitch = sizeof(Vert); vb.input_rate = SDL_GPU_VERTEXINPUTRATE_VERTEX;
        memset(at, 0, sizeof at);
        at[0].location = 0; at[0].format = SDL_GPU_VERTEXELEMENTFORMAT_FLOAT2; at[0].offset = 0;
        at[1].location = 1; at[1].format = SDL_GPU_VERTEXELEMENTFORMAT_FLOAT4; at[1].offset = 8;
        at[2].location = 2; at[2].format = SDL_GPU_VERTEXELEMENTFORMAT_FLOAT2; at[2].offset = 24;
        ci.vertex_input_state.vertex_buffer_descriptions = &vb; ci.vertex_input_state.num_vertex_buffers = 1;
        ci.vertex_input_state.vertex_attributes = at; ci.vertex_input_state.num_vertex_attributes = 3;
    }
    return SDL_CreateGPUGraphicsPipeline(dev, &ci);
}
static bool gpu_upload(Gfx *g, SDL_GPUTexture *tex, int dx, int dy, int w, int h, const void *data, size_t bytes) {
    SDL_GPUDevice *dev = g->dev;
    SDL_GPUTransferBuffer *tb = SDL_CreateGPUTransferBuffer(dev, &(SDL_GPUTransferBufferCreateInfo){ SDL_GPU_TRANSFERBUFFERUSAGE_UPLOAD, (Uint32)bytes, 0 });
    void *map; SDL_GPUCommandBuffer *cmd; SDL_GPUCopyPass *cp;
    if (!tb) return false;
    map = SDL_MapGPUTransferBuffer(dev, tb, false);
    if (!map) { SDL_ReleaseGPUTransferBuffer(dev, tb); return false; }
    memcpy(map, data, bytes); SDL_UnmapGPUTransferBuffer(dev, tb);
    cmd = SDL_AcquireGPUCommandBuffer(dev); if (!cmd) { SDL_ReleaseGPUTransferBuffer(dev, tb); return false; }
    cp = SDL_BeginGPUCopyPass(cmd);
    SDL_UploadToGPUTexture(cp, &(SDL_GPUTextureTransferInfo){ tb, 0, (Uint32)w, (Uint32)h },
                           &(SDL_GPUTextureRegion){ tex, 0, 0, (Uint32)dx, (Uint32)dy, 0, (Uint32)w, (Uint32)h, 1 }, false);
    SDL_EndGPUCopyPass(cp);
    SDL_SubmitGPUCommandBuffer(cmd);
    SDL_ReleaseGPUTransferBuffer(dev, tb);
    return true;
}
static SDL_GPUTexture *new_atlas_page(Gfx *g) {
    GpuState *s = GS(g);
    SDL_GPUTexture *t;
    if (s->page_count >= MAX_PAGES) return NULL;
    t = SDL_CreateGPUTexture(g->dev, &(SDL_GPUTextureCreateInfo){
        SDL_GPU_TEXTURETYPE_2D, SDL_GPU_TEXTUREFORMAT_R8G8B8A8_UNORM, SDL_GPU_TEXTUREUSAGE_SAMPLER,
        ATLAS_W, ATLAS_H, 1, 1, SDL_GPU_SAMPLECOUNT_1, 0 });
    if (!t) return NULL;
    {
        uint8_t white[8 * 8 * 4]; int i;
        for (i = 0; i < 64; i++) { white[i*4]=255; white[i*4+1]=255; white[i*4+2]=255; white[i*4+3]=255; }
        gpu_upload(g, t, 0, 0, 8, 8, white, sizeof white);
    }
    s->pages[s->page_count++] = t;
    s->atlas_x = 10; s->atlas_y = 0; s->atlas_rowh = 0;
    s->white_u = 4.0f / ATLAS_W; s->white_v = 4.0f / ATLAS_H;
    return t;
}
bool gfx_gpu_init(Gfx *g, SDL_Window *win) {
    GpuState *s = NULL;
    SDL_GPUShader *vs = NULL, *fs = NULL, *fsg = NULL, *vsb = NULL, *fsb = NULL;
    bool claimed = false;
    SDL_GPUTextureFormat fmt;
    {
        /* APP_SHELL_GPU_DRIVER=vulkan|metal|direct3d12 forces a driver
           (used to runtime-test the SPIR-V path via MoltenVK on macOS). */
        SDL_PropertiesID props = SDL_CreateProperties();
        const char *force = getenv("APP_SHELL_GPU_DRIVER");
        SDL_SetBooleanProperty(props, SDL_PROP_GPU_DEVICE_CREATE_SHADERS_SPIRV_BOOLEAN, true);
        SDL_SetBooleanProperty(props, SDL_PROP_GPU_DEVICE_CREATE_SHADERS_MSL_BOOLEAN, true);
        if (force && force[0]) {
            SDL_SetStringProperty(props, SDL_PROP_GPU_DEVICE_CREATE_NAME_STRING, force);
            LOGI("forcing GPU driver: %s", force);
        }
        g->dev = SDL_CreateGPUDeviceWithProperties(props);
        SDL_DestroyProperties(props);
    }
    if (!g->dev) { LOGE("GPU device: %s", SDL_GetError()); return false; }
    if (!SDL_ClaimWindowForGPUDevice(g->dev, win)) { LOGE("claim window: %s", SDL_GetError()); goto fail; }
    claimed = true;
    /* bleeding-edge pacing: mailbox (low-latency) where offered, else vsync */
    if (SDL_WindowSupportsGPUPresentMode(g->dev, win, SDL_GPU_PRESENTMODE_MAILBOX)) {
        SDL_SetGPUSwapchainParameters(g->dev, win, SDL_GPU_SWAPCHAINCOMPOSITION_SDR, SDL_GPU_PRESENTMODE_MAILBOX);
        LOGI("present mode: MAILBOX");
    } else {
        LOGI("present mode: VSYNC");
    }
    s = (GpuState *)calloc(1, sizeof(GpuState));
    if (!s) { LOGE("gpu state: out of memory"); goto fail; }
    g->gpu = s; s->win = win;
    s->clear = color_rgba(0, 0, 0, 0);
    fmt = SDL_GetGPUSwapchainTextureFormat(g->dev, win);
    {
        /* All-OS selection: MSL source on Metal, SPIR-V on Vulkan.
           Device was created with both formats requested. */
        SDL_GPUShaderFormat supported = SDL_GetGPUShaderFormats(g->dev);
        if (supported & SDL_GPU_SHADERFORMAT_MSL) {
            vs = make_shader(g->dev, SDL_GPU_SHADERFORMAT_MSL, MSL_MAIN, strlen(MSL_MAIN), SDL_GPU_SHADERSTAGE_VERTEX, "vs_main", 0, 1);
            fs = make_shader(g->dev, SDL_GPU_SHADERFORMAT_MSL, MSL_MAIN, strlen(MSL_MAIN), SDL_GPU_SHADERSTAGE_FRAGMENT, "fs_main", 1, 0);
            fsg = make_shader(g->dev, SDL_GPU_SHADERFORMAT_MSL, MSL_MAIN, strlen(MSL_MAIN), SDL_GPU_SHADERSTAGE_FRAGMENT, "fs_glass", 1, 0);
            vsb = make_shader(g->dev, SDL_GPU_SHADERFORMAT_MSL, MSL_BLUR, strlen(MSL_BLUR), SDL_GPU_SHADERSTAGE_VERTEX, "vs_blur", 0, 0);
            fsb = make_shader(g->dev, SDL_GPU_SHADERFORMAT_MSL, MSL_BLUR, strlen(MSL_BLUR), SDL_GPU_SHADERSTAGE_FRAGMENT, "fs_blur", 1, 1);
            LOGI("shader format: MSL (Metal)");
        } else if (supported & SDL_GPU_SHADERFORMAT_SPIRV) {
            vs = make_shader(g->dev, SDL_GPU_SHADERFORMAT_SPIRV, SHADER_MAIN_VERT_SPV, SHADER_MAIN_VERT_SPV_LEN, SDL_GPU_SHADERSTAGE_VERTEX, "main", 0, 1);
            fs = make_shader(g->dev, SDL_GPU_SHADERFORMAT_SPIRV, SHADER_MAIN_FRAG_SPV, SHADER_MAIN_FRAG_SPV_LEN, SDL_GPU_SHADERSTAGE_FRAGMENT, "main", 1, 0);
            fsg = make_shader(g->dev, SDL_GPU_SHADERFORMAT_SPIRV, SHADER_GLASS_FRAG_SPV, SHADER_GLASS_FRAG_SPV_LEN, SDL_GPU_SHADERSTAGE_FRAGMENT, "main", 1, 0);
            vsb = make_shader(g->dev, SDL_GPU_SHADERFORMAT_SPIRV, SHADER_BLUR_VERT_SPV, SHADER_BLUR_VERT_SPV_LEN, SDL_GPU_SHADERSTAGE_VERTEX, "main", 0, 0);
            fsb = make_shader(g->dev, SDL_GPU_SHADERFORMAT_SPIRV, SHADER_BLUR_FRAG_SPV, SHADER_BLUR_FRAG_SPV_LEN, SDL_GPU_SHADERSTAGE_FRAGMENT, "main", 1, 1);
            LOGI("shader format: SPIR-V (Vulkan)");
        } else {
            LOGE("no supported shader format (0x%x)", (unsigned)supported);
            goto fail;
        }
    }
    if (!vs || !fs || !fsg || !vsb || !fsb) { LOGE("shader compile: %s", SDL_GetError()); goto fail; }
    s->pipe = make_pipe(g->dev, vs, fs, true, fmt);
    s->glass_pipe = make_pipe(g->dev, vs, fsg, true, fmt);
    /* offscreen backdrop textures are RGBA8 regardless of swapchain format */
    s->pipe_bd = make_pipe(g->dev, vs, fs, true, SDL_GPU_TEXTUREFORMAT_R8G8B8A8_UNORM);
    s->blur_pipe = make_pipe(g->dev, vsb, fsb, false, SDL_GPU_TEXTUREFORMAT_R8G8B8A8_UNORM);
    /* pipelines own their shader references: release the shader objects */
    if (vs) SDL_ReleaseGPUShader(g->dev, vs); vs = NULL;
    if (fs) SDL_ReleaseGPUShader(g->dev, fs); fs = NULL;
    if (fsg) SDL_ReleaseGPUShader(g->dev, fsg); fsg = NULL;
    if (vsb) SDL_ReleaseGPUShader(g->dev, vsb); vsb = NULL;
    if (fsb) SDL_ReleaseGPUShader(g->dev, fsb); fsb = NULL;
    if (!s->pipe || !s->glass_pipe || !s->blur_pipe || !s->pipe_bd) { LOGE("pipeline: %s", SDL_GetError()); goto fail; }
    {
        SDL_GPUSamplerCreateInfo sc; memset(&sc, 0, sizeof sc);
        sc.min_filter = SDL_GPU_FILTER_LINEAR; sc.mag_filter = SDL_GPU_FILTER_LINEAR;
        sc.mipmap_mode = SDL_GPU_SAMPLERMIPMAPMODE_LINEAR;
        sc.address_mode_u = sc.address_mode_v = sc.address_mode_w = SDL_GPU_SAMPLERADDRESSMODE_CLAMP_TO_EDGE;
        sc.max_lod = 1000.0f;
        sc.enable_anisotropy = true; sc.max_anisotropy = 4.0f;
        s->sampler = SDL_CreateGPUSampler(g->dev, &sc);
    }
    if (!new_atlas_page(g)) { LOGE("atlas: %s", SDL_GetError()); goto fail; }
    LOGI("SDL_GPU backend ready (format %d)", (int)fmt);
    return true;
fail: /* release everything created so far; safe for partially-built state */
    if (vs) SDL_ReleaseGPUShader(g->dev, vs);
    if (fs) SDL_ReleaseGPUShader(g->dev, fs);
    if (fsg) SDL_ReleaseGPUShader(g->dev, fsg);
    if (vsb) SDL_ReleaseGPUShader(g->dev, vsb);
    if (fsb) SDL_ReleaseGPUShader(g->dev, fsb);
    if (s) {
        if (s->pipe) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->pipe);
        if (s->glass_pipe) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->glass_pipe);
        if (s->pipe_bd) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->pipe_bd);
        if (s->blur_pipe) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->blur_pipe);
        if (s->sampler) SDL_ReleaseGPUSampler(g->dev, s->sampler);
        free(s->verts);
        free(s);
        g->gpu = NULL;
    }
    if (claimed) SDL_ReleaseWindowFromGPUDevice(g->dev, win);
    if (g->dev) { SDL_DestroyGPUDevice(g->dev); g->dev = NULL; }
    return false;
}
void gfx_gpu_shutdown(Gfx *g) {
    GpuState *s = GS(g); int i;
    if (!s) return;
    if (s->bd_raw) SDL_ReleaseGPUTexture(g->dev, s->bd_raw);
    if (s->bd_blur) SDL_ReleaseGPUTexture(g->dev, s->bd_blur);
    for (i = 0; i < s->page_count; i++) SDL_ReleaseGPUTexture(g->dev, s->pages[i]);
    if (s->pipe_bd) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->pipe_bd);
    if (s->pipe) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->pipe);
    if (s->glass_pipe) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->glass_pipe);
    if (s->blur_pipe) SDL_ReleaseGPUGraphicsPipeline(g->dev, s->blur_pipe);
    if (s->sampler) SDL_ReleaseGPUSampler(g->dev, s->sampler);
    if (s->vbuf) SDL_ReleaseGPUBuffer(g->dev, s->vbuf);
    if (s->xfer) SDL_ReleaseGPUTransferBuffer(g->dev, s->xfer);
    if (s->win) SDL_ReleaseWindowFromGPUDevice(g->dev, s->win);
    free(s->verts); free(s);
    g->gpu = NULL;
    if (g->dev) { SDL_DestroyGPUDevice(g->dev); g->dev = NULL; }
}
void gfx_frame_begin(Gfx *g, int w, int h) {
    GpuState *s = GS(g);
    g->view_w = w; g->view_h = h;
    if (s) { s->vcount = 0; s->bcount = 0; s->frame_w = w; s->frame_h = h; }
}
/* upload CPU verts into the persistent GPU buffer (grows only) */
static SDL_GPUBuffer *upload_verts(Gfx *g, SDL_GPUCommandBuffer *cmd) {
    GpuState *s = GS(g);
    size_t bytes = s->vcount * sizeof(Vert);
    if (bytes == 0) return NULL;
    if (!s->xfer || s->xfer_cap < bytes) {
        if (s->xfer) SDL_ReleaseGPUTransferBuffer(g->dev, s->xfer);
        if (s->vbuf) SDL_ReleaseGPUBuffer(g->dev, s->vbuf);
        s->xfer_cap = s->vbuf_cap = bytes * 2;
        s->xfer = SDL_CreateGPUTransferBuffer(g->dev, &(SDL_GPUTransferBufferCreateInfo){ SDL_GPU_TRANSFERBUFFERUSAGE_UPLOAD, (Uint32)s->xfer_cap, 0 });
        s->vbuf = SDL_CreateGPUBuffer(g->dev, &(SDL_GPUBufferCreateInfo){ SDL_GPU_BUFFERUSAGE_VERTEX, (Uint32)s->vbuf_cap, 0 });
        if (!s->xfer || !s->vbuf) return NULL;
    }
    {
        void *map = SDL_MapGPUTransferBuffer(g->dev, s->xfer, false);
        SDL_GPUCopyPass *cp;
        if (!map) return NULL;
        memcpy(map, s->verts, bytes);
        SDL_UnmapGPUTransferBuffer(g->dev, s->xfer);
        cp = SDL_BeginGPUCopyPass(cmd);
        if (!cp) return NULL;
        SDL_UploadToGPUBuffer(cp, &(SDL_GPUTransferBufferLocation){ s->xfer, 0 }, &(SDL_GPUBufferRegion){ s->vbuf, 0, (Uint32)bytes }, false);
        SDL_EndGPUCopyPass(cp);
    }
    return s->vbuf;
}
/* flush the CPU batch into target: copy pass FIRST, then render pass */
static void flush_batch(Gfx *g, SDL_GPUCommandBuffer *cmd, SDL_GPUTexture *target, int tw, int th) {
    (void)tw; (void)th;
    GpuState *s = GS(g);
    SDL_GPUBuffer *vb = NULL;
    SDL_GPURenderPass *rp;
    SDL_GPUColorTargetInfo ct;
    /* tight linear-blur weights: 2 axis taps + 4 diagonal taps (normalised) */
    {
    const float wc = 0.227027f, w1 = 0.1945946f, wd = 0.154f;
    float sum = wc + 4 * w1 + 4 * wd;
    (void)sum;
    }
    (void)tw; (void)th;
    vb = upload_verts(g, cmd);
    memset(&ct, 0, sizeof ct);
    ct.texture = target;
    ct.load_op = SDL_GPU_LOADOP_CLEAR;
    ct.store_op = SDL_GPU_STOREOP_STORE;
    ct.clear_color = (SDL_FColor){ s->clear.r / 255.0f, s->clear.g / 255.0f, s->clear.b / 255.0f, s->clear.a / 255.0f };
    rp = SDL_BeginGPURenderPass(cmd, &ct, 1, NULL);
    if (rp) {
        float vp[2] = { (float)s->frame_w, (float)s->frame_h };
        int bi;
        SDL_PushGPUVertexUniformData(cmd, 0, vp, sizeof vp);
        if (vb) {
            SDL_BindGPUVertexBuffers(rp, 0, &(SDL_GPUBufferBinding){ vb, 0 }, 1);
            for (bi = 0; bi < s->bcount; bi++) {
                Batch *b = &s->batches[bi];
                if (b->count == 0) continue;
                if (b->kind == 1) {
                    if (!s->bd_blur) continue;
                    SDL_BindGPUGraphicsPipeline(rp, s->glass_pipe);
                    SDL_BindGPUFragmentSamplers(rp, 0, &(SDL_GPUTextureSamplerBinding){ s->bd_blur, s->sampler }, 1);
                } else {
                    SDL_GPUTexture *page = s->pages[b->page < s->page_count ? b->page : 0];
                    if (!page) continue;
                    SDL_BindGPUGraphicsPipeline(rp, s->pipe);
                    SDL_BindGPUFragmentSamplers(rp, 0, &(SDL_GPUTextureSamplerBinding){ page, s->sampler }, 1);
                }
                SDL_DrawGPUPrimitives(rp, (Uint32)b->count, 1, (Uint32)b->start, 0);
            }
        }
        SDL_EndGPURenderPass(rp);
    }
    /* vb/xfer are persistent (GpuState) - released at shutdown */
}
void gfx_present(Gfx *g) {
    GpuState *s = GS(g);
    SDL_GPUCommandBuffer *cmd;
    SDL_GPUTexture *swap; Uint32 sw = 0, sh = 0;
    if (!s) return;
    cmd = SDL_AcquireGPUCommandBuffer(g->dev);
    if (!cmd) return;
    if (!SDL_WaitAndAcquireGPUSwapchainTexture(cmd, s->win, &swap, &sw, &sh) || !swap) {
        SDL_CancelGPUCommandBuffer(cmd); return;
    }
    flush_batch(g, cmd, swap, (int)sw, (int)sh);
    SDL_SubmitGPUCommandBuffer(cmd);
}
void gfx_invalidate_backdrop(Gfx *g) {
    GpuState *s = GS(g);
    if (s) { s->bd_logical_w = 0; s->bd_logical_h = 0; }
}
void gfx_make_backdrop(Gfx *g, int w, int h) {
    GpuState *s = GS(g);
    int pw, ph;
    SDL_GPUCommandBuffer *cmd;
    if (!s || w <= 0 || h <= 0) return;
    if (s->bd_blur && s->bd_logical_w == w && s->bd_logical_h == h) return;
    {
        float ps = g->pixel_scale > 0 ? g->pixel_scale : 1.0f;
        float fw = (float)w * ps, fh = (float)h * ps;
        if (!(fw > 0.0f)) fw = (float)w; else if (fw > 16384.0f) fw = 16384.0f;
        if (!(fh > 0.0f)) fh = (float)h; else if (fh > 16384.0f) fh = 16384.0f;
        pw = (int)fw; ph = (int)fh; /* clamped before cast: no float->int overflow */
    }
    if (pw <= 0) pw = w; if (ph <= 0) ph = h;
    if (s->bd_raw) { SDL_ReleaseGPUTexture(g->dev, s->bd_raw); s->bd_raw = NULL; }
    if (s->bd_blur) { SDL_ReleaseGPUTexture(g->dev, s->bd_blur); s->bd_blur = NULL; }
    s->bd_raw = SDL_CreateGPUTexture(g->dev, &(SDL_GPUTextureCreateInfo){
        SDL_GPU_TEXTURETYPE_2D, SDL_GPU_TEXTUREFORMAT_R8G8B8A8_UNORM,
        SDL_GPU_TEXTUREUSAGE_SAMPLER | SDL_GPU_TEXTUREUSAGE_COLOR_TARGET, (Uint32)pw, (Uint32)ph, 1, 1, SDL_GPU_SAMPLECOUNT_1, 0 });
    s->bd_blur = SDL_CreateGPUTexture(g->dev, &(SDL_GPUTextureCreateInfo){
        SDL_GPU_TEXTURETYPE_2D, SDL_GPU_TEXTUREFORMAT_R8G8B8A8_UNORM,
        SDL_GPU_TEXTUREUSAGE_SAMPLER | SDL_GPU_TEXTUREUSAGE_COLOR_TARGET, (Uint32)pw, (Uint32)ph, 1, 1, SDL_GPU_SAMPLECOUNT_1, 0 });
    if (!s->bd_raw || !s->bd_blur) { LOGE("backdrop: %s", SDL_GetError()); return; }
    s->bd_w = pw; s->bd_h = ph; s->bd_logical_w = w; s->bd_logical_h = h;
    /* render canvas into bd_raw using the normal batch, then blur. The
       backdrop is drawn at backbuffer resolution: vertices are scaled from
       logical to device px and the uniform carries device px so NDC is
       identical to the swapchain pass. */
    {
        float ps = g->pixel_scale > 0 ? g->pixel_scale : 1.0f;
        size_t saved_v = s->vcount; int saved_b = s->bcount;
        Color saved_clear = s->clear;
        s->vcount = 0; s->bcount = 0;
        s->clear = g->theme.bg_canvas;
        gfx_canvas(g, (int)(w * ps + 0.5f), (int)(h * ps + 0.5f));
        cmd = SDL_AcquireGPUCommandBuffer(g->dev);
        if (cmd) {
            /* upload+draw into bd_raw (flush uses swapchain-style pass on target) */
            SDL_GPUTransferBuffer *tb = NULL;
            SDL_GPUBuffer *vb = NULL;
            SDL_GPURenderPass *rp;
            SDL_GPUColorTargetInfo ct; memset(&ct, 0, sizeof ct);
            ct.texture = s->bd_raw; ct.load_op = SDL_GPU_LOADOP_CLEAR; ct.store_op = SDL_GPU_STOREOP_STORE;
            ct.clear_color = (SDL_FColor){ 0.04f, 0.04f, 0.04f, 1.0f };
            /* first upload verts via a copy-only command sequence is done in flush path;
               here we do a simple inline upload before the pass */
            if (s->vcount > 0) {
                tb = SDL_CreateGPUTransferBuffer(g->dev, &(SDL_GPUTransferBufferCreateInfo){ SDL_GPU_TRANSFERBUFFERUSAGE_UPLOAD, (Uint32)(s->vcount * sizeof(Vert)), 0 });
                vb = SDL_CreateGPUBuffer(g->dev, &(SDL_GPUBufferCreateInfo){ SDL_GPU_BUFFERUSAGE_VERTEX, (Uint32)(s->vcount * sizeof(Vert)), 0 });
                if (tb && vb) {
                    void *map = SDL_MapGPUTransferBuffer(g->dev, tb, false);
                    SDL_GPUCopyPass *cp;
                    if (map) { memcpy(map, s->verts, s->vcount * sizeof(Vert)); SDL_UnmapGPUTransferBuffer(g->dev, tb); }
                    cp = SDL_BeginGPUCopyPass(cmd);
                    SDL_UploadToGPUBuffer(cp, &(SDL_GPUTransferBufferLocation){ tb, 0 }, &(SDL_GPUBufferRegion){ vb, 0, (Uint32)(s->vcount * sizeof(Vert)) }, false);
                    SDL_EndGPUCopyPass(cp);
                }
            }
            rp = SDL_BeginGPURenderPass(cmd, &ct, 1, NULL);
            if (rp) {
                float vp[2] = { (float)pw, (float)ph };
                int bi;
                SDL_PushGPUVertexUniformData(cmd, 0, vp, sizeof vp);
                if (vb) SDL_BindGPUVertexBuffers(rp, 0, &(SDL_GPUBufferBinding){ vb, 0 }, 1);
                for (bi = 0; bi < s->bcount; bi++) {
                    Batch *b = &s->batches[bi];
                    SDL_GPUTexture *page = s->pages[b->page < s->page_count ? b->page : 0];
                    if (!page || b->count == 0) continue;
                    SDL_BindGPUGraphicsPipeline(rp, s->pipe_bd);
                    SDL_BindGPUFragmentSamplers(rp, 0, &(SDL_GPUTextureSamplerBinding){ page, s->sampler }, 1);
                    SDL_DrawGPUPrimitives(rp, (Uint32)b->count, 1, (Uint32)b->start, 0);
                }
                SDL_EndGPURenderPass(rp);
            }
            /* blur pass: bd_raw -> bd_blur */
            {
                SDL_GPUColorTargetInfo bt; memset(&bt, 0, sizeof bt);
                SDL_GPURenderPass *bp;
                bt.texture = s->bd_blur; bt.load_op = SDL_GPU_LOADOP_DONT_CARE; bt.store_op = SDL_GPU_STOREOP_STORE;
                bp = SDL_BeginGPURenderPass(cmd, &bt, 1, NULL);
                if (bp) {
                    float texel[2] = { 1.0f / pw, 1.0f / ph };
                    SDL_BindGPUGraphicsPipeline(bp, s->blur_pipe);
                    SDL_BindGPUFragmentSamplers(bp, 0, &(SDL_GPUTextureSamplerBinding){ s->bd_raw, s->sampler }, 1);
                    SDL_PushGPUFragmentUniformData(cmd, 0, texel, sizeof texel);
                    SDL_DrawGPUPrimitives(bp, 3, 1, 0, 0);
                    SDL_EndGPURenderPass(bp);
                }
            }
            /* one fence covers the whole submit: copy pass + render pass */
            {
                SDL_GPUFence *f = SDL_SubmitGPUCommandBufferAndAcquireFence(cmd);
                (void)cmd;
                if (f) {
                    SDL_WaitForGPUFences(g->dev, true, &f, 1);
                    SDL_ReleaseGPUFence(g->dev, f);
                }
            }
            if (vb) SDL_ReleaseGPUBuffer(g->dev, vb);
            if (tb) SDL_ReleaseGPUTransferBuffer(g->dev, tb);
        }
        /* the saved frame-start batch is restored exactly (the canvas verts
           were temporary) */
        s->vcount = saved_v; s->bcount = saved_b; s->clear = saved_clear;
    }
}

/* ---- face text: real advances, kerning, AA coverage textures ---- */
/* scale 1/2/3 -> em 13/19/30 logical px (face: ascent 1020, descent -300) */
static double text_em(int scale) {
    if (scale <= 1) return 13.0;
    if (scale == 2) return 19.0;
    return 30.0;
}
bool gfx_load_font(Gfx *g) {
    char err[256]; err[0] = 0;
    if (g->face_ok) return true;
    memset(&g->face, 0, sizeof g->face); /* decode requires a zeroed face */
    if (g->pixel_scale <= 0) g->pixel_scale = 1.0f;
    if (!font_decode(&g->face, APP_FONT_BLOB, APP_FONT_BLOB_LEN, err)) {
        LOGE("font decode: %s", err);
        return false;
    }
    g->face_ok = true;
    return true;
}
void gfx_invalidate_glyphs(Gfx *g) {
    /* atlas pages are shared: resetting the cache re-packs from (10,0).
       Pages stay allocated; stale texels are overwritten on demand. */
    GpuState *s = GS(g);
    g->glyph_count = 0;
    g->warm_pos = 0;
    if (s) { s->atlas_x = 10; s->atlas_y = 0; s->atlas_rowh = 0; }
}
void gfx_free_font(Gfx *g) {
    gfx_invalidate_glyphs(g);
    if (g->face_ok) font_free(&g->face);
    g->face_ok = false;
}
static uint32_t utf8_next(const char **pp) {
    const unsigned char *p = (const unsigned char *)*pp;
    uint32_t cp; int n;
    if (!p[0]) return 0;
    if (p[0] < 0x80) { cp = p[0]; n = 1; }
    else if ((p[0] & 0xE0) == 0xC0) { cp = p[0] & 0x1F; n = 2; }
    else if ((p[0] & 0xF0) == 0xE0) { cp = p[0] & 0x0F; n = 3; }
    else if ((p[0] & 0xF8) == 0xF0) { cp = p[0] & 0x07; n = 4; }
    else { *pp += 1; return 0xFFFD; }
    {
        int i;
        for (i = 1; i < n; i++) {
            if ((p[i] & 0xC0) != 0x80) { n = 1; cp = p[0]; break; }
            cp = (cp << 6) | (p[i] & 0x3F);
        }
    }
    *pp += n;
    return cp;
}
int gfx_text_width(const char *s, int scale) {
    /* measured without a Gfx: use a static decoded face for metrics */
    static FontFace mf; static bool mok = false, mtried = false;
    double em, w = 0; uint16_t prev = 0;
    if (!s) return 0;
    if (!mtried) { char e[256]; mtried = true; mok = font_decode(&mf, APP_FONT_BLOB, APP_FONT_BLOB_LEN, e); }
    if (!mok) return (int)strlen(s) * 8;
    em = text_em(scale);
    {
        const char *p = s;
        for (;;) {
            const char *save = p; uint32_t cp = utf8_next(&p);
            uint16_t gid;
            if (!cp) break;
            (void)save;
            gid = font_map(&mf, cp);
            w += font_advance(&mf, gid, em);
            if (prev) w += font_kerning(&mf, prev, gid, em);
            prev = gid;
        }
    }
    return (int)(w + 0.5);
}
int gfx_text_height(int scale) { return (int)(text_em(scale) + 0.5); }

static GlyphTex *glyph_tex(Gfx *g, uint16_t gid, double em_dev) {
    int key = (int)(em_dev * 4 + 0.5), i;
    for (i = 0; i < g->glyph_count; i++)
        if (g->glyphs[i].gid == gid && g->glyphs[i].em64 == key) return &g->glyphs[i];
    if (g->glyph_count >= GFX_GLYPH_CACHE) {
        /* full: drop all and rebuild on demand (bounded, no leak) */
        LOGW("glyph texture cache full (%d), resetting", g->glyph_count);
        gfx_invalidate_glyphs(g);
    }
    {
        FontGlyphBitmap b; char err[256]; err[0] = 0;
        GlyphTex *t;
        GpuState *s = GS(g);
        if (!s) return NULL;
        if (!font_glyph_bitmap(&g->face, gid, em_dev, &b, err)) return NULL;
        t = &g->glyphs[g->glyph_count];
        t->gid = gid; t->em64 = key; t->x = b.x; t->y = b.y; t->w = b.width; t->h = b.height;
        t->page = s->page_count - 1; t->u0 = t->v0 = t->u1 = t->v1 = 0;
        if (b.width > 0 && b.height > 0 && b.alpha) {
            int ax, ay;
            if (s->atlas_x + b.width + 2 > ATLAS_W) { s->atlas_x = 10; s->atlas_y += s->atlas_rowh + 2; s->atlas_rowh = 0; }
            if (s->atlas_y + b.height + 2 > ATLAS_H) {
                if (!new_atlas_page(g)) return NULL;
            }
            ax = s->atlas_x; ay = s->atlas_y;
            {
                uint8_t *px = (uint8_t *)malloc((size_t)b.width * b.height * 4);
                if (!px) return NULL;
                {
                    int k, n = b.width * b.height;
                    for (k = 0; k < n; k++) { px[k*4+0] = 255; px[k*4+1] = 255; px[k*4+2] = 255; px[k*4+3] = b.alpha[k]; }
                }
                gpu_upload(g, s->pages[s->page_count - 1], ax, ay, b.width, b.height, px, (size_t)b.width * b.height * 4);
                free(px);
            }
            t->page = s->page_count - 1;
            t->u0 = (float)ax / ATLAS_W; t->v0 = (float)ay / ATLAS_H;
            t->u1 = (float)(ax + b.width) / ATLAS_W; t->v1 = (float)(ay + b.height) / ATLAS_H;
            s->atlas_x += b.width + 2;
            if (b.height > s->atlas_rowh) s->atlas_rowh = b.height;
        }
        g->glyph_count++;
        return t;
    }
}

static void draw_text_baseline(Gfx *g, double pen0, double baseline, const char *s, Color c, int scale) {
    double em, em_dev, pen = pen0;
    uint16_t prev = 0;
    const char *p;
    if (!s || !g->face_ok) return;
    em = text_em(scale);
    em_dev = em * (g->pixel_scale > 0 ? g->pixel_scale : 1.0);
    /* snap the run to whole logical pixels: no fractional-pen shimmer,
       every glyph in the run shares one rounded baseline */
    baseline = floor(baseline + 0.5);
    pen = floor(pen + 0.5);
    p = s;
    for (;;) {
        uint32_t cp = utf8_next(&p);
        uint16_t gid; GlyphTex *t;
        double adv;
        if (!cp) break;
        gid = font_map(&g->face, cp);
        adv = font_advance(&g->face, gid, em);
        if (prev) pen += font_kerning(&g->face, prev, gid, em);
        t = glyph_tex(g, gid, em_dev);
        if (t && t->w > 0) {
            float ps = g->pixel_scale > 0 ? g->pixel_scale : 1.0f;
            Rect dst;
            /* snap the glyph origin to a whole device pixel on both
               axes, so no glyph in the run blurs on a half texel */
            dst.x = (float)(floor((pen * ps + t->x) + 0.5) / ps);
            dst.y = (float)(floor((baseline * ps + t->y) + 0.5) / ps);
            dst.w = t->w / ps; dst.h = t->h / ps;
            quad(g, dst, c, t->u0, t->v0, t->u1, t->v1, 0, t->page);
        }
        pen += adv;
        prev = gid;
    }
}
int gfx_prewarm(Gfx *g, int budget) {
    /* ASCII set across the three text sizes, a slice per splash frame,
       so the first shell frame never pays raster+upload in a burst. */
    static const char set[] =
        " ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        ".,:;!?-+/()[]#%&@'\"";
    const int total = (int)(sizeof set - 1) * 3;
    if (!g->face_ok) return total;
    while (budget-- > 0 && g->warm_pos < total) {
        int pos = g->warm_pos++;
        int scale = pos / (int)(sizeof set - 1) + 1;
        double em = text_em(scale) * (g->pixel_scale > 0 ? g->pixel_scale : 1.0);
        uint16_t gid = font_map(&g->face, (uint32_t)(unsigned char)set[pos % (int)(sizeof set - 1)]);
        (void)glyph_tex(g, gid, em);
    }
    return total - g->warm_pos;
}
/* Tight ink bounds of `s` at `scale` (logical px, relative to the pen origin).
   Empty string or no face -> all zero. Used for true vertical centring. */
void gfx_text_ink(const char *s, int scale, float *out_x0, float *out_y0, float *out_x1, float *out_y1) {
    static FontFace mf; static bool mok = false, mtried = false;
    double em, pen = 0; uint16_t prev = 0; const char *p;
    bool any = false;
    double x0 = 0, y0 = 0, x1 = 0, y1 = 0;
    if (out_x0) *out_x0 = 0; if (out_y0) *out_y0 = 0; if (out_x1) *out_x1 = 0; if (out_y1) *out_y1 = 0;
    if (!s || !s[0]) return;
    if (!mtried) { char e[256]; mtried = true; mok = font_decode(&mf, APP_FONT_BLOB, APP_FONT_BLOB_LEN, e); }
    if (!mok) return;
    em = text_em(scale);
    p = s;
    for (;;) {
        uint32_t cp = utf8_next(&p);
        uint16_t gid;
        if (!cp) break;
        gid = font_map(&mf, cp);
        if (prev) pen += font_kerning(&mf, prev, gid, em);
        {
            FontGlyphBitmap b; char err[256];
            if (font_glyph_bitmap(&mf, gid, em, &b, err) && b.width > 0 && b.height > 0) {
                /* Requested at logical em, so the bitmap and the pen already
                   use the same units. Negative y is above the baseline. */
                double gx0 = pen + b.x, gy0 = b.y;
                double gx1 = gx0 + b.width, gy1 = gy0 + b.height;
                if (!any) { x0 = gx0; y0 = gy0; x1 = gx1; y1 = gy1; any = true; }
                else {
                    if (gx0 < x0) x0 = gx0; if (gy0 < y0) y0 = gy0;
                    if (gx1 > x1) x1 = gx1; if (gy1 > y1) y1 = gy1;
                }
            }
        }
        pen += font_advance(&mf, gid, em);
        prev = gid;
    }
    if (any) {
        if (out_x0) *out_x0 = (float)x0; if (out_y0) *out_y0 = (float)y0;
        if (out_x1) *out_x1 = (float)x1; if (out_y1) *out_y1 = (float)y1;
    }
}
void gfx_text_bounds(const char *s, int scale, float *out_w, float *out_h) {
    float x0, y0, x1, y1;
    gfx_text_ink(s, scale, &x0, &y0, &x1, &y1);
    if (out_w) *out_w = x1 - x0;
    if (out_h) *out_h = y1 - y0;
}
void gfx_text(Gfx *g, int x, int y, const char *s, Color c, int scale) {
    double em = text_em(scale);
    draw_text_baseline(g, x, y + em * (g->face.ascent / 1000.0), s, c, scale);
}
void gfx_text_rect(Gfx *g, Rect r, const char *s, Color c, int scale, int align) {
    float ix1 = 0, ix0 = 0, iy0 = 0, iy1 = 0;
    float ink_w;
    double x;
    double baseline;
    gfx_text_ink(s, scale, &ix0, &iy0, &ix1, &iy1);
    ink_w = ix1 - ix0; /* true ink-box width: centring must use it, not x1 */
    if (align == 1) x = r.x + (r.w - ink_w) / 2.0;
    else if (align == 2) x = r.x + r.w - ink_w;
    else x = r.x;
    if (ink_w <= 0.0f || iy1 <= iy0) {
        /* no ink: nothing to place */
        return;
    }
    /* true optical centring: the ink box (cap height for all-caps, full
       extent for mixed case) is centred in the rect, whatever the font
       metrics do. This is what makes text sit right in pills and rows. */
    baseline = r.y + r.h / 2.0 - (iy0 + iy1) / 2.0;
    draw_text_baseline(g, x - ix0, baseline, s, c, scale);
}

void gfx_logo_mark(Gfx *g, int cx, int cy, int size, Color fg, Color bg) {
    /* Nested squares - the shell mark. Pure geometry, no asset. */
    Rect outer = rect_make((float)(cx - size / 2), (float)(cy - size / 2), (float)size, (float)size);
    Rect mid   = rect_inset(outer, (float)(size / 5));
    Rect inner = rect_inset(outer, (float)(size * 2 / 5));
    (void)bg;
    gfx_stroke_rect(g, outer, fg, 2);
    gfx_stroke_rect(g, mid, fg, 2);
    gfx_fill_rect(g, inner, fg);
}

/* ---------------- immediate-mode core ---------------- */

void ui_init(Ui *ui, Gfx *gfx) {
    memset(ui, 0, sizeof *ui);
    ui->gfx = gfx;
    ui->th = &gfx->theme;
    ui->id_stack[0] = 2166136261u;
    ui->id_depth = 1;
}
void ui_begin_frame(Ui *ui, const Input *in, double t) {
    ui->input = *in;
    /* real frame delta, clamped so a stall never teleports animation */
    ui->dt = ui->prev_time > 0 ? (float)(t - ui->prev_time) : 0.0f;
    if (ui->dt < 0.0f) ui->dt = 0.0f;
    if (ui->dt > 0.05f) ui->dt = 0.05f;
    ui->prev_time = t;
    ui->time = t;
    if (in->keys && !in->keys[SDL_SCANCODE_LEFT] && !in->keys[SDL_SCANCODE_RIGHT]) ui->key_held = false;
    ui->frame++;
    ui->hot = 0;
    ui->cursor_kind = UI_CUR_DEFAULT;
    ui->tooltip[0] = '\0';
    ui->cursor_x = ui->area_x;
    ui->cursor_y = ui->area_y;
}
void ui_set_cursor(Ui *ui, UiCursor cur) {
    if (ui && cur != UI_CUR_DEFAULT) ui->cursor_kind = cur;
}
void ui_tooltip_at(Ui *ui, float x, float y, const char *text) {
    if (!ui || !text || !text[0]) return;
    snprintf(ui->tooltip, sizeof ui->tooltip, "%s", text);
    ui->tooltip_x = x;
    ui->tooltip_y = y;
}
void ui_tooltip(Ui *ui, const char *text) {
    if (!ui) return;
    ui_tooltip_at(ui, (float)ui->input.mx + 12.0f, (float)ui->input.my + 20.0f, text);
}
void ui_draw_tooltip(Ui *ui, int win_w, int win_h) {
    Gfx *g; Theme *th;
    float tw, w, h = 24.0f, x, y;
    Rect r;
    if (!ui || !ui->tooltip[0]) return;
    g = ui->gfx; th = ui->th;
    tw = (float)gfx_text_width(ui->tooltip, 1);
    w = tw + 18.0f;
    if (w > (float)win_w - 16.0f) w = (float)win_w - 16.0f;
    x = ui->tooltip_x;
    y = ui->tooltip_y;
    if (x + w > (float)win_w - 8.0f) x = (float)win_w - w - 8.0f;
    if (x < 8.0f) x = 8.0f;
    if (y + h > (float)win_h - 8.0f) y = (float)ui->input.my - h - 10.0f;
    if (y < 8.0f) y = 8.0f;
    r = rect_make(x, y, w, h);
    gfx_fill_rounded(g, rect_make(r.x + 1, r.y + 2, r.w, r.h), color_rgba(0, 0, 0, 80), color_rgba(0, 0, 0, 0), 7);
    gfx_fill_rounded(g, r, th->bg_panel, th->border_strong, 6);
    gfx_text_rect(g, rect_make(r.x + 8, r.y, r.w - 16, r.h), ui->tooltip, th->text_primary, 1, 0);
}
float ui_anim(Ui *ui, uint32_t id, float target) {
    int i;
    /* exponential approach on real time (~18/s): the same motion at
       60Hz, 120Hz, or on a stalled frame - never per-frame lerp */
    float k = ui->dt > 0.0f ? 1.0f - expf(-ui->dt * 18.0f) : 0.0f;
    for (i = 0; i < ui->anim_count; i++) {
        if (ui->anim_id[i] == id) {
            ui->anim_v[i] += (target - ui->anim_v[i]) * k;
            if (fabsf(target - ui->anim_v[i]) < 0.002f) ui->anim_v[i] = target;
            return ui->anim_v[i];
        }
    }
    if (ui->anim_count < UI_MAX_ANIM) {
        ui->anim_id[ui->anim_count] = id;
        ui->anim_v[ui->anim_count] = target;
        ui->anim_count++;
    }
    return target;
}
void ui_end_frame(Ui *ui) {
    static SDL_Cursor *hand_cur = NULL, *arrow_cur = NULL, *ibeam_cur = NULL,
                      *ew_cur = NULL, *ns_cur = NULL;
    UiCursor want;
    if (!ui->input.down) ui->active = 0;
    if (!SDL_WasInit(SDL_INIT_VIDEO)) return;
    if (!hand_cur) {
        hand_cur  = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_POINTER);
        arrow_cur = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_DEFAULT);
        ibeam_cur = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_TEXT);
        ew_cur    = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_EW_RESIZE);
        ns_cur    = SDL_CreateSystemCursor(SDL_SYSTEM_CURSOR_NS_RESIZE);
    }
    want = ui->cursor_kind != UI_CUR_DEFAULT ? ui->cursor_kind : (ui->hot ? UI_CUR_HAND : UI_CUR_DEFAULT);
    if (want == UI_CUR_IBEAM && ibeam_cur) SDL_SetCursor(ibeam_cur);
    else if (want == UI_CUR_RESIZE_EW && ew_cur) SDL_SetCursor(ew_cur);
    else if (want == UI_CUR_RESIZE_NS && ns_cur) SDL_SetCursor(ns_cur);
    else if (want == UI_CUR_HAND && hand_cur) SDL_SetCursor(hand_cur);
    else if (arrow_cur) SDL_SetCursor(arrow_cur);
}
void ui_push_id(Ui *ui, const char *label) {
    if (!label) label = "";
    if (ui->id_depth < 1 || ui->id_depth > UI_MAX_ID_DEPTH) ui->id_depth = 1; /* tolerate pre-init/zeroed Ui */
    if (ui->id_depth >= UI_MAX_ID_DEPTH) return;
    ui->id_stack[ui->id_depth] = hash_mix(ui->id_stack[ui->id_depth - 1], label, strlen(label));
    ui->id_depth++;
}
void ui_pop_id(Ui *ui) { if (ui->id_depth > 1) ui->id_depth--; }
uint32_t ui_get_id(Ui *ui, const char *label) {
    if (!label) label = "";
    if (ui->id_depth < 1 || ui->id_depth > UI_MAX_ID_DEPTH) ui->id_depth = 1; /* never id_stack[-1] */
    return hash_mix(ui->id_stack[ui->id_depth - 1], label, strlen(label));
}

void ui_set_area(Ui *ui, Rect area) {
    ui->area_x = area.x; ui->area_y = area.y; ui->area_w = area.w;
    ui->cursor_x = area.x; ui->cursor_y = area.y;
    ui->row_h = 0;
}
void ui_cursor_to(Ui *ui, float x, float y) { ui->cursor_x = x; ui->cursor_y = y; }
void ui_newline(Ui *ui, float h) {
    ui->cursor_y += (ui->row_h > h ? ui->row_h : h) + (float)ui->th->gap;
    ui->cursor_x = ui->area_x; ui->row_h = 0;
}
void ui_advance(Ui *ui, float h) {
    ui->cursor_y += h; ui->cursor_x = ui->area_x; ui->row_h = 0;
}
void ui_spacer(Ui *ui, float h) { ui->cursor_y += h; }
void ui_same_line(Ui *ui, float w) { ui->cursor_x += w + (float)ui->th->pad_sm; }
Rect ui_alloc(Ui *ui, float w, float h) {
    Rect r = rect_make(ui->cursor_x, ui->cursor_y, w, h);
    ui->cursor_x += w + (float)ui->th->pad_sm;
    if (h > ui->row_h) ui->row_h = h;
    return r;
}

static bool ui_mouse_over(Ui *ui, Rect r) {
    return rect_contains(r, (float)ui->input.mx, (float)ui->input.my);
}
static bool ui_interact(Ui *ui, uint32_t id, Rect r) {
    bool over = ui_mouse_over(ui, r);
    if (over) ui->hot = id;
    if (ui->input.pressed && over) ui->active = id;
    return over;
}
static bool ui_clicked(Ui *ui, uint32_t id, Rect r) {
    return ui->input.released && ui->active == id && ui_mouse_over(ui, r);
}

void ui_separator(Ui *ui) {
    Rect r = rect_make(ui->area_x, ui->cursor_y + 4, ui->area_w, 1);
    gfx_fill_rect(ui->gfx, r, ui->th->border);
    ui->cursor_y += 12;
}
void ui_heading(Ui *ui, const char *s) {
    int sc = ui->th->title_scale;
    gfx_text(ui->gfx, (int)ui->cursor_x, (int)ui->cursor_y, s, ui->th->text_primary, sc);
    ui->cursor_y += (float)(gfx_text_height(sc) + 14);
}
void ui_label_color(Ui *ui, const char *s, Color c) {
    int sc = ui->th->font_scale;
    gfx_text(ui->gfx, (int)ui->cursor_x, (int)ui->cursor_y, s, c, sc);
    ui->cursor_y += (float)(gfx_text_height(sc) + ui->th->gap);
}
void ui_label(Ui *ui, const char *s) { ui_label_color(ui, s, ui->th->text_secondary); }
void ui_section(Ui *ui, const char *s) {
    int sc = 1;
    ui->cursor_y += 4;
    gfx_text(ui->gfx, (int)ui->cursor_x, (int)ui->cursor_y, s, ui->th->text_muted, sc);
    ui->cursor_y += (float)(gfx_text_height(sc) + 8);
}

static bool ui_button_base(Ui *ui, const char *label, Color fill, Color border, Color tc) {
    uint32_t id = ui_get_id(ui, label);
    int sc = ui->th->font_scale;
    float tw = (float)gfx_text_width(label, sc);
    float w = tw + (float)ui->th->pad_md * 2;
    float h = (float)ui->th->control_h;
    Rect r = ui_alloc(ui, w, h);
    bool over = ui_interact(ui, id, r);
    Color f = fill, b = border;
    bool down = ui->active == id && over;
    bool primary = (fill.r == ui->th->fill_primary.r && fill.g == ui->th->fill_primary.g &&
                    fill.b == ui->th->fill_primary.b && fill.a == ui->th->fill_primary.a);
    if (primary) { /* accent fills keep their hue on hover/press */
        if (down) f = ui->th->fill_primary_active;
        else if (over) f = ui->th->fill_primary_hover;
    } else if (down) f = ui->th->bg_active;
    else if (over) f = color_mix(f, ui->th->bg_hover, 0.55f);
    gfx_fill_rounded(ui->gfx, r, f, b, ui->th->radius);
    /* tactile press: label nudges 1px while held */
    gfx_text_rect(ui->gfx, rect_make(r.x, r.y + (down ? 1 : 0), r.w, r.h), label, tc, sc, 1);
    return ui_clicked(ui, id, r);
}
bool ui_button(Ui *ui, const char *label) {
    return ui_button_base(ui, label, ui->th->bg_raised, ui->th->border, ui->th->text_primary);
}
bool ui_button_primary(Ui *ui, const char *label) {
    return ui_button_base(ui, label, ui->th->fill_primary, ui->th->fill_primary, ui->th->on_accent);
}
bool ui_button_ghost(Ui *ui, const char *label) {
    uint32_t id = ui_get_id(ui, label);
    int sc = ui->th->font_scale;
    float w = (float)gfx_text_width(label, sc) + (float)ui->th->pad_md * 2;
    Rect r = ui_alloc(ui, w, (float)ui->th->control_h);
    bool over = ui_interact(ui, id, r);
    bool down = ui->active == id && over;
    Color fill = down ? ui->th->bg_active : (over ? ui->th->bg_hover : color_rgba(0, 0, 0, 0));
    Color tc = (over || down) ? ui->th->text_primary : ui->th->text_secondary;
    if (fill.a) gfx_fill_rounded(ui->gfx, r, fill, color_rgba(0, 0, 0, 0), ui->th->radius);
    gfx_text_rect(ui->gfx, rect_make(r.x, r.y + (down ? 1 : 0), r.w, r.h), label, tc, sc, 1);
    return ui_clicked(ui, id, r);
}

bool ui_checkbox(Ui *ui, const char *label, bool *v) {
    uint32_t id = ui_get_id(ui, label);
    int box = 18, sc = ui->th->font_scale;
    float w = (float)(box + 8 + gfx_text_width(label, sc));
    Rect r = ui_alloc(ui, w, (float)ui->th->control_h);
    bool over = ui_interact(ui, id, r);
    Rect b = rect_make(r.x, r.y + (r.h - box) / 2, (float)box, (float)box);
    Color fill = *v ? ui->th->fill_primary : ui->th->bg_raised;
    if (over && !*v) fill = ui->th->bg_hover;
    /* a checkbox is a rounded SQUARE (5px) - never the theme radius,
       which would round an 18px box into a circle */
    gfx_fill_rounded(ui->gfx, b, fill, ui->th->border_strong, 5);
    if (*v) {
        /* check: two strokes at 2px weight (drawn twice, 1px apart) */
        int dx;
        for (dx = 0; dx <= 1; dx++) {
            gfx_line(ui->gfx, (int)b.x + 4, (int)b.y + 9 + dx, (int)b.x + 7, (int)b.y + 12 + dx, ui->th->on_accent);
            gfx_line(ui->gfx, (int)b.x + 7, (int)b.y + 12 + dx, (int)b.x + 14, (int)b.y + 4 + dx, ui->th->on_accent);
        }
    }
    gfx_text_rect(ui->gfx, rect_make(b.x + box + 8, r.y, r.w - box - 8, r.h), label, ui->th->text_primary, sc, 0);
    if (ui_clicked(ui, id, r)) { *v = !*v; return true; }
    return false;
}
bool ui_toggle(Ui *ui, const char *label, bool *v) {
    uint32_t id = ui_get_id(ui, label);
    int sc = ui->th->font_scale;
    float tw_ = 36, th_ = 20;
    float w = (float)gfx_text_width(label, sc) + 8 + tw_;
    Rect r = ui_alloc(ui, w, (float)ui->th->control_h);
    bool over = ui_interact(ui, id, r);
    gfx_text_rect(ui->gfx, rect_make(r.x, r.y, r.w - tw_ - 8, r.h), label, ui->th->text_primary, sc, 0);
    Rect tr = rect_make(r.x + r.w - tw_, r.y + (r.h - th_) / 2, tw_, th_);
    /* knob slides and track cross-fades via the anim state */
    float av = ui_anim(ui, id, *v ? 1.0f : 0.0f);
    Color track = color_mix(ui->th->track, ui->th->fill_primary, av);
    if (over) track = color_mix(track, ui->th->bg_hover, 0.3f);
    gfx_fill_rounded(ui->gfx, tr, track, ui->th->border, 10);
    float kx = tr.x + 4 + av * (tr.w - 20);
    gfx_fill_rounded(ui->gfx, rect_make(kx, tr.y + 4, 12, 12), av > 0.5f ? ui->th->on_accent : ui->th->thumb, color_rgba(0,0,0,0), 6);
    if (ui_clicked(ui, id, r)) { *v = !*v; return true; }
    return false;
}
static bool slider_impl(Ui *ui, const char *label, float *v, float lo, float hi, bool is_int) {
    uint32_t id = ui_get_id(ui, label);
    int sc = ui->th->font_scale;
    float w = ui->area_w > 420 ? 420 : ui->area_w;
    if (w <= 0) w = 420;
    float label_h = (float)gfx_text_height(sc);
    char val[32];
    if (is_int) snprintf(val, sizeof val, "%d", (int)((double)clampf(*v, -2147483648.0f, 2147483520.0f) + 0.5)); /* clamp before cast: no float->int overflow */
    else snprintf(val, sizeof val, "%.2f", (double)*v);
    gfx_text(ui->gfx, (int)ui->cursor_x, (int)ui->cursor_y, label, ui->th->text_secondary, sc);
    gfx_text(ui->gfx, (int)(ui->cursor_x + w - gfx_text_width(val, sc)), (int)ui->cursor_y, val, ui->th->text_primary, sc);
    ui->cursor_y += label_h + 6;
    Rect r = rect_make(ui->cursor_x, ui->cursor_y, w, 22);
    Rect track = rect_make(r.x, r.y + 9, r.w, 4);
    float t = (hi > lo) ? (*v - lo) / (hi - lo) : 0; t = clampf(t, 0, 1);
    /* the knob (14px) travels center-to-center between the track ends
       inset by its radius, and the value maps to that same span - so
       the pointer, the knob center, and the fill edge always agree */
    float kc = r.x + 7 + t * (r.w - 14); /* knob center x */
    gfx_fill_rounded(ui->gfx, track, ui->th->track, color_rgba(0,0,0,0), 2);
    if (kc > track.x + 2)
        gfx_fill_rounded(ui->gfx, rect_make(track.x, track.y, kc - track.x, track.h), ui->th->thumb, color_rgba(0,0,0,0), 2);
    Rect knob = rect_make(kc - 7, r.y + 4, 14, 14);
    gfx_fill_rounded(ui->gfx, rect_make(knob.x, knob.y + 1, 14, 14), color_rgba(0, 0, 0, 90), color_rgba(0,0,0,0), 7);
    gfx_fill_rounded(ui->gfx, knob, ui->th->thumb, ui->th->border_strong, 7);
    bool changed = false;
    bool over = ui_interact(ui, id, r);
    if (ui->input.pressed && over) { ui->active = id; ui->focused = id; }
    else if (ui->input.pressed && !over && ui->focused == id) ui->focused = 0; /* click-away blur */
    if (ui->active == id && ui->input.down) {
        float nt = clampf(((float)ui->input.mx - (r.x + 7)) / (r.w - 14), 0, 1);
        float nv = lo + nt * (hi - lo);
        if (is_int) nv = (float)(int)((double)clampf(nv, -2147483648.0f, 2147483520.0f) + 0.5); /* int sliders step exactly, no overflow */
        if (nv != *v) { *v = nv; changed = true; }
    }
    /* keyboard: arrows nudge a focused slider (int: 1, float: 1/50 of
       range), repeated on a 70ms clock - not once per rendered frame */
    if (ui->focused == id && ui->input.keys) {
        bool kl = ui->input.keys[SDL_SCANCODE_LEFT], kr = ui->input.keys[SDL_SCANCODE_RIGHT];
        if ((kl || kr) && (!ui->key_held || ui->time - ui->key_time >= 0.07)) {
            float step = is_int ? 1.0f : (hi - lo) / 50.0f;
            if (kl) { *v = clampf(*v - step, lo, hi); changed = true; }
            if (kr) { *v = clampf(*v + step, lo, hi); changed = true; }
            ui->key_time = ui->time;
        }
        ui->key_held = kl || kr;
        gfx_stroke_rounded(ui->gfx, rect_make(r.x - 3, r.y - 2, r.w + 6, r.h + 4),
                           color_with_alpha(ui->th->text_primary, 70), 8);
    } else if (ui->focused == id) {
        ui->key_held = false;
    }
    ui->cursor_y += r.h + (float)ui->th->gap;
    ui->cursor_x = ui->area_x;
    return changed;
}
bool ui_slider_float(Ui *ui, const char *label, float *v, float lo, float hi) {
    return slider_impl(ui, label, v, lo, hi, false);
}
bool ui_slider_int(Ui *ui, const char *label, int *v, int lo, int hi) {
    float f = (float)*v; bool ch = slider_impl(ui, label, &f, (float)lo, (float)hi, true);
    if (ch) *v = (int)((double)clampf(f, -2147483648.0f, 2147483520.0f) + 0.5); /* no float->int overflow at extremes */
    return ch;
}
void ui_progress(Ui *ui, float fraction, const char *label) {
    int sc = ui->th->font_scale;
    float w = ui->area_w > 420 ? 420 : ui->area_w; if (w <= 0) w = 420;
    fraction = clampf(fraction, 0, 1);
    if (label && label[0]) {
        char pct[16]; snprintf(pct, sizeof pct, "%d%%", (int)(fraction * 100 + 0.5f));
        gfx_text(ui->gfx, (int)ui->cursor_x, (int)ui->cursor_y, label, ui->th->text_secondary, sc);
        gfx_text(ui->gfx, (int)(ui->cursor_x + w - gfx_text_width(pct, sc)), (int)ui->cursor_y, pct, ui->th->text_primary, sc);
        ui->cursor_y += (float)gfx_text_height(sc) + 6;
    }
    Rect r = rect_make(ui->cursor_x, ui->cursor_y, w, 8);
    gfx_fill_rounded(ui->gfx, r, ui->th->track, color_rgba(0,0,0,0), 4);
    if (fraction > 0.01f) gfx_fill_rounded(ui->gfx, rect_make(r.x, r.y, r.w * fraction, r.h), ui->th->thumb, color_rgba(0,0,0,0), 4);
    ui->cursor_y += r.h + (float)ui->th->gap;
}
bool ui_text_input(Ui *ui, const char *id_label, char *buf, size_t cap) {
    float w = ui->area_w > 320 ? 320 : ui->area_w; if (w <= 0) w = 320;
    return ui_text_input_w(ui, id_label, buf, cap, w);
}
static bool edit_path(const Input *in, char *buf, size_t cap, bool *invalid) {
    size_t len = strlen(buf);
    bool changed = false;
    if (in->paste || in->text_len || in->text_overflow) {
        char *clip = in->paste ? SDL_GetClipboardText() : NULL;
        const char *text = in->paste ? clip : in->text;
        size_t start = in->paste ? 0 : len;
        size_t n = text ? strlen(text) : 0;
        /* Never open or create a truncated path, or splice multiple lines. */
        *invalid = !n || n >= cap - start || (!in->paste && in->text_overflow) ||
                   strpbrk(text, "\r\n\t") != NULL;
        if (!*invalid) {
            memcpy(buf + start, text, n + 1);
            len = start + n;
            changed = true;
        }
        SDL_free(clip);
    }
    if (in->backspace) {
        int count = in->backspace;
        while (count-- > 0 && len) {
            do { len--; } while (len && ((unsigned char)buf[len] & 0xc0) == 0x80);
            buf[len] = '\0';
            changed = true;
        }
        *invalid = false;
    }
    return changed;
}
static bool text_input(Ui *ui, const char *id_label, char *buf, size_t cap, float w,
                       const char *placeholder, bool *invalid_path) {
    uint32_t id;
    if (!ui || !buf || cap == 0) return false;
    if (buf[cap - 1] != '\0') buf[cap - 1] = '\0'; /* tolerate unterminated field */
    id = ui_get_id(ui, id_label);
    int sc = ui->th->font_scale;
    if (w <= 0) w = 320;
    Rect r = ui_alloc(ui, w, (float)ui->th->control_h);
    bool over = ui_mouse_over(ui, r);
    if (over) ui_set_cursor(ui, UI_CUR_IBEAM);
    if (ui->input.pressed && over) ui->focused = id;
    else if (ui->input.pressed && !over && ui->focused == id) ui->focused = 0;
    bool focused = ui->focused == id;
    bool changed = false;
    if (focused && invalid_path) changed = edit_path(&ui->input, buf, cap, invalid_path);
    Color bcol = focused ? ui->th->accent : (over ? ui->th->border_strong : ui->th->border);
    if (invalid_path && *invalid_path) bcol = ui->th->danger;
    if (focused) /* outer focus ring, 2px out from the field */
        gfx_stroke_rounded(ui->gfx, rect_make(r.x - 2, r.y - 2, r.w + 4, r.h + 4),
                           color_with_alpha(ui->th->accent, 96), ui->th->radius + 2);
    gfx_fill_rounded(ui->gfx, r, ui->th->bg_raised, bcol, ui->th->radius);
    Color tc = buf[0] ? ui->th->text_primary : ui->th->text_muted;
    /* tail-clip: advance start until the visible text fits the field */
    const char *show = buf[0] ? buf : (placeholder && placeholder[0]) ? placeholder : "Type here...";
    {
        int maxw = (int)(r.w - 24);
        const char *s = show;
        while (*s && gfx_text_width(s, sc) > maxw) utf8_next(&s);
        gfx_text_rect(ui->gfx, rect_make(r.x + 12, r.y, r.w - 24, r.h), s, tc, sc, 0);
        if (focused && (int)(ui->time * 2) % 2 == 0) {
            int cw = buf[0] ? gfx_text_width(s, sc) : 0;
            gfx_fill_rect(ui->gfx, rect_make(r.x + 12 + cw + 1, r.y + 7, 2, r.h - 14), ui->th->accent);
        }
    }
    if (focused && !invalid_path) {
        if (ui->input.clear_field && buf[0]) { buf[0] = '\0'; changed = true; }
        if (ui->input.paste) {
            char *clip = SDL_GetClipboardText();
            if (clip) {
                size_t len = strlen(buf), k;
                for (k = 0; clip[k] && len + 1 < cap; k++) {
                    char ch = clip[k];
                    if (ch >= 32 && ch < 127) { buf[len++] = ch; buf[len] = '\0'; changed = true; }
                }
                SDL_free(clip);
            }
        }
        if (ui->input.text_len > 0) {
            size_t len = strlen(buf);
            int i; for (i = 0; i < ui->input.text_len; i++) {
                char ch = ui->input.text[i];
                if (ch >= 32 && ch < 127 && len + 1 < cap) { buf[len++] = ch; buf[len] = '\0'; changed = true; }
            }
        }
        if (ui->input.backspace) {
            size_t len = strlen(buf), orig = len;
            int n = ui->input.backspace;
            /* consume the whole count: several repeats can queue in one frame */
            while (n-- > 0 && len > 0) buf[--len] = '\0';
            if (len != orig) changed = true;
        }
    }
    if (focused) {
        /* Enter may release focus immediately after this widget returns.
           Keep the same keystrokes out of any later editor in the frame. */
        ui->input.text_len = ui->input.backspace = 0;
        ui->input.text[0] = '\0';
        ui->input.paste = ui->input.clear_field = ui->input.text_overflow = false;
    }
    return changed;
}
bool ui_path_input(Ui *ui, const char *id, char *buf, size_t cap, float w,
                   const char *placeholder, bool *invalid) {
    return text_input(ui, id, buf, cap, w, placeholder, invalid);
}
bool ui_text_input_ph(Ui *ui, const char *id, char *buf, size_t cap, float w, const char *placeholder) {
    return text_input(ui, id, buf, cap, w, placeholder, NULL);
}
bool ui_text_input_w(Ui *ui, const char *id_label, char *buf, size_t cap, float w) {
    return ui_text_input_ph(ui, id_label, buf, cap, w, "Type here...");
}
bool ui_nav_item(Ui *ui, const char *label, bool selected) {
    uint32_t id = ui_get_id(ui, label);
    int sc = ui->th->font_scale;
    Rect r = rect_make(ui->area_x, ui->cursor_y, ui->area_w, 38);
    bool over = ui_interact(ui, id, r);
    /* floating pill: inset from sidebar edges, no side bar */
    Rect pill = rect_inset(r, 2);
    Color fill = selected ? ui->th->bg_active : over ? ui->th->bg_hover : ui->th->bg_panel;
    if (selected || over) gfx_fill_rounded(ui->gfx, pill, fill, color_rgba(0,0,0,0), 10);
    Color tc = selected ? ui->th->text_primary : ui->th->text_secondary;
    gfx_text_rect(ui->gfx, rect_make(pill.x + 14, pill.y, pill.w - 14, pill.h), label, tc, sc, 0);
    ui->cursor_y += r.h + 4;
    return ui_clicked(ui, id, r);
}
bool ui_nav_tab(Ui *ui, const char *label, bool selected) {
    uint32_t id = ui_get_id(ui, label);
    int sc = ui->th->font_scale;
    float w = (float)gfx_text_width(label, sc) + 20;
    Rect r = ui_alloc(ui, w, 30);
    bool over = ui_interact(ui, id, r);
    /* modern: selected tab is an accent-wash pill with accent text */
    Color fill = selected ? ui->th->accent_soft : over ? ui->th->bg_hover : ui->th->bg_panel;
    if (selected || over) gfx_fill_rounded(ui->gfx, r, fill, color_rgba(0,0,0,0), 8);
    Color tc = selected ? ui->th->accent : ui->th->text_secondary;
    gfx_text_rect(ui->gfx, r, label, tc, sc, 1);
    return ui_clicked(ui, id, r);
}
bool ui_radio(Ui *ui, const char *label, bool selected) {
    uint32_t id = ui_get_id(ui, label);
    int sc = ui->th->font_scale, dia = 18;
    float w = (float)(dia + 8 + gfx_text_width(label, sc));
    Rect r = ui_alloc(ui, w, (float)ui->th->control_h);
    bool over = ui_interact(ui, id, r);
    /* outer ring via two nested circles (rounded fans) */
    Rect ring = rect_make(r.x, r.y + (r.h - dia) / 2, (float)dia, (float)dia);
    gfx_fill_rounded(ui->gfx, ring, over ? ui->th->bg_hover : ui->th->bg_raised, ui->th->border_strong, dia / 2);
    if (selected) {
        float av = ui_anim(ui, id, 1.0f);
        float d = 4 + av * 4; /* dot grows in */
        gfx_fill_rounded(ui->gfx, rect_make(ring.x + (dia - d) / 2, ring.y + (dia - d) / 2, d, d),
                         ui->th->thumb, color_rgba(0,0,0,0), (int)(d / 2));
    } else (void)ui_anim(ui, id, 0.0f);
    gfx_text_rect(ui->gfx, rect_make(ring.x + dia + 8, r.y, w - dia - 8, r.h), label, ui->th->text_primary, sc, 0);
    return ui_clicked(ui, id, r);
}
bool ui_segmented(Ui *ui, const char *id_label, const char **options, int count, int *index) {
    uint32_t base = ui_get_id(ui, id_label);
    int sc = ui->th->font_scale, i;
    float total = 4;
    bool changed = false;
    for (i = 0; i < count; i++) total += (float)gfx_text_width(options[i], sc) + 16;
    {
        Rect bar = ui_alloc(ui, total, 30);
        float x = bar.x + 2;
        gfx_fill_rounded(ui->gfx, bar, ui->th->bg_raised, ui->th->border, 8);
        for (i = 0; i < count; i++) {
            float w = (float)gfx_text_width(options[i], sc) + 16;
            Rect seg = rect_make(x, bar.y + 2, w, 26);
            uint32_t id = base + (uint32_t)(i * 131);
            bool over = rect_contains(seg, (float)ui->input.mx, (float)ui->input.my);
            if (over) ui->hot = id;
            if (ui->input.pressed && over) ui->active = id;
            if (*index == i) gfx_fill_rounded(ui->gfx, seg, ui->th->fill_primary, color_rgba(0,0,0,0), 6);
            else if (over) gfx_fill_rounded(ui->gfx, seg, ui->th->bg_hover, color_rgba(0,0,0,0), 6);
            gfx_text_rect(ui->gfx, seg, options[i], *index == i ? ui->th->on_accent : ui->th->text_secondary, sc, 1);
            if (ui->input.released && ui->active == id && over && *index != i) { *index = i; changed = true; }
            x += w;
        }
    }
    return changed;
}
void ui_badge(Ui *ui, const char *text) {
    int sc = 1;
    float w = (float)gfx_text_width(text, sc) + 12;
    Rect r = ui_alloc(ui, w, 20);
    gfx_fill_rounded(ui->gfx, r, ui->th->bg_active, ui->th->border, 10);
    gfx_text_rect(ui->gfx, r, text, ui->th->text_primary, sc, 1);
}
void ui_panel_begin(Ui *ui, Rect r, const char *title) {
    gfx_glass_panel(ui->gfx, r, ui->th->radius);
    if (title && title[0]) {
        gfx_text_rect(ui->gfx, rect_make(r.x + 16, r.y, r.w - 32, 36), title, ui->th->text_secondary, ui->th->font_scale, 0);
        gfx_fill_rect(ui->gfx, rect_make(r.x, r.y + 36, r.w, 1), ui->th->border);
        ui_set_area(ui, rect_make(r.x + 16, r.y + 48, r.w - 32, r.h - 48));
    } else {
        ui_set_area(ui, rect_inset(r, 14));
    }
}
void ui_panel_end(Ui *ui) { (void)ui; }
void ui_draw_swatch(Ui *ui, Color c, const char *name, const char *hex) {
    int sc = ui->th->font_scale;
    float w = 148, h = 64;
    Rect r = ui_alloc(ui, w, h);
    gfx_fill_rounded(ui->gfx, rect_make(r.x, r.y, w, 36), c, ui->th->border, ui->th->radius_sm);
    gfx_text(ui->gfx, (int)r.x, (int)r.y + 42, name, ui->th->text_primary, sc);
    /* hex under name would overflow; draw to right of name at small offset */
    (void)hex;
    if (ui->cursor_x + w > ui->area_x + ui->area_w) {
        ui->cursor_x = ui->area_x; ui->cursor_y += h + 8;
    }
}

