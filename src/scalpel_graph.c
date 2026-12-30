/* scalpel_graph.c - control-flow graph page: layered basic-block
   layout (DFS depth columns), elbow edge routing, pan/zoom canvas,
   click-to-goto. Follows the function containing the cursor. */
#include "scalpel_ui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#define NODE_W 300.0f
#define NODE_GAP_X 56.0f
#define NODE_GAP_Y 18.0f
#define MAX_SHOW 9
#define LINE_H 15.0f
#define HEAD_H 19.0f

typedef struct { float x, y, w, h; int depth, row; } NodePos;

static NodePos *g_pos = NULL;
static int *g_depth = NULL;
static int g_cap = 0;

static int clampi3(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }

static void gtext(Gfx *g, Rect r, const char *s, Color c, int align) {
    /* truncate, then optical centering (was top-anchored gfx_text) */
    char buf[256];
    size_t n = strlen(s);
    if (n >= sizeof buf) n = sizeof buf - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    while (n > 0 && gfx_text_width(buf, 1) > (int)r.w) buf[--n] = '\0';
    gfx_text_rect(g, r, buf, c, 1, align);
}
static bool mouse_in2(Ui *ui, Rect r) {
    return rect_contains(r, (float)ui->input.mx, (float)ui->input.my);
}
static float node_height(const CfgBlock *blk) {
    int shown = blk->ninsn < MAX_SHOW ? blk->ninsn : MAX_SHOW;
    float h = HEAD_H + shown * LINE_H + 6;
    if (blk->ninsn > MAX_SHOW) h += LINE_H;
    return h;
}

/* Function for the graph: the one containing the cursor, else the
   nearest preceding function, else the first. Returns func index. */
static int graph_func_index(ScalpelState *sc) {
    uint64_t va = 0;
    int i, best = -1;
    if (!sc->loaded || !sc->bin.data || sc->nfuncs == 0) return -1;
    binary_off_to_va(&sc->bin, sc->cursor, &va);
    for (i = 0; i < sc->nfuncs; i++) {
        if (va >= sc->funcs[i].addr) {
            best = i;
            /* subtraction form: hostile addr+size cannot wrap the test */
            if (sc->funcs[i].size && va - sc->funcs[i].addr < sc->funcs[i].size) return i;
        } else break;
    }
    return best >= 0 ? best : 0;
}

static void graph_ensure_cfg(App *app, const BinFunction *fn) {
    ScalpelState *sc = &app->sc;
    if (!fn) return;
    if (sc->cfg_addr == fn->addr && sc->cfg_size == fn->size && sc->cfg) return;
    free(sc->cfg); sc->cfg = NULL; sc->ncfg = 0;
    sc->cfg_addr = fn->addr;
    sc->cfg_size = fn->size;
    sc->ncfg = cfg_build(&sc->bin, fn->addr, fn->size ? fn->size : 0x1000, &sc->cfg);
    if (sc->ncfg < 0) sc->ncfg = 0;
}

/* Layered layout: DFS first-visit depths (columns), rows by VA order
   within each column. Returns content height in world units. */
static float graph_layout(ScalpelState *sc, float *out_w) {
    int n = sc->ncfg, i;
    float pitch = 0, maxh = 0, content_h;
    int maxdepth = 0;
    if (n <= 0) { *out_w = 0; return 0; }
    if (n > g_cap) {
        NodePos *np = (NodePos *)realloc(g_pos, (size_t)n * sizeof(NodePos));
        int *nd = (int *)realloc(g_depth, (size_t)n * sizeof(int));
        if (!np || !nd) { free(np ? np : g_pos); free(nd ? nd : g_depth); g_pos = NULL; g_depth = NULL; g_cap = 0; *out_w = 0; return 0; }
        g_pos = np; g_depth = nd; g_cap = n;
    }
    for (i = 0; i < n; i++) {
        g_depth[i] = -1;
        g_pos[i].w = NODE_W;
        g_pos[i].h = node_height(&sc->cfg[i]);
        if (g_pos[i].h > maxh) maxh = g_pos[i].h;
    }
    pitch = maxh + NODE_GAP_Y;
    /* iterative DFS for depths (branch successor first) */
    {
        int *stack = (int *)malloc((size_t)n * sizeof(int));
        int sp = 0;
        if (stack) {
            g_depth[0] = 0;
            stack[sp++] = 0;
            while (sp > 0) {
                int cur = stack[--sp];
                int succs[2];
                int k;
                succs[0] = sc->cfg[cur].succ1;
                succs[1] = sc->cfg[cur].succ2;
                for (k = 0; k < 2; k++) {
                    int s = succs[k];
                    if (s >= 0 && s < n && g_depth[s] < 0) {
                        g_depth[s] = g_depth[cur] + 1;
                        if (sp < n) stack[sp++] = s;
                    }
                }
            }
            free(stack);
        }
    }
    for (i = 0; i < n; i++) {
        if (g_depth[i] < 0) g_depth[i] = 0; /* unreachable: left column */
        if (g_depth[i] > maxdepth) maxdepth = g_depth[i];
    }
    /* rows: blocks are VA-sorted; count per depth in VA order */
    {
        int *rowcount = (int *)calloc((size_t)maxdepth + 1, sizeof(int));
        int maxrows = 0;
        if (!rowcount) { /* OOM: single-column fallback, still VA-ordered */
            for (i = 0; i < n; i++) {
                g_pos[i].depth = 0; g_pos[i].row = i;
                g_pos[i].x = 0; g_pos[i].y = (float)i * pitch;
            }
            *out_w = NODE_W;
            return (float)n * pitch - NODE_GAP_Y;
        }
        for (i = 0; i < n; i++) {
            int d = g_depth[i];
            g_pos[i].depth = d;
            g_pos[i].row = rowcount[d]++;
            if (rowcount[d] > maxrows) maxrows = rowcount[d];
        }
        for (i = 0; i < n; i++) {
            g_pos[i].x = (float)g_pos[i].depth * (NODE_W + NODE_GAP_X);
            g_pos[i].y = (float)g_pos[i].row * pitch;
        }
        content_h = maxrows > 0 ? (float)maxrows * pitch - NODE_GAP_Y : 0;
        free(rowcount);
    }
    *out_w = (float)(maxdepth + 1) * (NODE_W + NODE_GAP_X) - NODE_GAP_X;
    return content_h;
}

/* world -> screen */
static float sx_of(Rect canvas, ScalpelState *sc, float wx) {
    return canvas.x + (wx + sc->graph_pan_x) * sc->graph_zoom;
}
static float sy_of(Rect canvas, ScalpelState *sc, float wy) {
    return canvas.y + (wy + sc->graph_pan_y) * sc->graph_zoom;
}
static int world_to_px(float v) {
    /* clamp before cast: unbounded pan must not overflow float->int */
    if (!(v > -100000.0f)) return -100000; /* also catches NaN */
    if (v > 100000.0f) return 100000;
    return (int)(v + 0.5f);
}
static void seg_line(Gfx *g, float x0, float y0, float x1, float y1, Color c) {
    gfx_line(g, world_to_px(x0), world_to_px(y0), world_to_px(x1), world_to_px(y1), c);
}
static void dash_polyline(Gfx *g, const float *pts, int npts, Color c) {
    /* 7px on / 5px off dash, phase carried across segment joins */
    float phase = 0.0f;
    int i;
    for (i = 0; i + 1 < npts; i++) {
        float x0 = pts[2 * i], y0 = pts[2 * i + 1], x1 = pts[2 * i + 2], y1 = pts[2 * i + 3];
        float dx = x1 - x0, dy = y1 - y0;
        float len = sqrtf(dx * dx + dy * dy), t = 0.0f;
        if (len < 0.01f) continue;
        while (t < len) {
            bool on = phase < 7.0f;
            float room = on ? (7.0f - phase) : (12.0f - phase);
            float t1 = t + room;
            if (t1 > len) t1 = len;
            if (on)
                seg_line(g, x0 + dx * t / len, y0 + dy * t / len,
                         x0 + dx * t1 / len, y0 + dy * t1 / len, c);
            phase += (t1 - t);
            if (phase >= 12.0f) phase -= 12.0f;
            t = t1;
        }
    }
}
static void draw_edge_polyline(Gfx *g, const float *pts, int npts, Color c, bool dashed) {
    int i;
    if (dashed) { dash_polyline(g, pts, npts, c); return; }
    for (i = 0; i + 3 <= (npts - 1) * 2; i += 2)
        seg_line(g, pts[i], pts[i + 1], pts[i + 2], pts[i + 3], c);
}
static void arrow_right(Gfx *g, float x, float y, Color c) {
    seg_line(g, x, y, x - 8, y - 4, c);
    seg_line(g, x, y, x - 8, y + 4, c);
}
static void arrow_up(Gfx *g, float x, float y, Color c) {
    seg_line(g, x, y, x - 4, y + 8, c);
    seg_line(g, x, y, x + 4, y + 8, c);
}

static void draw_edge_badge(Gfx *g, Theme *th, float x, float y, const char *lbl, Color c) {
    Rect br = rect_make(x - 7.0f, y - 7.0f, 14.0f, 14.0f);
    gfx_fill_rounded(g, br, th->bg_canvas, c, 4);
    gtext(g, br, lbl, c, 1);
}

static void graph_fit(ScalpelState *sc, Rect canvas, float cw, float chh) {
    float zoom;
    if (cw <= 0 || chh <= 0) { sc->graph_zoom = 1.0f; return; }
    zoom = canvas.w / cw;
    if (canvas.h / chh < zoom) zoom = canvas.h / chh;
    if (zoom >= 0.45f) {
        /* whole graph readable: center it */
        if (zoom > 1.0f) zoom = 1.0f;
        sc->graph_zoom = zoom;
        sc->graph_pan_x = canvas.w / (2.0f * zoom) - cw / 2.0f;
        sc->graph_pan_y = canvas.h / (2.0f * zoom) - chh / 2.0f;
    } else {
        /* huge graph: anchor the entry block readable at top-left;
           the user pans/zooms from there (wheel zoom keeps focus) */
        sc->graph_zoom = 0.45f;
        sc->graph_pan_x = 14.0f / 0.45f;
        sc->graph_pan_y = 14.0f / 0.45f;
    }
}

static const char *term_label(int term) {
    switch (term) {
    case TERM_RET: return "ret";
    case TERM_JMP: return "jmp";
    case TERM_JCC: return "jcc";
    default: return "fall";
    }
}

void scalpel_draw_graph(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    Rect canvas;
    int fi, i, cursor_blk = -1;
    const BinFunction *fn = NULL;
    float content_w = 0, content_h = 0;
    char hdr[220];
    static uint64_t fitted_for = 0;

    if (!ui->input.down && sc->graph_dragging) sc->graph_dragging = false;
    if (!sc->loaded || !sc->bin.data || sc->nfuncs == 0) {
        gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);
        gtext(g, rect_make(area.x + 20, area.y + 20, area.w - 40, 18),
              "No functions to graph yet - open a binary first (Ctrl+O in Workspace).",
              th->text_muted, 0);
        return;
    }
    fi = graph_func_index(sc);
    if (fi < 0 || fi >= sc->nfuncs) fi = 0;
    fn = &sc->funcs[fi];
    graph_ensure_cfg(app, fn);
    content_h = graph_layout(sc, &content_w);
    canvas = rect_make(area.x + 10, area.y + 52, area.w - 20, area.h - 62);
    if (sc->ncfg > 0 && !g_pos) { /* layout OOM: say so instead of crashing */
        gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);
        gtext(g, rect_make(area.x + 20, area.y + 20, area.w - 40, 18),
              "Graph layout ran out of memory.", th->text_muted, 0);
        return;
    }
    if (sc->graph_zoom < 0 || fitted_for != fn->addr) { /* <0 = fit request (F key) */
        graph_fit(sc, canvas, content_w > 0 ? content_w : 1, content_h > 0 ? content_h : 1);
        fitted_for = fn->addr;
    }
    {
        IntelCtx ic;
        FuncIntel fintel;
        scalpel_intel_ctx(sc, &ic);
        if (intel_analyze_func(&ic, fn, &fintel))
            snprintf(hdr, sizeof hdr, "%s  0x%llx  -  %d blks, cx %d, loops %d, risk %d",
                     fn->name, (unsigned long long)fn->addr, sc->ncfg,
                     fintel.complexity, fintel.nloops, fintel.risk_score);
        else
            snprintf(hdr, sizeof hdr, "%s  0x%llx  size 0x%llx  -  %d block%s",
                     fn->name, (unsigned long long)fn->addr, (unsigned long long)fn->size, sc->ncfg,
                     sc->ncfg == 1 ? "" : "s");
    }
    /* header bar */
    gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);
    {
        Rect hr = rect_make(area.x + 12, area.y + 6, 420, 20);
        gtext(g, hr, "Control Flow", th->text_primary, 0);
        gtext(g, rect_make(area.x + 12, area.y + 30, area.w - 580 > 240 ? area.w - 580 : 240, 16), hdr, th->text_muted, 0);
    }
    {
        char zbuf[16];
        Rect zp = rect_make(area.x + area.w - 584, area.y + 12, 48, 24);
        snprintf(zbuf, sizeof zbuf, "%d%%", (int)(sc->graph_zoom * 100.0f + 0.5f));
        gfx_fill_rounded(g, zp, th->bg_raised, th->border, 5);
        gtext(g, zp, zbuf, th->text_secondary, 1);
        if (mouse_in2(ui, zp)) {
            ui->hot = 1;
            ui_tooltip(ui, "Current zoom level (click to reset to 100%)");
            if (ui->input.pressed) sc->graph_zoom = 1.0f;
        }
    }
    ui_set_area(ui, rect_make(area.x + area.w - 526, area.y + 10, 516, 28));
    ui_push_id(ui, "graph-bar");
    if (ui_button_primary(ui, "Pseudocode")) app->page = PAGE_INTEL;
    if (ui->hot == ui_get_id(ui, "Pseudocode")) ui_tooltip(ui, "Decompile current function into structured C (4)");
    if (ui_button(ui, "Prev func")) {
        int nf = fi > 0 ? fi - 1 : sc->nfuncs - 1;
        scalpel_goto_off(sc, sc->funcs[nf].off, true);
        sc->dis_top_off = sc->funcs[nf].off;
        fitted_for = (uint64_t)-1; /* force refit (0 is a valid addr) */
    }
    if (ui->hot == ui_get_id(ui, "Prev func")) ui_tooltip(ui, "Previous function ([)");
    if (ui_button(ui, "Next func")) {
        int nf = fi + 1 < sc->nfuncs ? fi + 1 : 0;
        scalpel_goto_off(sc, sc->funcs[nf].off, true);
        sc->dis_top_off = sc->funcs[nf].off;
        fitted_for = (uint64_t)-1;
    }
    if (ui->hot == ui_get_id(ui, "Next func")) ui_tooltip(ui, "Next function (])");
    if (ui_button(ui, "Fit")) {
        graph_fit(sc, canvas, content_w > 0 ? content_w : 1, content_h > 0 ? content_h : 1);
        fitted_for = fn->addr;
    }
    if (ui->hot == ui_get_id(ui, "Fit")) ui_tooltip(ui, "Fit control-flow graph to canvas (F)");
    if (ui_button(ui, "-")) {
        sc->graph_zoom = clampi3((int)(sc->graph_zoom * 100.0f / 1.15f), 25, 250) / 100.0f;
    }
    if (ui->hot == ui_get_id(ui, "-")) ui_tooltip(ui, "Zoom out (-)");
    if (ui_button_ghost(ui, "+")) {
        sc->graph_zoom = clampi3((int)(sc->graph_zoom * 100.0f * 1.15f), 25, 250) / 100.0f;
    }
    if (ui->hot == ui_get_id(ui, "+")) ui_tooltip(ui, "Zoom in (+)");
    ui_pop_id(ui);

    /* canvas background: deep floor + pan-stable dot grid */
    gfx_fill_rounded(g, canvas, th->bg_canvas, th->border, th->radius_sm);
    {
        float ox = fmodf(sc->graph_pan_x * sc->graph_zoom, 28.0f);
        float oy = fmodf(sc->graph_pan_y * sc->graph_zoom, 28.0f);
        float x, y;
        Color dc = color_with_alpha(th->border_strong, 34);
        for (y = canvas.y - oy; y < canvas.y + canvas.h; y += 28.0f)
            for (x = canvas.x - ox; x < canvas.x + canvas.w; x += 28.0f) {
                if (x < canvas.x || y < canvas.y) continue;
                gfx_fill_rect(g, rect_make(x, y, 1, 1), dc);
            }
    }
    /* cursor block */
    {
        uint64_t cva = 0;
        binary_off_to_va(&sc->bin, sc->cursor, &cva);
        cursor_blk = cfg_block_at(sc->cfg, sc->ncfg, cva);
    }
    /* edges first (under nodes) */
    for (i = 0; i < sc->ncfg; i++) {
        int succs[2], kinds[2], k;
        bool is_jcc = (sc->cfg[i].term == TERM_JCC);
        succs[0] = sc->cfg[i].succ1; kinds[0] = sc->cfg[i].edge1_kind;
        succs[1] = sc->cfg[i].succ2; kinds[1] = sc->cfg[i].edge2_kind;
        for (k = 0; k < 2; k++) {
            int s = succs[k];
            float ax0, ay0, ax1, ay1, pts[8];
            int npts;
            Color ec;
            bool dashed, hot;
            const char *badge = NULL;
            if (s < 0 || s >= sc->ncfg) continue;
            hot = (i == cursor_blk || s == cursor_blk);
            /* Semantic edge colors:
               - Conditional taken (T) = ok (green)
               - Conditional fallthrough (F) = danger (red)
               - Call = accent (dashed)
               - Unconditional/other = accent if hot, muted/border otherwise */
            if (kinds[k] == EDGE_CALL) {
                ec = th->accent;
            } else if (is_jcc && kinds[k] == EDGE_BRANCH) {
                ec = hot ? th->ok : color_with_alpha(th->ok, 125);
                badge = "T";
            } else if (is_jcc && kinds[k] == EDGE_FALL) {
                ec = hot ? th->danger : color_with_alpha(th->danger, 125);
                badge = "F";
            } else {
                ec = hot ? th->accent
                   : kinds[k] == EDGE_BRANCH ? th->text_muted : th->border_strong;
            }
            dashed = (kinds[k] == EDGE_CALL);
            if (s == i) { /* self-loop: small U under the node */
                float bx0 = sx_of(canvas, sc, g_pos[i].x + g_pos[i].w / 2);
                float by0 = sy_of(canvas, sc, g_pos[i].y + g_pos[i].h);
                float loop = 14.0f * sc->graph_zoom;
                if (loop < 6.0f) loop = 6.0f;
                pts[0] = bx0 - loop; pts[1] = by0;
                pts[2] = bx0 - loop; pts[3] = by0 + loop;
                pts[4] = bx0 + loop; pts[5] = by0 + loop;
                pts[6] = bx0 + loop; pts[7] = by0;
                draw_edge_polyline(g, pts, 4, ec, dashed);
                arrow_up(g, bx0 + loop, by0, ec);
                if (badge && sc->graph_zoom >= 0.55f)
                    draw_edge_badge(g, th, bx0, by0 + loop, badge, ec);
                continue;
            }
            if (g_pos[i].depth < g_pos[s].depth) {
                float yoff = is_jcc ? (k == 0 ? -7.0f : 7.0f) * sc->graph_zoom : 0.0f;
                ax0 = sx_of(canvas, sc, g_pos[i].x + g_pos[i].w);
                ay0 = sy_of(canvas, sc, g_pos[i].y + g_pos[i].h / 2) + yoff;
                ax1 = sx_of(canvas, sc, g_pos[s].x);
                ay1 = sy_of(canvas, sc, g_pos[s].y + g_pos[s].h / 2);
                pts[0] = ax0; pts[1] = ay0;
                pts[2] = (ax0 + ax1) / 2; pts[3] = ay0;
                pts[4] = (ax0 + ax1) / 2; pts[5] = ay1;
                pts[6] = ax1; pts[7] = ay1;
                npts = 4;
                if (ax1 < canvas.x - 50 || ax0 > canvas.x + canvas.w + 50) continue;
                draw_edge_polyline(g, pts, npts, ec, dashed);
                arrow_right(g, ax1, ay1, ec);
                if (badge && sc->graph_zoom >= 0.55f && ax0 + 16.0f < canvas.x + canvas.w)
                    draw_edge_badge(g, th, ax0 + 12.0f, ay0, badge, ec);
            } else {
                float xoff = is_jcc ? (k == 0 ? -10.0f : 10.0f) * sc->graph_zoom : 0.0f;
                float by = sy_of(canvas, sc, (g_pos[i].y + g_pos[i].h > g_pos[s].y + g_pos[s].h
                                                ? g_pos[i].y + g_pos[i].h : g_pos[s].y + g_pos[s].h) + 16.0f);
                float bx0 = sx_of(canvas, sc, g_pos[i].x + g_pos[i].w / 2) + xoff;
                float bx1 = sx_of(canvas, sc, g_pos[s].x + g_pos[s].w / 2);
                float by0 = sy_of(canvas, sc, g_pos[i].y + g_pos[i].h);
                float by1 = sy_of(canvas, sc, g_pos[s].y + g_pos[s].h);
                pts[0] = bx0; pts[1] = by0;
                pts[2] = bx0; pts[3] = by;
                pts[4] = bx1; pts[5] = by;
                pts[6] = bx1; pts[7] = by1;
                npts = 4;
                draw_edge_polyline(g, pts, npts, ec, dashed);
                arrow_up(g, bx1, by1, ec);
                if (badge && sc->graph_zoom >= 0.55f)
                    draw_edge_badge(g, th, bx0, by0 + 10.0f, badge, ec);
            }
        }
    }
    /* Compute minimap rect early so clicks inside minimap don't hit nodes beneath */
    {
        bool show_mm = (sc->ncfg > 1 && canvas.w > 340.0f && canvas.h > 220.0f &&
                        content_w > 1.0f && content_h > 1.0f);
        Rect mm = rect_make(canvas.x + canvas.w - 172.0f, canvas.y + canvas.h - 126.0f, 160.0f, 102.0f);
        bool in_mm = show_mm && mouse_in2(ui, mm);
        static bool mm_dragging = false;
        static int last_blk_click = -1;
        static double last_blk_time = -10.0;
        if (!ui->input.down) mm_dragging = false;

        /* nodes */
        for (i = 0; i < sc->ncfg; i++) {
            float nx = sx_of(canvas, sc, g_pos[i].x);
            float ny = sy_of(canvas, sc, g_pos[i].y);
            float nw = g_pos[i].w * sc->graph_zoom;
            float nh = g_pos[i].h * sc->graph_zoom;
            Rect nr;
            bool is_cursor = (i == cursor_blk);
            bool hover;
            const CfgBlock *blk = &sc->cfg[i];
            if (nx + nw < canvas.x || ny + nh < canvas.y ||
                nx > canvas.x + canvas.w || ny > canvas.y + canvas.h) continue;
            nr = rect_make(nx, ny, nw, nh);
            hover = !in_mm && !mm_dragging && mouse_in2(ui, nr);
            if (hover) {
                ui->hot = 1;
                ui_set_cursor(ui, UI_CUR_HAND);
            }
            /* subtle drop shadow, then body */
            gfx_fill_rounded(g, rect_make(nx + 2, ny + 3, nw, nh), color_rgba(0, 0, 0, 44), color_rgba(0,0,0,0), 6);
            gfx_fill_rounded(g, nr, is_cursor ? th->bg_hover : th->bg_raised,
                             is_cursor ? th->accent : (hover ? th->border_strong : th->border), 6);
            /* header strip */
            {
                float hh = HEAD_H * sc->graph_zoom;
                Color hc_fill = is_cursor ? th->accent_soft : (i == 0 ? th->bg_active : th->bg_panel);
                Color hc_text = is_cursor ? th->accent : th->text_secondary;
                char hb[96];
                gfx_fill_rounded(g, rect_make(nx + 1, ny + 1, nw - 2, hh), hc_fill, color_rgba(0,0,0,0), 5);
                gfx_fill_rect(g, rect_make(nx + 1, ny + hh - 4, nw - 2, 6), hc_fill);
                if (sc->graph_zoom >= 0.55f) {
                    char full[96];
                    float hw = nw * 0.68f;
                    snprintf(full, sizeof full, "B%d  0x%llx%s", i, (unsigned long long)blk->va,
                             i == 0 ? "  entry" : "");
                    if ((float)gfx_text_width(full, 1) <= hw - 8) {
                        snprintf(hb, sizeof hb, "%s", full);
                    } else {
                        char comp[64];
                        uint64_t rel = blk->va >= fn->addr ? blk->va - fn->addr : 0;
                        snprintf(comp, sizeof comp, "B%d +0x%llx", i, (unsigned long long)rel);
                        if ((float)gfx_text_width(comp, 1) <= hw - 8)
                            snprintf(hb, sizeof hb, "%s", comp);
                        else
                            snprintf(hb, sizeof hb, "B%d", i);
                    }
                    gtext(g, rect_make(nx + 8, ny + 3, hw, hh - 4), hb, hc_text, 0);
                    gtext(g, rect_make(nx + hw, ny + 3, nw - hw - 11, hh - 4), term_label(blk->term), hc_text, 2);
                } else {
                    snprintf(hb, sizeof hb, "B%d", i);
                    gtext(g, rect_make(nx + 8, ny + 3, nw - 16, hh - 4), hb, hc_text, 0);
                }
            }
            /* insns (only when nodes are wide enough for the text) */
            if (sc->graph_zoom > 0.7f) {
                size_t coff = blk->off;
                uint64_t cva = blk->va;
                int shown = blk->ninsn < MAX_SHOW ? blk->ninsn : MAX_SHOW;
                int li;
                for (li = 0; li < shown; li++) {
                    Insn ins;
                    int step = disasm_at(&sc->bin, coff, cva, &ins);
                    float ly = ny + HEAD_H * sc->graph_zoom + li * LINE_H * sc->graph_zoom;
                    if (step < 1) step = 1;
                    gtext(g, rect_make(nx + 8, ly + 1, nw - 14, LINE_H * sc->graph_zoom),
                          ins.text, ins.is_branch ? th->accent : (is_cursor ? th->text_primary : th->text_secondary), 0);
                    coff += (size_t)step;
                    cva += (uint64_t)step;
                }
                if (blk->ninsn > MAX_SHOW) {
                    char more[32];
                    float ly = ny + HEAD_H * sc->graph_zoom + shown * LINE_H * sc->graph_zoom;
                    snprintf(more, sizeof more, "+%d more", blk->ninsn - MAX_SHOW);
                    gtext(g, rect_make(nx + 8, ly + 1, nw - 14, LINE_H * sc->graph_zoom), more, th->text_muted, 0);
                }
            }
            if (ui->input.pressed && hover) {
                bool dbl = (last_blk_click == i && (ui->time - last_blk_time) < 0.42);
                last_blk_click = i;
                last_blk_time = ui->time;
                scalpel_goto_off(sc, blk->off, true);
                sc->focus = FOCUS_DISASM;
                if (dbl) app->page = PAGE_WORKSPACE;
            }
        }

        /* Interactive corner minimap */
        if (show_mm) {
            float pad = 8.0f;
            float mw = mm.w - pad * 2.0f, mh = mm.h - pad * 2.0f;
            float msx = mw / content_w, msy = mh / content_h;
            float ms = msx < msy ? msx : msy;
            float ox = mm.x + pad + (mw - content_w * ms) * 0.5f;
            float oy = mm.y + pad + (mh - content_h * ms) * 0.5f;
            float vx0, vy0, vw, vh;
            gfx_glass_panel(g, mm, 7);
            for (i = 0; i < sc->ncfg; i++) {
                float bx = ox + g_pos[i].x * ms;
                float by = oy + g_pos[i].y * ms;
                float bw = g_pos[i].w * ms;
                float bh = g_pos[i].h * ms;
                Color bc = (i == cursor_blk) ? th->accent
                         : (i == 0) ? th->ok : th->border_strong;
                if (bw < 3.0f) bw = 3.0f;
                if (bh < 2.0f) bh = 2.0f;
                gfx_fill_rect(g, rect_make(bx, by, bw, bh), bc);
            }
            /* current viewport rectangle on minimap */
            vx0 = ox + (-sc->graph_pan_x) * ms;
            vy0 = oy + (-sc->graph_pan_y) * ms;
            vw = (canvas.w / (sc->graph_zoom > 0.01f ? sc->graph_zoom : 1.0f)) * ms;
            vh = (canvas.h / (sc->graph_zoom > 0.01f ? sc->graph_zoom : 1.0f)) * ms;
            if (vx0 < mm.x + 2) { vw -= (mm.x + 2 - vx0); vx0 = mm.x + 2; }
            if (vy0 < mm.y + 2) { vh -= (mm.y + 2 - vy0); vy0 = mm.y + 2; }
            if (vx0 + vw > mm.x + mm.w - 2) vw = mm.x + mm.w - 2 - vx0;
            if (vy0 + vh > mm.y + mm.h - 2) vh = mm.y + mm.h - 2 - vy0;
            if (vw > 4.0f && vh > 4.0f) {
                Rect vr = rect_make(vx0, vy0, vw, vh);
                gfx_fill_rect(g, vr, color_with_alpha(th->accent, 36));
                gfx_stroke_rect(g, vr, th->accent, 1);
            }
            if (in_mm) {
                ui->hot = 1;
                ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Minimap: click or drag to pan view");
                if (ui->input.pressed) mm_dragging = true;
            }
            if (mm_dragging && ui->input.down && ms > 0.0001f) {
                float target_wx = ((float)ui->input.mx - ox) / ms;
                float target_wy = ((float)ui->input.my - oy) / ms;
                sc->graph_pan_x = canvas.w / (2.0f * sc->graph_zoom) - target_wx;
                sc->graph_pan_y = canvas.h / (2.0f * sc->graph_zoom) - target_wy;
            }
        }

        /* pan drag + wheel zoom (only when not starting on a node or minimap) */
        if (mouse_in2(ui, canvas) && !in_mm && !mm_dragging) {
            bool on_node = false;
            int k;
            for (k = 0; k < sc->ncfg; k++) {
                float nx = sx_of(canvas, sc, g_pos[k].x), ny = sy_of(canvas, sc, g_pos[k].y);
                Rect nr = rect_make(nx, ny, g_pos[k].w * sc->graph_zoom, g_pos[k].h * sc->graph_zoom);
                if (mouse_in2(ui, nr)) { on_node = true; break; }
            }
            if (ui->input.pressed && !on_node) {
                sc->graph_dragging = true;
                sc->graph_grab_x = (float)ui->input.mx;
                sc->graph_grab_y = (float)ui->input.my;
            }
            if (sc->graph_dragging && ui->input.down) {
                sc->graph_pan_x += ((float)ui->input.mx - sc->graph_grab_x) / sc->graph_zoom;
                sc->graph_pan_y += ((float)ui->input.my - sc->graph_grab_y) / sc->graph_zoom;
                sc->graph_grab_x = (float)ui->input.mx;
                sc->graph_grab_y = (float)ui->input.my;
            }
            if (ui->input.wheel != 0) {
                float factor = ui->input.wheel > 0 ? 1.13f : 0.885f;
                float nz = sc->graph_zoom * factor;
                float wx, wy;
                if (nz < 0.25f) nz = 0.25f;
                if (nz > 2.5f) nz = 2.5f;
                wx = ((float)ui->input.mx - canvas.x) / sc->graph_zoom - sc->graph_pan_x;
                wy = ((float)ui->input.my - canvas.y) / sc->graph_zoom - sc->graph_pan_y;
                sc->graph_zoom = nz;
                sc->graph_pan_x = ((float)ui->input.mx - canvas.x) / nz - wx;
                sc->graph_pan_y = ((float)ui->input.my - canvas.y) / nz - wy;
            }
        }
    }
    gtext(g, rect_make(canvas.x + canvas.w - 430, canvas.y + canvas.h - 18, 420, 14),
          "T=taken F=fall - drag pan - wheel zoom - dbl-click block -> disasm", th->text_muted, 2);
}

