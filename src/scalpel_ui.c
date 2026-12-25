/* scalpel_ui.c - RE workspace: sidebar, disassembly, hex editor,
   entropy strip, console. Immediate-mode on the app_shell toolkit:
   panes are custom-drawn with gfx_* + direct Input hit-testing. */
#include "scalpel_ui.h"
#include "scalpel_emu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <math.h>

#define ROW_H 18
#define CONSOLE_H 116
#define ENTROPY_H 20
#define DIV_W 6

static bool mouse_in(Ui *ui, Rect r) {
    return rect_contains(r, (float)ui->input.mx, (float)ui->input.my);
}
static int clampi2(int v, int lo, int hi) { return v < lo ? lo : (v > hi ? hi : v); }

static void draw_clip_rect(Gfx *g, Rect r, const char *s, Color c, int scale, int align) {
    /* truncate to the rect, then let gfx_text_rect do true optical
       centering (the old top-anchored gfx_text left every row's text
       sitting high in its cell) */
    char buf[256];
    size_t n = strlen(s);
    if (n >= sizeof buf) n = sizeof buf - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    while (n > 0 && gfx_text_width(buf, scale) > (int)r.w) buf[--n] = '\0';
    gfx_text_rect(g, r, buf, c, scale, align);
}

/* Vertical scrollbar in `track`. first/visible/total in row units.
   Returns the (possibly adjusted) first row. Handles page clicks and
   thumb drags via sc->scroll_drag (pane_id distinguishes panes). */
static int draw_vscroll(Ui *ui, ScalpelState *sc, int pane_id, Rect track,
                        int first, int visible, int total) {
    Gfx *g = ui->gfx; Theme *th = ui->th;
    float thumb_h, thumb_y;
    int max_first;
    if (total <= visible || total <= 0 || track.h < 20) {
        if (total > visible) { /* tiny track: faint full-height rail */
            gfx_fill_rounded(g, track, th->bg_raised, color_rgba(0,0,0,0), 3);
        }
        return first;
    }
    max_first = total - visible;
    if (first < 0) first = 0;
    if (first > max_first) first = max_first;
    thumb_h = track.h * (float)visible / (float)total;
    if (thumb_h < 24) thumb_h = 24;
    thumb_y = track.y + (track.h - thumb_h) * (float)first / (float)max_first;
    gfx_fill_rounded(g, track, th->bg_raised, color_rgba(0,0,0,0), 3);
    {
        Rect thumb = rect_make(track.x, thumb_y, track.w, thumb_h);
        Color tc = (sc->scroll_drag && sc->scroll_drag_pane == pane_id) ? th->text_muted : th->thumb;
        gfx_fill_rounded(g, thumb, tc, color_rgba(0,0,0,0), 3);
        if (mouse_in(ui, track)) ui->hot = 1;
        if (ui->input.pressed && mouse_in(ui, track)) {
            if (mouse_in(ui, thumb)) {
                sc->scroll_drag = true;
                sc->scroll_drag_pane = pane_id;
                sc->scroll_drag_grab = (float)ui->input.my - thumb_y;
                ui->active = 0x5CA11u + (uint32_t)pane_id;
            } else {
                /* page toward the click */
                float frac = ((float)ui->input.my - track.y) / track.h;
                first = clampi2((int)(frac * (float)total - visible / 2.0f), 0, max_first);
            }
        }
        if (sc->scroll_drag && sc->scroll_drag_pane == pane_id && ui->input.down) {
            float span = track.h - thumb_h;
            if (span > 0) {
                float f = ((float)ui->input.my - sc->scroll_drag_grab - track.y) / span;
                first = clampi2((int)(f * (float)max_first + 0.5f), 0, max_first);
            }
        }
    }
    return first;
}

/* Dot-grid texture for canvas gutters and empty pane space. */
static void draw_dot_grid(Gfx *g, Rect r, int spacing, Color c) {
    int x, y;
    if (spacing < 8 || r.w < 4 || r.h < 4) return;
    for (y = (int)r.y + spacing / 2; y < (int)(r.y + r.h); y += spacing)
        for (x = (int)r.x + spacing / 2; x < (int)(r.x + r.w); x += spacing)
            gfx_fill_rect(g, rect_make((float)x, (float)y, 1, 1), c);
}

/* Pane surface: panel fill, hairline border (stronger when focused),
   and a faint top specular so panes catch the canvas light. */
static void pane_frame(Ui *ui, Rect area, bool focused) {
    Gfx *g = ui->gfx; Theme *th = ui->th;
    gfx_fill_rounded(g, area, th->bg_panel, focused ? th->border_strong : th->border, th->radius_sm);
    gfx_fill_rect(g, rect_make(area.x + th->radius_sm, area.y + 1, area.w - 2 * th->radius_sm, 1),
                  color_with_alpha(th->text_primary, focused ? 46 : 22));
}

static void pane_header(Ui *ui, Rect area, const char *title, const char *right, bool focused) {
    Gfx *g = ui->gfx; Theme *th = ui->th;
    (void)g;
    gfx_text_rect(g, rect_make(area.x + 10, area.y + 3, 130, 16), title,
                  focused ? th->text_primary : th->text_secondary, 1, 0);
    if (right && right[0])
        draw_clip_rect(g, rect_make(area.x + 140, area.y + 3, area.w - 150, 16), right, th->text_muted, 1, 2);
}

static bool bookmark_at(const ScalpelState *sc, size_t off) {
    int i;
    for (i = 0; i < sc->nmarks; i++) if (sc->marks[i].off == off) return true;
    return false;
}
static int va_digits(const BinaryFile *b) {
    uint64_t mx = 0;
    int i, d = 1;
    for (i = 0; i < b->nsec; i++) {
        /* saturating end: hostile vaddr+mem_size must not wrap the digit count */
        uint64_t e = b->secs[i].mem_size > UINT64_MAX - b->secs[i].vaddr
                         ? UINT64_MAX : b->secs[i].vaddr + b->secs[i].mem_size;
        if (e > mx) mx = e;
    }
    if (b->entry > mx) mx = b->entry;
    while (mx >>= 4) d++;
    return d < 8 ? 8 : d;
}
static void fmt_va(char *buf, size_t cap, uint64_t va) {
    snprintf(buf, cap, "%llx", (unsigned long long)va);
}
static void fmt_off(char *buf, size_t cap, size_t off, int digits) {
    char tmp[32];
    size_t n, i, zeros, w;
    if (!buf || cap == 0) return;
    if (digits < 1) digits = 1;
    if (digits > 200) digits = 200; /* display width sanity; writes stay < cap */
    snprintf(tmp, sizeof tmp, "%zx", off);
    n = strlen(tmp);
    zeros = (size_t)digits > n ? (size_t)digits - n : 0;
    w = 0;
    for (i = 0; i < zeros && w + 1 < cap; i++) buf[w++] = '0';
    for (i = 0; tmp[i] && w + 1 < cap; i++) buf[w++] = tmp[i];
    buf[w] = '\0';
}

/* ---------------- sidebar ---------------- */
static bool name_matches(const char *name, const char *filter) {
    size_t fl, i;
    if (!filter || !filter[0]) return true;
    fl = strlen(filter);
    for (i = 0; name[i]; i++) {
        size_t j = 0;
        while (j < fl && name[i + j] &&
               tolower((unsigned char)name[i + j]) == tolower((unsigned char)filter[j])) j++;
        if (j == fl) return true;
    }
    return false;
}
static int collect_cursor_xrefs(const ScalpelState *sc, XrefEdge *out, int max_out, int *out_nin) {
    uint64_t va = 0;
    const BinFunction *fn;
    int nin = 0, nout = 0;
    if (out_nin) *out_nin = 0;
    if (!sc || !sc->bin.data || !sc->xref_edges || sc->nxref_edges <= 0) return 0;
    if (!binary_off_to_va(&sc->bin, sc->cursor, &va)) return 0;
    nin = analysis_xrefs_to(sc->xref_edges, sc->nxref_edges, va, 1, out, max_out);
    if (nin > max_out) nin = max_out;
    if (out_nin) *out_nin = nin;
    fn = scalpel_function_at(sc, va);
    if (fn && nin < max_out) {
        nout = analysis_xrefs_from(sc->xref_edges, sc->nxref_edges, fn->addr,
                                   fn->size ? fn->size : 0x400, out + nin, max_out - nin);
        if (nout > max_out - nin) nout = max_out - nin;
    }
    return nin + nout;
}
static int side_count(const ScalpelState *sc) {
    int i, n = 0;
    switch (sc->side_tab) {
    case SIDE_SECTIONS: return sc->bin.nsec;
    case SIDE_STRINGS:
        for (i = 0; i < sc->nstrings; i++)
            if (name_matches(sc->strings[i].text, sc->func_filter)) n++;
        return n;
    case SIDE_BOOKMARKS: return sc->nmarks;
    case SIDE_XREFS: {
        XrefEdge tmp[128];
        return collect_cursor_xrefs(sc, tmp, 128, NULL);
    }
    case SIDE_SYMBOLS:
        for (i = 0; i < sc->bin.nsym; i++)
            if (name_matches(sc->bin.syms[i].name, sc->func_filter)) n++;
        return n;
    case SIDE_FUNCTIONS:
    default:
        for (i = 0; i < sc->nfuncs; i++)
            if (name_matches(sc->funcs[i].name, sc->func_filter)) n++;
        return n;
    }
}
static void side_goto_ordinal(ScalpelState *sc, int ord) {
    int i, seen = 0;
    if (ord < 0) return;
    switch (sc->side_tab) {
    case SIDE_SECTIONS:
        if (ord < sc->bin.nsec) {
            const BinSection *s = &sc->bin.secs[ord];
            scalpel_goto_off(sc, (size_t)s->file_off, true);
            sc->sel_start = (size_t)s->file_off;
            sc->sel_end = (size_t)(s->file_off + s->file_size);
            if (sc->sel_start > sc->bin.len) sc->sel_start = sc->bin.len;
            if (sc->sel_end > sc->bin.len) sc->sel_end = sc->bin.len;
            sc->sel_anchor = sc->sel_start;
        }
        break;
    case SIDE_STRINGS:
        for (i = 0; i < sc->nstrings; i++) {
            if (!name_matches(sc->strings[i].text, sc->func_filter)) continue;
            if (seen == ord) {
                const BinString *s = &sc->strings[i];
                scalpel_goto_off(sc, s->off, true);
                sc->sel_start = s->off;
                sc->sel_end = s->off + (size_t)s->len;
                if (sc->sel_start > sc->bin.len) sc->sel_start = sc->bin.len;
                if (sc->sel_end > sc->bin.len) sc->sel_end = sc->bin.len;
                sc->sel_anchor = sc->sel_start;
                return;
            }
            seen++;
        }
        break;
    case SIDE_BOOKMARKS:
        if (ord < sc->nmarks) scalpel_goto_off(sc, sc->marks[ord].off, true);
        break;
    case SIDE_XREFS: {
        XrefEdge tmp[128];
        int nin = 0, tot = collect_cursor_xrefs(sc, tmp, 128, &nin);
        if (ord < tot) {
            uint64_t target = (ord < nin) ? tmp[ord].from_va : tmp[ord].to_va;
            scalpel_goto_va(sc, target);
        }
        break;
    }
    case SIDE_SYMBOLS:
        for (i = 0; i < sc->bin.nsym; i++) {
            if (!name_matches(sc->bin.syms[i].name, sc->func_filter)) continue;
            if (seen == ord) {
                if (sc->bin.syms[i].addr) scalpel_goto_va(sc, sc->bin.syms[i].addr);
                return;
            }
            seen++;
        }
        break;
    case SIDE_FUNCTIONS:
    default:
        for (i = 0; i < sc->nfuncs; i++) {
            if (!name_matches(sc->funcs[i].name, sc->func_filter)) continue;
            if (seen == ord) {
                scalpel_goto_off(sc, sc->funcs[i].off, true);
                sc->dis_top_off = sc->funcs[i].off;
                return;
            }
            seen++;
        }
        break;
    }
}

static const char *const SIDE_NAMES[SIDE_COUNT] = {
    "Sections", "Functions", "Strings", "Bookmarks", "Xrefs", "Symbols"
};


static void draw_sidebar(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    float tab_w = area.w / 3.0f; /* 3x2 grid: all 6 RE views in the same compact 58px header */
    Rect list;
    int i, visible, total, ord = 0;
    char hdr[128];
    XrefEdge xtmp[128];
    int xnin = 0, xtot = 0;

    gfx_fill_rect(g, area, th->bg_panel);
    gfx_fill_rect(g, rect_make(area.x + area.w - 1, area.y, 1, area.h), th->border);
    /* Only registered tabs have a label and an interactive row. */
    if (sc->side_tab < 0 || sc->side_tab >= SIDE_COUNT || !SIDE_NAMES[sc->side_tab])
        sc->side_tab = SIDE_SECTIONS;
    for (i = 0; i < SIDE_COUNT; i++) {
        if (!SIDE_NAMES[i]) continue;
        Rect tr = rect_make(area.x + 2 + (float)(i % 3) * tab_w,
                            area.y + 6 + (float)(i / 3) * 26, tab_w - 4, 22);
        bool sel = (sc->side_tab == i);
        if (sel) gfx_fill_rounded(g, tr, th->accent_soft, color_rgba(0,0,0,0), 6);
        else if (mouse_in(ui, tr)) gfx_fill_rounded(g, tr, th->bg_hover, color_rgba(0,0,0,0), 6);
        draw_clip_rect(g, tr, SIDE_NAMES[i], sel ? th->accent : th->text_secondary, 1, 1);
        if (ui->input.pressed && mouse_in(ui, tr)) {
            sc->side_tab = i;
            sc->side_scroll = 0; sc->side_sel = 0;
            sc->focus = FOCUS_SIDE;
        }
        if (mouse_in(ui, tr)) ui->hot = 1;
    }
    if (sc->side_tab == SIDE_XREFS) xtot = collect_cursor_xrefs(sc, xtmp, 128, &xnin);
    snprintf(hdr, sizeof hdr, "%s - %d", SIDE_NAMES[sc->side_tab],
             sc->side_tab == SIDE_XREFS ? xtot : side_count(sc));
    {
        Rect hr = rect_make(area.x + 10, area.y + 58, area.w - 20, 14);
        gfx_text_rect(g, hr, hdr, th->text_muted, 1, 0);
    }
    list = rect_make(area.x + 6, area.y + 76, area.w - 14, area.h - 82);
    if (sc->side_tab == SIDE_FUNCTIONS || sc->side_tab == SIDE_STRINGS || sc->side_tab == SIDE_SYMBOLS) {
        ui_set_area(ui, rect_make(area.x + 8, area.y + 76, area.w - 16, 28));
        ui_push_id(ui, "side");
        ui_text_input_ph(ui, "func-filter", sc->func_filter, sizeof sc->func_filter, area.w - 16, "Filter...");
        ui_pop_id(ui);
        list.y += 34; list.h -= 34;
    }
    visible = (int)(list.h / ROW_H);
    if (visible < 1) visible = 1;
    sc->side_visible_rows = visible;
    total = (sc->side_tab == SIDE_XREFS) ? xtot : side_count(sc);
    if (sc->side_sel >= total) sc->side_sel = total > 0 ? total - 1 : 0;
    if (sc->side_sel < 0) sc->side_sel = 0;
    if (sc->side_scroll > total - visible) sc->side_scroll = total - visible;
    if (sc->side_scroll < 0) sc->side_scroll = 0;
    if (mouse_in(ui, list) && ui->input.wheel != 0) {
        sc->side_scroll -= ui->input.wheel * 3;
        if (sc->side_scroll < 0) sc->side_scroll = 0;
        if (sc->side_scroll > total - visible) sc->side_scroll = total - visible;
        if (sc->side_scroll < 0) sc->side_scroll = 0;
    }
    if (ui->input.pressed && mouse_in(ui, list)) sc->focus = FOCUS_SIDE;

    /* rows: single pass with filtered ordinal */
    {
        int digs = va_digits(&sc->bin);
        int addr_w = digs * gfx_text_width("0", 1) + 10;
        int count_list = (sc->side_tab == SIDE_SECTIONS) ? sc->bin.nsec
                       : (sc->side_tab == SIDE_STRINGS) ? sc->nstrings
                       : (sc->side_tab == SIDE_BOOKMARKS) ? sc->nmarks
                       : (sc->side_tab == SIDE_XREFS) ? xtot
                       : (sc->side_tab == SIDE_SYMBOLS) ? sc->bin.nsym : sc->nfuncs;
        for (i = 0; i < count_list; i++) {
            Rect rr;
            bool is_sel, hover;
            if (sc->side_tab == SIDE_FUNCTIONS && !name_matches(sc->funcs[i].name, sc->func_filter))
                continue;
            if (sc->side_tab == SIDE_STRINGS && !name_matches(sc->strings[i].text, sc->func_filter))
                continue;
            if (sc->side_tab == SIDE_SYMBOLS && !name_matches(sc->bin.syms[i].name, sc->func_filter))
                continue;
            if (ord < sc->side_scroll) { ord++; continue; }
            if (ord >= sc->side_scroll + visible) break; /* ord only grows: rest is off-screen */
            rr = rect_make(list.x, list.y + (ord - sc->side_scroll) * ROW_H, list.w - 10, ROW_H - 2);
            is_sel = (ord == sc->side_sel && sc->focus == FOCUS_SIDE);
            hover = mouse_in(ui, rr);
            if (is_sel) gfx_fill_rounded(g, rr, th->selection, color_rgba(0,0,0,0), 5);
            else if (hover) gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 5);
            if (hover) ui->hot = 1;
            if (sc->side_tab == SIDE_SECTIONS) {
                const BinSection *s = &sc->bin.secs[i];
                char va[24], fl[8];
                bool cur = sc->cursor >= s->file_off && sc->cursor < s->file_off + s->file_size;
                int fi = 0, cw0 = gfx_text_width("0", 1);
                int va_w = digs * cw0 + 4, fl_w = 26, nam_w;
                fmt_va(va, sizeof va, s->vaddr);
                if (s->flags & BIN_SEC_READ) fl[fi++] = 'R';
                if (s->flags & BIN_SEC_WRITE) fl[fi++] = 'W';
                if (s->flags & BIN_SEC_EXEC) fl[fi++] = 'X';
                fl[fi] = '\0';
                nam_w = (int)rr.w - va_w - fl_w - 22;
                if (nam_w < 30) nam_w = 30;
                draw_clip_rect(g, rect_make(rr.x + 6, rr.y, (float)nam_w, rr.h), s->name[0] ? s->name : "(unnamed)",
                               cur ? th->text_primary : th->text_secondary, 1, 0);
                draw_clip_rect(g, rect_make(rr.x + rr.w - (float)(va_w + fl_w + 10), rr.y, (float)fl_w, rr.h), fl,
                               (s->flags & BIN_SEC_EXEC) ? th->accent : th->text_muted, 1, 2);
                draw_clip_rect(g, rect_make(rr.x + rr.w - (float)va_w - 6, rr.y, (float)va_w, rr.h), va,
                               (s->flags & BIN_SEC_EXEC) ? th->text_secondary : th->text_muted, 1, 2);
            } else if (sc->side_tab == SIDE_FUNCTIONS) {
                const BinFunction *fn = &sc->funcs[i];
                char va[24], xr[24];
                int xc = analysis_xref_count_for(sc->xrefs, sc->nxrefs, fn->addr);
                bool cur = (sc->cursor == fn->off);
                bool renamed = (collab_get_rename(&sc->collab, fn->addr) != NULL);
                fmt_va(va, sizeof va, fn->addr);
                while ((int)strlen(va) < digs) { memmove(va + 1, va, strlen(va) + 1); va[0] = '0'; }
                draw_clip_rect(g, rect_make(rr.x + 6, rr.y, addr_w, rr.h), va, th->text_muted, 1, 0);
                draw_clip_rect(g, rect_make(rr.x + addr_w + 10, rr.y, rr.w - addr_w - 44, rr.h), fn->name,
                               cur ? th->text_primary : renamed ? th->ok
                                   : fn->source == 3 ? th->text_muted : th->text_secondary, 1, 0);
                if (xc > 0) {
                    snprintf(xr, sizeof xr, "x%d", xc);
                    draw_clip_rect(g, rect_make(rr.x + rr.w - 36, rr.y, 30, rr.h), xr, th->text_muted, 1, 2);
                }
            } else if (sc->side_tab == SIDE_STRINGS) {
                const BinString *s = &sc->strings[i];
                char va[24];
                char disp[100]; /* wide strings shown as L"text" */
                char xr[24];
                int xc = analysis_xref_count_in(sc->dxrefs, sc->ndxrefs, s->va, (uint64_t)s->len);
                bool cur = sc->cursor == s->off;
                {
                    const BinSection *ssec = binary_section_at_off(&sc->bin, s->off);
                    if (!ssec || !(ssec->flags & BIN_SEC_ALLOC)) snprintf(va, sizeof va, "@%llx", (unsigned long long)s->off);
                    else fmt_va(va, sizeof va, s->va);
                }
                if (s->enc == BIN_STR_UTF16LE) snprintf(disp, sizeof disp, "L\"%s\"", s->text);
                else snprintf(disp, sizeof disp, "%s", s->text);
                draw_clip_rect(g, rect_make(rr.x + 6, rr.y, addr_w, rr.h), va, th->text_muted, 1, 0);
                draw_clip_rect(g, rect_make(rr.x + addr_w + 10, rr.y, rr.w - addr_w - (xc > 0 ? 44 : 16), rr.h), disp,
                               cur ? th->text_primary : th->text_secondary, 1, 0);
                if (xc > 0) {
                    snprintf(xr, sizeof xr, "x%d", xc);
                    draw_clip_rect(g, rect_make(rr.x + rr.w - 36, rr.y, 30, rr.h), xr, th->text_muted, 1, 2);
                }
            } else if (sc->side_tab == SIDE_XREFS) {
                bool is_in = (i < xnin);
                uint64_t tva = is_in ? xtmp[i].from_va : xtmp[i].to_va;
                char tname[96], rowbuf[160];
                const char *kt = xtmp[i].kind == XREF_CALL ? "call"
                               : xtmp[i].kind == XREF_JMP ? "jmp"
                               : xtmp[i].kind == XREF_JCC ? "jcc" : "data";
                scalpel_display_name(sc, tva, tname, sizeof tname);
                snprintf(rowbuf, sizeof rowbuf, "%s [%s] %s", is_in ? "<-" : "->", kt, tname);
                draw_clip_rect(g, rect_make(rr.x + 6, rr.y, rr.w - 12, rr.h), rowbuf,
                               is_in ? th->ok : th->accent, 1, 0);
            } else if (sc->side_tab == SIDE_SYMBOLS) {
                const BinSymbol *sym = &sc->bin.syms[i];
                char va[24];
                const char *rn = sym->addr ? collab_get_rename(&sc->collab, sym->addr) : NULL;
                fmt_va(va, sizeof va, sym->addr);
                draw_clip_rect(g, rect_make(rr.x + 6, rr.y, addr_w, rr.h), va, th->text_muted, 1, 0);
                draw_clip_rect(g, rect_make(rr.x + addr_w + 10, rr.y, rr.w - addr_w - 16, rr.h),
                               rn ? rn : sym->name, rn ? th->ok : th->text_secondary, 1, 0);
            } else { /* bookmarks */
                const BookmarkRec *mk = &sc->marks[i];
                char offb[24];
                fmt_off(offb, sizeof offb, mk->off, 8);
                draw_clip_rect(g, rect_make(rr.x + 6, rr.y, addr_w, rr.h), offb, th->text_muted, 1, 0);
                draw_clip_rect(g, rect_make(rr.x + addr_w + 10, rr.y, rr.w - addr_w - 16, rr.h), mk->note,
                               th->text_secondary, 1, 0);
            }
            if (hover && ui->input.pressed) {
                sc->side_sel = ord;
                sc->focus = FOCUS_SIDE;
                side_goto_ordinal(sc, ord);
            }
            ord++;
        }
        if (total == 0) {
            const char *msg = sc->side_tab == SIDE_BOOKMARKS ? "No bookmarks - press B to add one"
                            : sc->side_tab == SIDE_FUNCTIONS ? "No functions found"
                            : sc->side_tab == SIDE_XREFS ? "No xrefs at cursor (X refreshes)"
                            : sc->side_tab == SIDE_SYMBOLS ? "No symbols found"
                            : sc->side_tab == SIDE_STRINGS ? "No strings found" : "No sections";
            draw_clip_rect(g, rect_make(list.x + 8, list.y + 6, list.w - 16, 16), msg, th->text_muted, 1, 0);
        }
    }
    sc->side_scroll = draw_vscroll(ui, sc, 3, rect_make(list.x + list.w - 6, list.y, 6, list.h),
                                   sc->side_scroll, visible, total);
}

static bool micro_pill(Ui *ui, Rect r, const char *label, const char *tip, bool active, bool enabled) {
    Gfx *g = ui->gfx; Theme *th = ui->th;
    bool hov = enabled && mouse_in(ui, r);
    Color fill = active ? th->accent_soft : (hov ? th->bg_hover : th->bg_raised);
    Color brd = active ? th->accent : (hov ? th->border_strong : th->border);
    Color tc = !enabled ? th->text_disabled : (active ? th->accent : (hov ? th->text_primary : th->text_secondary));
    if (hov) { ui->hot = 1; if (tip && tip[0]) ui_tooltip(ui, tip); }
    gfx_fill_rounded(g, r, fill, brd, 4);
    draw_clip_rect(g, r, label, tc, 1, 1);
    return hov && ui->input.pressed;
}

static void copy_va_clipboard(ScalpelState *sc, uint64_t va) {
    char buf[32];
    snprintf(buf, sizeof buf, "0x%llx", (unsigned long long)va);
    if (SDL_WasInit(SDL_INIT_VIDEO)) SDL_SetClipboardText(buf);
    scalpel_set_status(sc, "copied %s", buf);
}

static void copy_hex_clipboard(ScalpelState *sc, size_t off, size_t len) {
    char buf[512];
    size_t i, n = len, pos = 0;
    if (!sc->bin.data || off >= sc->bin.len) return;
    if (n == 0) n = 1;
    if (n > 128) n = 128;
    if (n > sc->bin.len - off) n = sc->bin.len - off;
    buf[0] = '\0';
    for (i = 0; i < n && pos + 4 < sizeof buf; i++)
        pos += (size_t)snprintf(buf + pos, sizeof buf - pos, "%s%02x", i ? " " : "", sc->bin.data[off + i]);
    if (SDL_WasInit(SDL_INIT_VIDEO)) SDL_SetClipboardText(buf);
    scalpel_set_status(sc, "copied %zu hex byte(s)", n);
}

/* ---------------- disassembly pane ---------------- */
static void draw_disasm(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    BinaryFile *b = &sc->bin;
    Rect body;
    int visible, row = 0, digs = va_digits(b);
    int w0 = gfx_text_width("0", 1);
    int gutter_w = digs * w0 + 24;
    /* Adaptive byte column: ARM64 is always 4 bytes; x86 shows up to 7 bytes cleanly,
       reclaiming ~160px for instructions, resolved symbols, strings, and comments. */
    int max_bshow = (b->arch == ARCH_ARM64) ? 4 : 7;
    int bytes_w = (max_bshow * 3 + 1) * w0 + 8;
    int mnem_w = 10 * w0 + 6;
    int start_i, guard = 0;
    size_t off;
    uint64_t va = 0;

    pane_frame(ui, area, sc->focus == FOCUS_DISASM);

    /* Top Location Breadcrumb + History + 1-Click Quick-Action Bar */
    {
        float hx = area.x + 8, hy = area.y + 4, hh = 18.0f;
        uint64_t cva = 0;
        const BinSection *csec = binary_section_at_off(b, sc->cursor);
        const BinFunction *cfn = NULL;
        char crumb[160];
        bool can_back = sc->hist_pos > 0;
        bool can_fwd = sc->hist_pos >= 0 && sc->hist_pos + 1 < sc->hist_n;
        float right_x = area.x + area.w - 8;

        if (micro_pill(ui, rect_make(hx, hy, 22, hh), "<", "Navigation Back (Alt+Left / Backspace)", false, can_back))
            scalpel_hist_back(sc);
        hx += 25;
        if (micro_pill(ui, rect_make(hx, hy, 22, hh), ">", "Navigation Forward (Alt+Right)", false, can_fwd))
            scalpel_hist_fwd(sc);
        hx += 28;

        /* Right-aligned minimal 1-click pills (Rename/Comment/Xrefs live in right-click & Cmd+K) */
        {
            static const struct { const char *lbl; const char *tip; float w; } Q[] = {
                { "Code",    "Decompile current function to C pseudocode (4)",       42 },
                { "Graph",   "Control-Flow Graph of current function (2)",           46 },
                { "Emulate", "Run sandboxed dynamic emulator at cursor function",    58 }
            };
            int qi;
            for (qi = 0; qi < 3; qi++) {
                Rect qr = rect_make(right_x - Q[qi].w, hy, Q[qi].w, hh);
                if (qr.x < hx + 90) break;
                if (micro_pill(ui, qr, Q[qi].lbl, Q[qi].tip, false, true)) {
                    if (qi == 0) { app->page = PAGE_INTEL; sc->intel_subtab = 0; }
                    else if (qi == 1) app->page = PAGE_GRAPH;
                    else if (qi == 2) {
                        uint64_t qva = 0;
                        const BinFunction *qfn = NULL;
                        EmuTrace tr;
                        binary_off_to_va(b, sc->cursor, &qva);
                        if (qva) qfn = scalpel_function_at(sc, qva);
                        if (qfn) qva = qfn->addr;
                        if (qva && emu_run(b, qva, 512, NULL, NULL, NULL, &tr)) {
                            char em[160];
                            snprintf(em, sizeof em, "Emulated 0x%llx: %d insns, %d calls, %d runtime buf(s) - %s",
                                     (unsigned long long)qva, tr.steps_executed, tr.ncalls, tr.nbufs, tr.stop_reason);
                            scalpel_set_status(sc, "%s", em);
                            scalpel_consolef(sc, "%s", em);
                            collab_msg_send(&sc->collab, "dyn", "*", "finding", qva, em);
                        } else {
                            scalpel_set_status(sc, "sandbox emulation requires mapped x86-64/ARM64 code");
                        }
                    }
                }
                right_x = qr.x - 4;
            }
        }

        /* Breadcrumb: [section] > function +0xoffset */
        if (binary_off_to_va(b, sc->cursor, &cva)) cfn = scalpel_function_at(sc, cva);
        if (cfn) {
            uint64_t rel = cva >= cfn->addr ? cva - cfn->addr : 0;
            if (rel)
                snprintf(crumb, sizeof crumb, "%s  >  %s +0x%llx",
                         csec && csec->name[0] ? csec->name : "code", cfn->name, (unsigned long long)rel);
            else
                snprintf(crumb, sizeof crumb, "%s  >  %s",
                         csec && csec->name[0] ? csec->name : "code", cfn->name);
        } else {
            snprintf(crumb, sizeof crumb, "%s  >  0x%llx  (%s)",
                     csec && csec->name[0] ? csec->name : "file",
                     (unsigned long long)(cva ? cva : sc->cursor), binary_arch_name(b->arch));
        }
        {
            Rect cr = rect_make(hx, hy, right_x - hx - 6, hh);
            bool chov = cfn && mouse_in(ui, cr);
            if (chov) { ui->hot = 1; ui_tooltip(ui, "Click to jump to function start"); }
            draw_clip_rect(g, cr, crumb, chov ? th->accent : (sc->focus == FOCUS_DISASM ? th->text_primary : th->text_secondary), 1, 0);
            if (chov && ui->input.pressed) { scalpel_goto_off(sc, cfn->off, true); sc->dis_top_off = cfn->off; }
        }
    }

    gfx_fill_rect(g, rect_make(area.x + 10, area.y + 25, area.w - 20, 1), th->border);
    body = rect_make(area.x + 8, area.y + 29, area.w - 24, area.h - 35);

    /* Quick inline Rename / Comment editor bar at top of Disassembly */
    if (sc->show_rename_bar || sc->show_comment_bar) {
        Rect bar = rect_make(body.x, body.y, body.w, 30);
        uint64_t cva = 0;
        binary_off_to_va(b, sc->cursor, &cva);
        ui_set_area(ui, bar);
        ui_push_id(ui, "dis-inline");
        if (sc->show_rename_bar) {
            uint32_t rid = ui_get_id(ui, "ren-in");
            if (sc->focus_rename) { ui->focused = rid; sc->focus_rename = false; }
            ui_text_input_ph(ui, "ren-in", sc->rename_buf, sizeof sc->rename_buf, bar.w - 138, "New symbol name...");
            if ((ui->input.enter && ui->focused == rid) || ui_button_primary(ui, "Rename")) {
                if (cva) scalpel_rename(sc, cva, sc->rename_buf, "human");
                sc->show_rename_bar = false; ui->focused = 0;
            }
            if (ui_button_ghost(ui, "Cancel")) { sc->show_rename_bar = false; ui->focused = 0; }
        } else {
            uint32_t cid = ui_get_id(ui, "cmt-in");
            if (sc->focus_comment) { ui->focused = cid; sc->focus_comment = false; }
            ui_text_input_ph(ui, "cmt-in", sc->comment_buf, sizeof sc->comment_buf, bar.w - 144, "Inline comment at cursor VA...");
            if ((ui->input.enter && ui->focused == cid) || ui_button_primary(ui, "Comment")) {
                if (cva) scalpel_set_comment(sc, cva, sc->comment_buf, "human");
                sc->show_comment_bar = false; ui->focused = 0;
            }
            if (ui_button_ghost(ui, "Cancel")) { sc->show_comment_bar = false; ui->focused = 0; }
        }
        ui_pop_id(ui);
        body.y += 34; body.h -= 34;
    }

    visible = (int)(body.h / ROW_H);
    if (visible < 1) visible = 1;
    sc->dis_visible_rows = visible;

    if (ui->input.pressed && mouse_in(ui, body)) sc->focus = FOCUS_DISASM;
    if (mouse_in(ui, body) && ui->input.wheel != 0 && sc->idx && sc->nidx > 0) {
        int i0 = analysis_insn_find(sc->idx, sc->nidx, sc->dis_top_off);
        int ni;
        if (i0 < 0) i0 = 0;
        ni = clampi2(i0 - ui->input.wheel * 3, 0, sc->nidx - 1);
        sc->dis_top_off = sc->idx[ni].off;
    }

    off = sc->dis_top_off;
    if (off >= b->len) off = b->len ? b->len - 1 : 0;
    if (!binary_off_to_va(b, off, &va)) va = (uint64_t)off;
    start_i = (sc->idx && sc->nidx > 0) ? analysis_insn_find(sc->idx, sc->nidx, off) : -1;

    while (row < visible && off < b->len && guard++ < visible + 64) {
        Insn ins;
        size_t insn_off;
        uint64_t insn_va;
        const BinFunction *fn;
        Rect rr;
        bool is_cursor, in_sel;
        int step;
        char vab[24], bytebuf[64];
        if (start_i >= 0 && start_i < sc->nidx) {
            insn_off = sc->idx[start_i].off;
            insn_va = sc->idx[start_i].va;
        } else {
            insn_off = off; insn_va = va;
        }
        fn = scalpel_function_at(sc, insn_va);
        /* function banner header line (exact starts only) */
        if (fn && fn->addr == insn_va && row < visible) {
            Rect lr = rect_make(body.x, body.y + row * ROW_H, body.w - 6, ROW_H - 1);
            int xc = analysis_xref_count_for(sc->xrefs, sc->nxrefs, fn->addr);
            const char *pr = collab_get_proto(&sc->collab, fn->addr);
            bool renamed = (collab_get_rename(&sc->collab, fn->addr) != NULL);
            char lab[220];
            if (row > 0) gfx_fill_rect(g, rect_make(lr.x + 2, lr.y, lr.w - 4, 1), color_with_alpha(th->border_strong, 110));
            gfx_fill_rounded(g, rect_make(lr.x + 16, lr.y + 2, 34, ROW_H - 5), th->accent_soft, color_rgba(0,0,0,0), 3);
            draw_clip_rect(g, rect_make(lr.x + 16, lr.y + 1, 34, ROW_H - 3), "FUNC", th->accent, 1, 1);
            if (pr && pr[0]) snprintf(lab, sizeof lab, "%s   (x%d)", pr, xc);
            else if (xc > 0) snprintf(lab, sizeof lab, "%s:   ; xrefs: %d", fn->name, xc);
            else snprintf(lab, sizeof lab, "%s:", fn->name);
            draw_clip_rect(g, rect_make(lr.x + 56, lr.y + 1, lr.w - 62, lr.h - 1), lab,
                           renamed ? th->ok : th->text_primary, 1, 0);
            row++;
            if (row >= visible) break;
        }
        step = disasm_at(b, insn_off, insn_va, &ins);
        if (step < 1) step = 1;
        rr = rect_make(body.x, body.y + row * ROW_H, body.w - 6, ROW_H - 2);
        is_cursor = (sc->cursor >= insn_off && sc->cursor < insn_off + (size_t)step);
        in_sel = insn_off + (size_t)step > sc->sel_start && insn_off < sc->sel_end && sc->sel_end > sc->sel_start;
        if (is_cursor) {
            gfx_fill_rect(g, rr, color_with_alpha(th->accent, 76)); /* cursor wash */
            gfx_fill_rect(g, rect_make(rr.x, rr.y, 3, rr.h), th->accent); /* accent bar */
        }
        else if (in_sel) gfx_fill_rect(g, rr, th->selection);
        else if (mouse_in(ui, rr)) gfx_fill_rect(g, rr, th->bg_hover);
        {
            bool dimmed = sc->dim_junk && scalpel_is_junk(sc, insn_off);
            Color tc_mnem = dimmed && !is_cursor ? th->warn
                          : (ins.is_call || ins.is_branch) ? th->accent
                          : (ins.valid ? th->text_primary : th->text_muted);
            Color tc_op = dimmed && !is_cursor ? th->warn
                        : (is_cursor ? th->text_primary : th->text_secondary);
            Color tc_mut = th->text_muted;
            int bi = 0, k;
            float code_x = rr.x + gutter_w + bytes_w + 18;
            float op_x = code_x + (float)mnem_w;
            float op_avail = rr.x + rr.w - op_x - 6;
            bytebuf[0] = '\0';
            for (k = 0; k < step && k < max_bshow; k++)
                bi += snprintf(bytebuf + bi, sizeof bytebuf - (size_t)bi, "%02x ", b->data[insn_off + k]);
            if (step > max_bshow) snprintf(bytebuf + bi, sizeof bytebuf - (size_t)bi, "+");
            if (bookmark_at(sc, insn_off))
                draw_clip_rect(g, rect_make(rr.x + 3, rr.y, 12, rr.h), "*", th->warn, 1, 1);
            fmt_va(vab, sizeof vab, insn_va);
            while ((int)strlen(vab) < digs) { memmove(vab + 1, vab, strlen(vab) + 1); vab[0] = '0'; }
            draw_clip_rect(g, rect_make(rr.x + 16, rr.y, gutter_w - 16, rr.h), vab, tc_mut, 1, 0);
            draw_clip_rect(g, rect_make(rr.x + gutter_w, rr.y, bytes_w, rr.h), bytebuf, tc_mut, 1, 0);
            if (ins.is_branch)
                draw_clip_rect(g, rect_make(rr.x + gutter_w + bytes_w + 1, rr.y, 15, rr.h),
                               ins.is_call ? ">>" : "->", th->accent, 1, 1);
            /* Split mnemonic vs operands vs semantic inline annotations */
            draw_clip_rect(g, rect_make(code_x, rr.y, (float)mnem_w - 2, rr.h), ins.mnemonic, tc_mnem, 1, 0);
            if (op_avail > 16) {
                char ann[192];
                Color ann_col = th->text_muted;
                const char *cm = collab_get_comment(&sc->collab, insn_va);
                int ai;
                bool agent_here = false;
                float ops_w = (float)gfx_text_width(ins.operands, 1) + 14.0f;
                ann[0] = '\0';
                for (ai = 0; ai < sc->collab.nagents; ai++)
                    if (sc->collab.agents[ai].focus_va == insn_va && sc->collab.agents[ai].status != AGENT_OFFLINE)
                        { agent_here = true; break; }
                if (ins.is_branch && ins.has_target) {
                    char tn[96];
                    scalpel_display_name(sc, ins.target, tn, sizeof tn);
                    if (tn[0] && strncmp(tn, "sub_", 4) != 0) {
                        snprintf(ann, sizeof ann, "; -> %s", tn);
                        ann_col = th->accent;
                    }
                } else if (ins.has_ref) {
                    IntelCtx ic;
                    int si;
                    scalpel_intel_ctx(sc, &ic);
                    si = intel_find_string_at(&ic, ins.ref);
                    if (si >= 0) {
                        snprintf(ann, sizeof ann, "; \"%s\"", sc->strings[si].text);
                        ann_col = th->ok;
                    }
                }
                if (cm && cm[0]) {
                    snprintf(ann + strlen(ann), sizeof ann - strlen(ann), "%s// %s", ann[0] ? "  " : "", cm);
                    if (ann_col.r == th->text_muted.r) ann_col = th->text_secondary;
                }
                if (agent_here) {
                    snprintf(ann + strlen(ann), sizeof ann - strlen(ann), "%s[AGENT]", ann[0] ? "  " : "");
                    ann_col = th->accent;
                }
                if (ann[0] && op_avail > ops_w + 40.0f) {
                    draw_clip_rect(g, rect_make(op_x, rr.y, ops_w, rr.h), ins.operands, tc_op, 1, 0);
                    draw_clip_rect(g, rect_make(op_x + ops_w, rr.y, op_avail - ops_w, rr.h), ann, ann_col, 1, 0);
                } else if (ann[0] && !ins.operands[0]) {
                    draw_clip_rect(g, rect_make(op_x, rr.y, op_avail, rr.h), ann, ann_col, 1, 0);
                } else {
                    draw_clip_rect(g, rect_make(op_x, rr.y, op_avail, rr.h), ins.operands, tc_op, 1, 0);
                }
            }
        }
        if (mouse_in(ui, rr)) ui->hot = 1;
        if (ui->input.r_pressed && mouse_in(ui, rr)) {
            sc->focus = FOCUS_DISASM;
            scalpel_goto_off(sc, insn_off, false);
            sc->ctx_open = true;
            sc->ctx_from_hex = false;
            sc->ctx_x = (float)ui->input.mx;
            sc->ctx_y = (float)ui->input.my;
            sc->ctx_off = insn_off;
            sc->ctx_va = insn_va;
        }
        if (ui->input.pressed && mouse_in(ui, rr)) {
            double now = ui->time;
            bool dbl = (sc->last_click_off == insn_off && now - sc->last_click_t < 0.35);
            sc->last_click_off = insn_off;
            sc->last_click_t = now;
            sc->focus = FOCUS_DISASM;
            scalpel_goto_off(sc, insn_off, true);
            if (dbl) scalpel_follow(sc);
        }
        row++;
        if (start_i >= 0 && start_i + 1 < sc->nidx) {
            start_i++;
            off = sc->idx[start_i].off;
            va = sc->idx[start_i].va;
        } else {
            start_i++;
            off = insn_off + (size_t)step;
            va = insn_va + (uint64_t)step;
        }
    }
    if (row < visible) /* dotted canvas in the unused tail of the pane */
        draw_dot_grid(g, rect_make(body.x, body.y + row * ROW_H, body.w - 6,
                                   body.h - row * ROW_H), 22, color_with_alpha(th->border_strong, 70));
    if (sc->idx && sc->nidx > 0) {
        int i0 = analysis_insn_find(sc->idx, sc->nidx, sc->dis_top_off);
        int ni = draw_vscroll(ui, sc, 2, rect_make(body.x + body.w - 6, body.y, 6, body.h),
                              i0 < 0 ? 0 : i0, visible, sc->nidx);
        if (ni != i0 && ni >= 0 && ni < sc->nidx) sc->dis_top_off = sc->idx[ni].off;
    }
}

/* ---------------- hex pane ---------------- */
#define HEX_MID_GAP 8
static int hex_col_x(int data_x, int cell_w, int col) {
    return data_x + col * cell_w + (col >= 8 ? HEX_MID_GAP : 0);
}
static int hex_pick_byte(Ui *ui, ScalpelState *sc, Rect body, int data_x, int cell_w,
                         int ascii_x, int char_w, size_t *out_off) {
    int mx = ui->input.mx, my = ui->input.my;
    int row, col = -1;
    size_t off;
    if (my < (int)body.y || my >= (int)(body.y + body.h)) return 0;
    row = (my - (int)body.y) / ROW_H;
    if (mx >= data_x && mx < data_x + 8 * cell_w) col = (mx - data_x) / cell_w;
    else if (mx >= data_x + 8 * cell_w + HEX_MID_GAP && mx < data_x + 16 * cell_w + HEX_MID_GAP)
        col = 8 + (mx - (data_x + 8 * cell_w + HEX_MID_GAP)) / cell_w;
    else if (mx >= ascii_x && mx < ascii_x + 16 * char_w) col = (mx - ascii_x) / char_w;
    else return 0;
    off = (size_t)(sc->hex_top_row + row) * 16 + (size_t)col;
    if (off >= sc->bin.len) return 0;
    *out_off = off;
    return 1;
}

static void draw_hex(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    BinaryFile *b = &sc->bin;
    Rect body;
    int w0 = gfx_text_width("0", 1);
    int cell_w = w0 * 2 + 7;
    int char_w = w0 + 2;
    int off_digits = (b->len > 0xFFFFFFFFu) ? 16 : 8;
    int gutter_w = off_digits * w0 + 16;
    int data_x, ascii_x, visible, total_rows, r;
    char hdr[160];
    char line1[256], line2[384];
    uint64_t cur_va = 0;

    pane_frame(ui, area, sc->focus == FOCUS_HEX);
    {
        const char *mode = sc->patch_mode
            ? (sc->nibble_high ? "PATCH [HI nibble] - type hex" : "PATCH [LO nibble] - type hex")
            : "read-only (P to patch | right-click for actions)";
        snprintf(hdr, sizeof hdr, "%s%s", mode, sc->follow_lock ? "  |  sync ON" : "");
    }
    pane_header(ui, area, "Hex Editor", hdr, sc->focus == FOCUS_HEX);

    /* inspector lines + clickable Copy VA / Copy Hex badges */
    {
        const BinSection *sec = binary_section_at_off(b, sc->cursor);
        const BinSymbol *sym = NULL;
        Insn ins;
        size_t sel_len = sc->sel_end > sc->sel_start ? sc->sel_end - sc->sel_start : 0;
        binary_off_to_va(b, sc->cursor, &cur_va);
        if (!sec || !(sec->flags & BIN_SEC_ALLOC)) cur_va = 0;
        if (cur_va) sym = binary_symbol_at(b, cur_va);
        if (cur_va) snprintf(line1, sizeof line1, "off 0x%08zx  VA 0x%llx  [%s]%s%s  sel %zu B",
                 sc->cursor, (unsigned long long)cur_va,
                 sec && sec->name[0] ? sec->name : "-",
                 sym && sym->defined && sym->addr == cur_va && sym->name[0] ? "  " : "",
                 sym && sym->defined && sym->addr == cur_va ? sym->name : "", sel_len);
        else snprintf(line1, sizeof line1, "off 0x%08zx  VA --  [%s]  sel %zu B",
                 sc->cursor, sec && sec->name[0] ? sec->name : "-", sel_len);
        disasm_at_off(b, sc->cursor, &ins);
        {
            uint8_t v8 = sc->cursor < b->len ? b->data[sc->cursor] : 0;
            uint16_t v16 = 0; uint32_t v32 = 0; uint64_t v64 = 0;
            float f32 = 0; double f64 = 0;
            char asc[40];
            int ai = 0;
            size_t k;
            if (sc->cursor + 2 <= b->len) v16 = (uint16_t)(b->data[sc->cursor] | (b->data[sc->cursor + 1] << 8));
            if (sc->cursor + 4 <= b->len) {
                v32 = (uint32_t)b->data[sc->cursor] | ((uint32_t)b->data[sc->cursor + 1] << 8) |
                      ((uint32_t)b->data[sc->cursor + 2] << 16) | ((uint32_t)b->data[sc->cursor + 3] << 24);
                memcpy(&f32, &v32, 4);
            }
            if (sc->cursor + 8 <= b->len) {
                v64 = (uint64_t)v32 | ((uint64_t)b->data[sc->cursor + 4] << 32) |
                      ((uint64_t)b->data[sc->cursor + 5] << 40) | ((uint64_t)b->data[sc->cursor + 6] << 48) |
                      ((uint64_t)b->data[sc->cursor + 7] << 56);
                memcpy(&f64, &v64, 8);
            }
            for (k = sc->cursor; k < b->len && ai < 24; k++) {
                uint8_t c = b->data[k];
                if (c < 32 || c >= 127) break;
                asc[ai++] = (char)c;
            }
            asc[ai] = '\0';
            snprintf(line2, sizeof line2, "u8 0x%02x  u16 0x%04x  u32 0x%08x  u64 0x%016llx  f32 %.4g  f64 %.4g  \"%s\"  |  %s",
                     v8, v16, v32, (unsigned long long)v64, (double)f32, f64, asc, ins.text);
        }
    }
    draw_clip_rect(g, rect_make(area.x + 10, area.y + 22, area.w - 144, 15), line1, th->text_secondary, 1, 0);
    if (area.w > 340) {
        if (micro_pill(ui, rect_make(area.x + area.w - 130, area.y + 21, 56, 16), "Copy VA",
                       "Copy cursor address to clipboard", false, cur_va != 0))
            copy_va_clipboard(sc, cur_va);
        if (micro_pill(ui, rect_make(area.x + area.w - 70, area.y + 21, 60, 16), "Copy Hex",
                       "Copy selected bytes (or byte at cursor) as hex", false, b->len > 0)) {
            size_t so = sc->sel_end > sc->sel_start ? sc->sel_start : sc->cursor;
            size_t sl = sc->sel_end > sc->sel_start ? sc->sel_end - sc->sel_start : 1;
            copy_hex_clipboard(sc, so, sl);
        }
    }
    draw_clip_rect(g, rect_make(area.x + 10, area.y + 39, area.w - 20, 14), line2, th->text_muted, 1, 0);
    gfx_fill_rect(g, rect_make(area.x + 10, area.y + 55, area.w - 20, 1), th->border);

    /* Column header strip: 00..07 | 08..0f | ASCII */
    data_x = (int)(area.x + 8) + gutter_w;
    ascii_x = data_x + 16 * cell_w + HEX_MID_GAP + 14;
    {
        int ci;
        float hy = area.y + 58;
        draw_clip_rect(g, rect_make(area.x + 10, hy, gutter_w - 8, 14), "OFFSET", th->text_disabled, 1, 2);
        for (ci = 0; ci < 16; ci++) {
            char hcol[4];
            int cx = hex_col_x(data_x, cell_w, ci);
            bool cur_col = (sc->cursor % 16) == (size_t)ci;
            snprintf(hcol, sizeof hcol, "%02x", ci);
            draw_clip_rect(g, rect_make((float)cx, hy, (float)(cell_w - 2), 14), hcol,
                           cur_col ? th->accent : th->text_disabled, 1, 1);
        }
        draw_clip_rect(g, rect_make((float)ascii_x, hy, (float)(16 * char_w), 14), "ASCII", th->text_disabled, 1, 0);
        gfx_fill_rect(g, rect_make(area.x + 10, area.y + 73, area.w - 20, 1), color_with_alpha(th->border, 180));
    }

    body = rect_make(area.x + 8, area.y + 76, area.w - 24, area.h - 82);
    visible = (int)(body.h / ROW_H);
    if (visible < 1) visible = 1;
    sc->hex_visible_rows = visible;
    total_rows = (int)((b->len + 15) / 16);
    if (total_rows < 1) total_rows = 1;
    if (sc->hex_top_row < 0) sc->hex_top_row = 0;
    if (sc->hex_top_row > total_rows - visible) sc->hex_top_row = total_rows - visible;
    if (sc->hex_top_row < 0) sc->hex_top_row = 0;

    if (!ui->input.down) sc->hex_dragging = false;
    if (ui->input.r_pressed && mouse_in(ui, body)) {
        size_t hit;
        sc->focus = FOCUS_HEX;
        if (hex_pick_byte(ui, sc, body, data_x, cell_w, ascii_x, char_w, &hit)) {
            uint64_t hva = 0;
            scalpel_goto_off(sc, hit, false);
            binary_off_to_va(b, hit, &hva);
            sc->ctx_open = true; sc->ctx_from_hex = true;
            sc->ctx_x = (float)ui->input.mx; sc->ctx_y = (float)ui->input.my;
            sc->ctx_off = hit; sc->ctx_va = hva;
        }
    }
    if (ui->input.pressed && mouse_in(ui, body)) {
        size_t hit;
        sc->focus = FOCUS_HEX;
        if (hex_pick_byte(ui, sc, body, data_x, cell_w, ascii_x, char_w, &hit)) {
            bool shift = (ui->input.mods & SDL_KMOD_SHIFT) != 0;
            size_t anchor = shift ? sc->sel_anchor : hit; /* goto_off resets the anchor */
            scalpel_goto_off(sc, hit, false);
            sc->sel_anchor = anchor;
            sc->sel_start = anchor < hit ? anchor : hit;
            sc->sel_end = (anchor < hit ? hit : anchor) + 1;
            if (sc->sel_end > b->len) sc->sel_end = b->len;
            sc->hex_dragging = true;
        }
    }
    if (sc->hex_dragging && ui->input.down) {
        size_t hit;
        if (hex_pick_byte(ui, sc, body, data_x, cell_w, ascii_x, char_w, &hit)) {
            sc->cursor = hit;
            sc->sel_start = sc->sel_anchor < hit ? sc->sel_anchor : hit;
            sc->sel_end = (sc->sel_anchor < hit ? hit : sc->sel_anchor) + 1;
        }
    }
    if (mouse_in(ui, body) && ui->input.wheel != 0) {
        sc->hex_top_row -= ui->input.wheel * 3;
        if (sc->hex_top_row < 0) sc->hex_top_row = 0;
        if (sc->hex_top_row > total_rows - visible) sc->hex_top_row = total_rows - visible;
        if (sc->hex_top_row < 0) sc->hex_top_row = 0;
    }

    for (r = 0; r < visible; r++) {
        int row_idx = sc->hex_top_row + r;
        size_t row_off = (size_t)row_idx * 16;
        int y = (int)body.y + r * ROW_H;
        char ob[24];
        int i;
        if (row_off >= b->len) break;
        fmt_off(ob, sizeof ob, row_off, off_digits);
        if (sc->cursor >= row_off && sc->cursor < row_off + 16)
            gfx_fill_rect(g, rect_make(body.x, (float)y, body.w - 6, (float)(ROW_H - 2)),
                          color_with_alpha(th->bg_raised, 120)); /* cursor-row crosshair band */
        draw_clip_rect(g, rect_make(body.x + 2, (float)y, gutter_w - 8, ROW_H - 2), ob, th->text_muted, 1, 2);
        for (i = 0; i < 16; i++) {
            size_t off = row_off + (size_t)i;
            uint8_t v;
            char hb[4];
            bool is_cur, in_sel, patched;
            int cx, ax;
            if (off >= b->len) break;
            v = b->data[off];
            is_cur = (off == sc->cursor);
            in_sel = (sc->sel_end > sc->sel_start && off >= sc->sel_start && off < sc->sel_end);
            patched = scalpel_is_patched(sc, off);
            cx = hex_col_x(data_x, cell_w, i);
            ax = ascii_x + i * char_w;
            if (is_cur) {
                /* inverse block hugs the two glyphs (cell_w carries slack for the trailing space) */
                gfx_fill_rect(g, rect_make((float)cx + 1, (float)y, (float)(w0 * 2 + 3), (float)(ROW_H - 2)), th->bg_inverse);
                gfx_fill_rect(g, rect_make((float)ax - 1, (float)y, (float)char_w - 1, (float)(ROW_H - 2)), th->bg_inverse);
                if (sc->patch_mode && !sc->nibble_high)
                    gfx_fill_rect(g, rect_make((float)cx + 1, (float)(y + ROW_H - 5), (float)(w0 * 2 + 3), 2), th->text_inverse);
            } else if (in_sel) {
                gfx_fill_rect(g, rect_make((float)cx + 1, (float)y, (float)(w0 * 2 + 3), (float)(ROW_H - 2)), th->selection);
                gfx_fill_rect(g, rect_make((float)ax - 1, (float)y, (float)char_w - 1, (float)(ROW_H - 2)), th->selection);
            } else if (patched) {
                /* patched bytes are the one true danger state in hex */
                gfx_fill_rect(g, rect_make((float)cx - 1, (float)y, (float)cell_w - 2, (float)(ROW_H - 2)), color_with_alpha(th->danger, 72));
                gfx_fill_rect(g, rect_make((float)ax - 1, (float)y, (float)char_w - 1, (float)(ROW_H - 2)), color_with_alpha(th->danger, 72));
            }
            snprintf(hb, sizeof hb, "%02x", v);
            {
                Color tc = is_cur ? th->text_inverse
                         : patched ? th->danger
                         : in_sel ? th->text_primary
                         : v == 0 ? th->text_disabled : th->text_secondary;
                draw_clip_rect(g, rect_make((float)cx, (float)y, (float)(cell_w - 2), (float)(ROW_H - 2)), hb, tc, 1, 1);
                {
                    char chs[2];
                    chs[0] = (v >= 32 && v < 127) ? (char)v : '.';
                    chs[1] = '\0';
                    draw_clip_rect(g, rect_make((float)ax, (float)y, (float)(char_w - 1), (float)(ROW_H - 2)), chs,
                                   is_cur ? th->text_inverse : patched ? th->danger : (v >= 32 && v < 127) ? th->text_secondary : th->text_disabled, 1, 1);
                }
            }
        }
    }
    if (r < visible) /* dotted canvas below the last row */
        draw_dot_grid(g, rect_make(body.x, body.y + r * ROW_H, body.w - 6,
                                   body.h - r * ROW_H), 22, color_with_alpha(th->border_strong, 70));
    sc->hex_top_row = draw_vscroll(ui, sc, 1, rect_make(body.x + body.w - 6, body.y, 6, body.h),
                                   sc->hex_top_row, visible, total_rows);
}

void scalpel_on_hex_input(App *app) {
    Ui *ui = &app->ui;
    ScalpelState *sc = &app->sc;
    if (sc->patch_mode && sc->focus == FOCUS_HEX && ui->focused == 0 && sc->loaded) {
        int i;
        for (i = 0; i < ui->input.text_len; i++) {
            int c = ui->input.text[i];
            int d = -1;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            if (d < 0) continue;
            if (sc->nibble_high) {
                sc->nibble_val = (uint8_t)(d << 4);
                sc->nibble_high = false;
            } else {
                scalpel_patch_byte(sc, sc->cursor, (uint8_t)(sc->nibble_val | (uint8_t)d));
                if (sc->cursor + 1 < sc->bin.len) {
                    sc->cursor++;
                    sc->sel_anchor = sc->sel_start = sc->sel_end = sc->cursor;
                }
                sc->nibble_high = true;
            }
        }
        if (ui->input.backspace && !sc->nibble_high) sc->nibble_high = true;
    }
}

/* ---------------- entropy strip + console ---------------- */
static void draw_entropy(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    gfx_fill_rect(g, area, th->bg_panel);
    gfx_fill_rect(g, rect_make(area.x, area.y, area.w, 1), th->border);
    {
        float label_w = 96.0f;
        float bx = area.x + label_w;
        float bw2 = area.w - label_w - 8.0f;
        if (sc->entropy.blocks && sc->entropy.nblocks > 0 && bw2 > 0) {
            /* one rect per pixel column (max of its blocks): a 512 MB
               image has 2M blocks and must not emit 2M rects/frame */
            int cols = (int)bw2;
            int nb = sc->entropy.nblocks;
            int c;
            if (cols < 1) cols = 1;
            if (cols > nb) cols = nb;
            for (c = 0; c < cols; c++) {
                int b0 = (int)((int64_t)c * nb / cols), b1 = (int)((int64_t)(c + 1) * nb / cols); /* 64-bit: c*nb overflows int on huge images */
                double e = 0;
                int h, k;
                Color col;
                float x0 = bx + (float)c / (float)cols * bw2;
                float x1 = bx + (float)(c + 1) / (float)cols * bw2;
                for (k = b0; k < b1; k++)
                    if (sc->entropy.blocks[k] > e) e = sc->entropy.blocks[k];
                h = (int)(e / 8.0 * (double)(area.h - 4));
                /* heat is meaning: gray (plain) -> amber (dense) -> red (packed/encrypted) */
                if (e < 5.0) col = color_gray((uint8_t)(64.0 + e / 5.0 * 84.0));
                else if (e < 6.5) col = color_mix(color_gray(150), th->warn, (float)((e - 5.0) / 1.5));
                else {
                    double t = (e - 6.5) / 1.5;
                    col = color_mix(th->warn, th->danger, (float)(t > 1.0 ? 1.0 : t));
                }
                if (h < 1) h = 1;
                if (x1 < x0 + 1.0f) x1 = x0 + 1.0f;
                if (e > 0.01) gfx_fill_rect(g, rect_make(x0, area.y + area.h - h - 1, x1 - x0, (float)h), col); /* zero blocks ride the baseline rule */
            }
            gfx_fill_rect(g, rect_make(bx, area.y + area.h - 2, bw2, 1), th->border); /* baseline */
            /* Current cursor position marker on the entropy bar */
            if (sc->bin.len > 0) {
                float cx = bx + (float)sc->cursor / (float)sc->bin.len * bw2;
                gfx_fill_rect(g, rect_make(cx, area.y + 1, 2, area.h - 2), th->accent);
            }
            if (mouse_in(ui, rect_make(bx, area.y, bw2, area.h))) {
                int blk = (int)(((float)ui->input.mx - bx) / bw2 * (float)nb);
                ui->hot = 1;
                gfx_fill_rect(g, rect_make((float)ui->input.mx, area.y + 1, 1, area.h - 2), th->text_primary);
                if (blk >= 0 && blk < nb) {
                    size_t hoff = (size_t)blk * 256;
                    uint64_t hva = 0;
                    const BinSection *hsec = binary_section_at_off(&sc->bin, hoff);
                    char etip[160];
                    binary_off_to_va(&sc->bin, hoff, &hva);
                    snprintf(etip, sizeof etip, "off 0x%zx | VA 0x%llx | [%s] | entropy %.2f (click to jump)",
                             hoff, (unsigned long long)hva,
                             hsec && hsec->name[0] ? hsec->name : "-", sc->entropy.blocks[blk]);
                    ui_tooltip(ui, etip);
                    if (ui->input.pressed) scalpel_goto_off(sc, hoff, true);
                }
            }
        }
        draw_clip_rect(g, rect_make(area.x + 8, area.y, label_w - 14, area.h), "ENTROPY", th->text_muted, 1, 0);
    }
}

/* console lines are plain strings; color by meaning-bearing keywords */
static Color console_line_color(Theme *th, const char *s, bool last) {
    if (strstr(s, "fail") || strstr(s, "error")) return th->danger;
    if (!strncmp(s, "note:", 5)) return th->warn;
    if (strstr(s, "saved") || strstr(s, "patched")) return th->ok;
    return last ? th->text_secondary : th->text_muted;
}

static void draw_console(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    Rect body;
    int visible, first, i;
    gfx_fill_rect(g, area, th->bg_panel);
    gfx_fill_rect(g, rect_make(area.x, area.y, area.w, 1), th->border);
    pane_header(ui, area, "Console", sc->console_stick ? "tail" : "scrolled", sc->focus == FOCUS_CONSOLE);
    body = rect_make(area.x + 10, area.y + 24, area.w - 26, area.h - 30);
    visible = (int)(body.h / ROW_H);
    if (visible < 1) visible = 1;
    if (sc->console_stick) sc->console_scroll = 0;
    first = sc->nconsole - visible - sc->console_scroll;
    if (first < 0) first = 0;
    if (sc->nconsole > visible && first > sc->nconsole - visible) first = sc->nconsole - visible;
    for (i = 0; i < visible && first + i < sc->nconsole; i++) {
        bool last = (first + i == sc->nconsole - 1);
        draw_clip_rect(g, rect_make(body.x, body.y + i * ROW_H, body.w - 8, ROW_H - 2),
                       sc->console[first + i], console_line_color(th, sc->console[first + i], last), 1, 0);
    }
    if (mouse_in(ui, body) && ui->input.wheel != 0) {
        sc->console_scroll -= ui->input.wheel * 3;
        if (sc->console_scroll < 0) sc->console_scroll = 0;
        if (sc->console_scroll > sc->nconsole) sc->console_scroll = sc->nconsole;
        sc->console_stick = (sc->console_scroll == 0);
        sc->focus = FOCUS_CONSOLE;
    }
    if (ui->input.pressed && mouse_in(ui, body)) sc->focus = FOCUS_CONSOLE;
    /* draw_vscroll works in first-row units; console stores scroll-up.
       Convert in, scroll, convert back so wheel and drag agree. */
    if (sc->nconsole > visible) {
        int nf = draw_vscroll(ui, sc, 4, rect_make(body.x + body.w - 6, body.y, 6, body.h),
                              first, visible, sc->nconsole);
        sc->console_scroll = sc->nconsole - visible - nf;
        if (sc->console_scroll < 0) sc->console_scroll = 0;
        sc->console_stick = (sc->console_scroll == 0);
    }
}

static void draw_empty(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    float cw = area.w < 520 ? area.w - 40 : 520;
    Rect card = rect_make(area.x + (area.w - cw) / 2, area.y + (area.h - 190) / 2, cw, 190);
    gfx_fill_rounded(g, card, th->bg_panel, th->border, th->radius);
    gfx_logo_mark(g, (int)(card.x + cw / 2), (int)(card.y + 44), 40, th->text_primary, th->bg_panel);
    draw_clip_rect(g, rect_make(card.x + 20, card.y + 78, cw - 40, 20), "No binary loaded", th->text_primary, 2, 1);
    draw_clip_rect(g, rect_make(card.x + 20, card.y + 106, cw - 40, 16),
                   "Ctrl+O or type a path above. Drag-drop also works.", th->text_muted, 1, 1);
    {
        float saved_ax = ui->area_x, saved_aw = ui->area_w;
        ui_set_area(ui, rect_make(card.x + 20, card.y + 134, cw - 40, 32));
        ui_push_id(ui, "empty-actions");
        if (ui_button_primary(ui, "Load demo binary")) app_request_change(app, CHANGE_DEMO, NULL, app->page);
        if (ui_button_ghost(ui, "Focus path (Ctrl+O)")) sc->focus_path = true;
        ui_pop_id(ui);
        ui->area_x = saved_ax; ui->area_w = saved_aw;
    }
}

/* ---------------- workspace composition ---------------- */
void scalpel_sync_title(App *app) {
    static char last[640];
    ScalpelState *sc = &app->sc;
    char title[640];
    const char *base;
    if (!app->window) return;
    if (!sc->loaded || !sc->bin.data) {
        snprintf(title, sizeof title, "Scalpel");
    } else if (sc->is_demo) {
        snprintf(title, sizeof title, "Scalpel - demo binary%s", sc->dirty ? " *" : "");
    } else {
        base = strrchr(sc->bin.path, '/');
        base = base ? base + 1 : sc->bin.path;
        snprintf(title, sizeof title, "Scalpel - %s%s", base[0] ? base : sc->bin.path, sc->dirty ? " *" : "");
    }
    if (strcmp(title, last)) {
        snprintf(last, sizeof last, "%s", title);
        SDL_SetWindowTitle(app->window, title);
    }
}

/* ---------------- live discoveries & autonomous swarm dock ---------------- */
static bool finding_matches_filter(const CollabFinding *f, int filt) {
    if (filt == 1) return f->severity >= 3;
    if (filt == 2) return !strcmp(f->category, "crypto") || !strcmp(f->category, "vuln");
    if (filt == 3) return !strcmp(f->category, "lock") || !strcmp(f->category, "dynamic") || !strcmp(f->category, "obfuscation");
    return true;
}

static void draw_swarm_strip(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    const SwarmState *sw = &sc->swarm;
    bool active = (sw->phase != SWARM_IDLE && sw->phase != SWARM_DONE);
    float prog = scalpel_swarm_progress(sw);
    char line[220];
    Color dot = active ? (sw->paused ? th->warn : th->accent) : th->ok;

    gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);
    gfx_fill_rounded(g, rect_make(area.x + 8, area.y + (area.h - 8) * 0.5f, 8, 8), dot, color_rgba(0,0,0,0), 4);
    if (active)
        snprintf(line, sizeof line, "Swarm %d%%  -  %s", (int)(prog * 100.0f), sw->activity);
    else
        snprintf(line, sizeof line, "Swarm: %s",
                 sw->summary[0] ? sw->summary : "ready (drop any binary to analyze)");
    draw_clip_rect(g, rect_make(area.x + 22, area.y, area.w - 178, area.h), line,
                   active ? th->accent : th->text_secondary, 1, 0);
    if (active && area.w > 340) {
        Rect pb = rect_make(area.x + area.w - 150, area.y + (area.h - 4) * 0.5f, 54, 4);
        gfx_fill_rounded(g, pb, th->track, color_rgba(0,0,0,0), 2);
        gfx_fill_rounded(g, rect_make(pb.x, pb.y, pb.w * prog, pb.h), dot, color_rgba(0,0,0,0), 2);
    }
    if (micro_pill(ui, rect_make(area.x + area.w - 88, area.y + 4, 42, area.h - 8),
                   active ? (sw->paused ? "Go" : "||") : "Scan",
                   active ? "Pause/Resume autonomous swarm" : "Re-run autonomous swarm", false, true)) {
        if (active) sc->swarm.paused = !sc->swarm.paused;
        else scalpel_swarm_restart(sc);
    }
    if (micro_pill(ui, rect_make(area.x + area.w - 42, area.y + 4, 38, area.h - 8),
                   "Open", "Open Discoveries & Swarm panel", false, true)) {
        if (app->win_w >= 1060) sc->show_swarm_rail = true;
        else app->page = PAGE_AGENTS;
    }
}

static void draw_swarm_dock(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    CollabHub *h = &sc->collab;
    const SwarmState *sw = &sc->swarm;
    bool active = (sw->phase != SWARM_IDLE && sw->phase != SWARM_DONE);
    float prog = scalpel_swarm_progress(sw);
    float x = area.x + 10, w = area.w - 20, y = area.y + 6;
    char buf[192];

    pane_frame(ui, area, false);

    /* Header */
    snprintf(buf, sizeof buf, "DISCOVERIES (%d)", h->nfindings);
    draw_clip_rect(g, rect_make(x, y, w - 76, 18), buf, th->text_primary, 1, 0);
    if (micro_pill(ui, rect_make(area.x + area.w - 72, y, 42, 18),
                   active ? (sw->paused ? "Go" : "Pause") : "Scan",
                   active ? "Pause or resume autonomous agents" : "Re-run all 6 autonomous agents",
                   active && !sw->paused, true)) {
        if (active) sc->swarm.paused = !sc->swarm.paused;
        else scalpel_swarm_restart(sc);
    }
    if (micro_pill(ui, rect_make(area.x + area.w - 26, y, 18, 18), "x",
                   "Collapse Discoveries panel", false, true)) {
        sc->show_swarm_rail = false;
    }
    y += 22;

    /* Live Progress Bar + Activity */
    {
        Color bc = active ? (sw->paused ? th->warn : th->accent) : th->ok;
        gfx_fill_rounded(g, rect_make(x, y, w, 4), th->track, color_rgba(0,0,0,0), 2);
        if (prog > 0.01f)
            gfx_fill_rounded(g, rect_make(x, y, w * prog, 4), bc, color_rgba(0,0,0,0), 2);
        y += 8;
        draw_clip_rect(g, rect_make(x, y, w, 15),
                       sw->activity[0] ? sw->activity : "Autonomous agents standing by",
                       active ? th->accent : th->text_secondary, 1, 0);
        y += 16;
        if (sw->runtime_fp[0]) {
            snprintf(buf, sizeof buf, "Runtime: %s  |  Keys:%d  Crypto:%d  Locks:%d  Dyn:%d",
                     sw->runtime_fp, sw->keys_done, sw->crypto_done, sw->locks_done, sw->dynamic_done);
            draw_clip_rect(g, rect_make(x, y, w, 14), buf, th->text_muted, 1, 0);
            y += 17;
        }
    }

    /* 6-Agent Live Pulse Chips */
    {
        static const struct { const char *id; const char *lbl; } AG[6] = {
            { "scout", "Scout" }, { "hunter", "Hunt" }, { "deobf", "Deobf" },
            { "reverser", "Rev" }, { "dyn", "Dyn" }, { "auditor", "Audit" }
        };
        float cw = (w - 15.0f) / 6.0f;
        int ai;
        for (ai = 0; ai < 6; ai++) {
            const CollabAgent *a = collab_agent_find(h, AG[ai].id);
            Rect cr = rect_make(x + (float)ai * (cw + 3.0f), y, cw, 18.0f);
            bool hov = mouse_in(ui, cr);
            Color dc = !a ? th->text_disabled
                     : a->status == AGENT_WORKING ? th->accent
                     : a->status == AGENT_ACTIVE ? th->ok : th->text_muted;
            if (hov) {
                char atip[160];
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                if (a) snprintf(atip, sizeof atip, "%s (%s): %s @ 0x%llx (click to jump)",
                                a->name, a->role, collab_agent_status_name(a->status),
                                (unsigned long long)a->focus_va);
                else snprintf(atip, sizeof atip, "%s: waiting in queue", AG[ai].lbl);
                ui_tooltip(ui, atip);
            }
            gfx_fill_rounded(g, cr, hov ? th->bg_hover : th->bg_raised,
                             (a && a->status == AGENT_WORKING) ? th->accent : th->border, 4);
            gfx_fill_rect(g, rect_make(cr.x + 3, cr.y + 6, 4, 6), dc);
            draw_clip_rect(g, rect_make(cr.x + 8, cr.y, cr.w - 9, cr.h), AG[ai].lbl,
                           (a && a->status == AGENT_WORKING) ? th->accent : th->text_secondary, 1, 0);
            if (hov && ui->input.pressed && a && a->focus_va) scalpel_goto_va(sc, a->focus_va);
        }
        y += 23;
    }

    /* Filter Pills: All | Hi/Crit | Key/Crypto | Lock/Dyn */
    {
        static const char *const FL[4] = { "All", "Hi/Crit", "Keys", "Lock/Dyn" };
        float fx = x;
        int fi;
        for (fi = 0; fi < 4; fi++) {
            float fw = (float)gfx_text_width(FL[fi], 1) + 12.0f;
            if (micro_pill(ui, rect_make(fx, y, fw, 17.0f), FL[fi], NULL, sc->swarm_filter == fi, true)) {
                sc->swarm_filter = fi;
                sc->swarm_scroll = 0;
            }
            fx += fw + 4.0f;
        }
        y += 22;
    }
    gfx_fill_rect(g, rect_make(x, y, w, 1), th->border);
    y += 5;

    /* Ranked Discoveries List (sorted by severity desc, clickable to jump to VA!) */
    {
        Rect list_r = rect_make(x, y, w, area.y + area.h - y - 30.0f);
        int order[128], nmatch = 0, sev, fi, visible, row;
        const float CARD_H = 42.0f;
        for (sev = 4; sev >= 0 && nmatch < 128; sev--) {
            for (fi = 0; fi < h->nfindings && nmatch < 128; fi++) {
                if (h->findings[fi].severity == sev &&
                    finding_matches_filter(&h->findings[fi], sc->swarm_filter))
                    order[nmatch++] = fi;
            }
        }
        visible = (int)(list_r.h / CARD_H);
        if (visible < 1) visible = 1;
        if (mouse_in(ui, list_r) && ui->input.wheel != 0)
            sc->swarm_scroll -= ui->input.wheel * 2;
        if (sc->swarm_scroll < 0) sc->swarm_scroll = 0;
        if (sc->swarm_scroll > nmatch - visible) sc->swarm_scroll = nmatch - visible;
        if (sc->swarm_scroll < 0) sc->swarm_scroll = 0;

        for (row = 0; row < visible && sc->swarm_scroll + row < nmatch; row++) {
            const CollabFinding *f = &h->findings[order[sc->swarm_scroll + row]];
            Rect cr = rect_make(list_r.x, list_r.y + (float)row * CARD_H, list_r.w, CARD_H - 4.0f);
            bool hov = mouse_in(ui, cr);
            Color sc_col = f->severity >= 3 ? th->danger
                         : !strcmp(f->category, "crypto") ? th->accent
                         : !strcmp(f->category, "lock") ? th->warn
                         : !strcmp(f->category, "dynamic") ? th->ok
                         : f->severity == 2 ? th->warn : th->text_secondary;
            gfx_fill_rounded(g, cr, hov ? th->bg_hover : th->bg_raised,
                             hov ? th->accent : th->border, 5);
            /* Left severity stripe */
            gfx_fill_rect(g, rect_make(cr.x + 1, cr.y + 4, 3, cr.h - 8), sc_col);
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, f->detail[0] ? f->detail : f->title);
            }
            snprintf(buf, sizeof buf, "%s%s", f->status == FINDING_VERIFIED ? "[ok] " : "", f->title);
            draw_clip_rect(g, rect_make(cr.x + 8, cr.y + 2, cr.w - 12, 16), buf,
                           hov ? th->text_primary : sc_col, 1, 0);
            snprintf(buf, sizeof buf, "0x%llx  -  %s  -  %s",
                     (unsigned long long)f->va, f->category, f->author);
            draw_clip_rect(g, rect_make(cr.x + 8, cr.y + 19, cr.w - 12, 14), buf, th->text_muted, 1, 0);
            if (hov && ui->input.pressed) {
                if (f->va) scalpel_goto_va(sc, f->va);
                scalpel_set_status(sc, "%s", f->detail[0] ? f->detail : f->title);
            }
        }
        if (nmatch == 0) {
            draw_clip_rect(g, rect_make(list_r.x + 4, list_r.y + 6, list_r.w - 8, 16),
                           active ? "Agents hunting binary..." : "No matching discoveries.",
                           th->text_muted, 1, 0);
        }
    }

    /* Footer: Open Full Swarm/Chronicle + Live MCP badge */
    {
        float fy = area.y + area.h - 24.0f;
        gfx_fill_rect(g, rect_make(x, fy - 4, w, 1), th->border);
        if (micro_pill(ui, rect_make(x, fy, 134, 18), "Swarm & Chronicle ->",
                       "Open full Agent Swarm, Feed & Chronicle VCS (5)", false, true))
            app->page = PAGE_AGENTS;
        if (app->mcp_srv) {
            char mb[32];
            snprintf(mb, sizeof mb, "MCP :%d", mcp_http_port(app->mcp_srv));
            if (micro_pill(ui, rect_make(area.x + area.w - 78, fy, 68, 18), mb,
                           "Click to copy local MCP URL for external AI agents", true, true)) {
                char url[64];
                snprintf(url, sizeof url, "http://127.0.0.1:%d/mcp", mcp_http_port(app->mcp_srv));
                if (SDL_WasInit(SDL_INIT_VIDEO)) SDL_SetClipboardText(url);
                scalpel_set_status(sc, "copied %s", url);
            }
        }
    }
}

void scalpel_draw_workspace(App *app, Rect area) {
    Ui *ui = &app->ui; ScalpelState *sc = &app->sc;
    Rect side, right, dis, hexr, swarm_dock = rect_make(0, 0, 0, 0), strip = rect_make(0, 0, 0, 0);
    float bottom_h = 0.0f, top_h = 0.0f, dock_w = 0.0f;
    bool use_dock;
    int side_w;

    if (!ui->input.down) { sc->scroll_drag = false; sc->divider_drag = false; }
    if (!sc->loaded || !sc->bin.data) {
        draw_empty(app, area);
        return;
    }
    /* keep the cursor on screen when it moved by goto/nav/click
       (incl. first frame); minimal scroll, not jump-to-top */
    if (sc->cursor != sc->last_draw_cursor) {
        int crow = (int)(sc->cursor / 16);
        int hvis = sc->hex_visible_rows > 0 ? sc->hex_visible_rows : 20;
        if (crow < sc->hex_top_row) sc->hex_top_row = crow;
        else if (crow >= sc->hex_top_row + hvis) sc->hex_top_row = crow - hvis + 1;
        if (sc->follow_lock) {
            int ci = analysis_insn_find(sc->idx, sc->nidx, sc->cursor);
            if (ci >= 0) {
                int ti = analysis_insn_find(sc->idx, sc->nidx, sc->dis_top_off);
                int dvis = sc->dis_visible_rows > 0 ? sc->dis_visible_rows : 20;
                if (ti < 0 || ci < ti || ci >= ti + dvis) sc->dis_top_off = sc->idx[ci].off;
            }
        }
    }
    sc->last_draw_cursor = sc->cursor;

    use_dock = sc->show_swarm_rail && area.w >= 1040.0f;
    if (use_dock) dock_w = 282.0f;
    else top_h = 30.0f; /* compact live Swarm banner on narrower windows or when collapsed */

    if (sc->show_entropy) bottom_h += ENTROPY_H;
    if (sc->show_console) bottom_h += CONSOLE_H;
    side_w = clampi2(sc->side_w, 170, 420);
    if (side_w > (int)(area.w - dock_w) * 2 / 5) side_w = (int)(area.w - dock_w) * 2 / 5;

    if (!use_dock) strip = rect_make(area.x, area.y, area.w, 26.0f);
    side = rect_make(area.x, area.y + top_h, (float)side_w, area.h - top_h - bottom_h);
    right = rect_make(area.x + side_w + DIV_W, area.y + top_h,
                      area.w - side_w - DIV_W - (use_dock ? dock_w + DIV_W : 0.0f),
                      area.h - top_h - bottom_h);
    if (use_dock)
        swarm_dock = rect_make(right.x + right.w + DIV_W, area.y, dock_w, area.h - bottom_h);
    {
        float dis_h = right.h * sc->split_pct / 100.0f;
        if (dis_h < 90) dis_h = 90;
        if (dis_h > right.h - 90) dis_h = right.h - 90;
        dis = rect_make(right.x, right.y, right.w, dis_h);
        hexr = rect_make(right.x, right.y + dis_h + DIV_W, right.w, right.h - dis_h - DIV_W);
    }
    sc->rect_side = side; sc->rect_dis = dis; sc->rect_hex = hexr;

    /* canvas texture in the gutters around/between panes */
    {
        Input live_in = ui->input;
        bool ctx_block = sc->ctx_open;
        if (ctx_block) {
            ui->input.mx = -1; ui->input.my = -1;
            ui->input.pressed = false; ui->input.released = false;
            ui->input.r_pressed = false; ui->input.r_released = false;
            ui->input.wheel = 0;
        }
        draw_dot_grid(ui->gfx, area, 22, color_with_alpha(ui->th->border_strong, 55));
        if (!use_dock) draw_swarm_strip(app, strip);
        draw_sidebar(app, side);
        draw_disasm(app, dis);
        draw_hex(app, hexr);
        if (use_dock) draw_swarm_dock(app, swarm_dock);
        sc->rect_console = rect_make(area.x, area.y + area.h - (sc->show_console ? CONSOLE_H : 0), area.w, sc->show_console ? CONSOLE_H : 0);
        if (sc->show_entropy) {
            Rect er = rect_make(area.x, area.y + area.h - bottom_h, area.w, ENTROPY_H);
            draw_entropy(app, er);
        }
        if (sc->show_console) {
            Rect cr = rect_make(area.x, area.y + area.h - CONSOLE_H, area.w, CONSOLE_H);
            draw_console(app, cr);
        }
        /* dividers with directional resize cursors */
        {
            Rect dv = rect_make(side.x + side.w, side.y, DIV_W, side.h);
            Rect dh = rect_make(right.x, dis.y + dis.h, right.w, DIV_W);
            bool hov_v = mouse_in(ui, dv), hov_h = mouse_in(ui, dh);
            if (hov_v) { ui->hot = 1; ui_set_cursor(ui, UI_CUR_RESIZE_EW); }
            else if (hov_h) { ui->hot = 1; ui_set_cursor(ui, UI_CUR_RESIZE_NS); }
            gfx_fill_rect(ui->gfx, rect_make(dv.x + DIV_W / 2 - 1, dv.y, 2, dv.h), hov_v ? ui->th->accent : ui->th->border);
            gfx_fill_rect(ui->gfx, rect_make(dh.x, dh.y + DIV_W / 2 - 1, dh.w, 2), hov_h ? ui->th->accent : ui->th->border);
            if (ui->input.pressed && (hov_v || hov_h)) {
                sc->divider_drag = true;
                sc->scroll_drag_pane = hov_v ? 5 : 6;
            }
            if (sc->divider_drag && ui->input.down) {
                if (sc->scroll_drag_pane == 5) {
                    ui_set_cursor(ui, UI_CUR_RESIZE_EW);
                    sc->side_w = clampi2(ui->input.mx - (int)area.x, 170, 460);
                } else if (sc->scroll_drag_pane == 6) {
                    ui_set_cursor(ui, UI_CUR_RESIZE_NS);
                    sc->split_pct = clampi2((int)((ui->input.my - right.y) * 100.0f / (right.h > 0 ? right.h : 1)), 22, 78);
                }
            }
        }
        if (ctx_block) ui->input = live_in;
    }

    /* Liquid-glass Right-Click Context Menu overlay */
    if (sc->ctx_open) {
        static const struct { const char *lbl; const char *hint; } CTX[] = {
            { "Follow Target",          "Enter" },
            { "Decompile Function",     "4" },
            { "Control-Flow Graph",     "2" },
            { "Emulate in Sandbox",     "" },
            { "Show Cross-References",  "X" },
            { "Rename Symbol...",       "N" },
            { "Set Comment...",         ";" },
            { "Toggle Bookmark",        "B" },
            { "Copy Address (VA)",      "" },
            { "Copy Bytes (Hex)",       "" },
            { "Add Agent Task Here",    "" },
            { "Chronicle Checkpoint",   "" }
        };
        Gfx *g = ui->gfx; Theme *th = ui->th;
        int n = (int)(sizeof CTX / sizeof CTX[0]), ci;
        float mw = 228.0f, mh = (float)(n * 26 + 12);
        float mx = sc->ctx_x, my = sc->ctx_y;
        Rect menu;
        if (mx + mw > area.x + area.w - 4) mx = area.x + area.w - mw - 4;
        if (my + mh > area.y + area.h - 4) my = area.y + area.h - mh - 4;
        if (mx < area.x + 4) mx = area.x + 4;
        if (my < area.y + 4) my = area.y + 4;
        menu = rect_make(mx, my, mw, mh);
        gfx_fill_rounded(g, rect_make(mx + 2, my + 4, mw, mh), color_rgba(0,0,0,78), color_rgba(0,0,0,0), 10);
        gfx_glass_panel(g, menu, th->radius_sm);
        for (ci = 0; ci < n; ci++) {
            Rect ir = rect_make(mx + 6, my + 6 + (float)(ci * 26), mw - 12, 24);
            bool hov = mouse_in(ui, ir);
            if (hov) {
                ui->hot = 1;
                ui_set_cursor(ui, UI_CUR_HAND);
                gfx_fill_rounded(g, ir, th->bg_active, color_rgba(0,0,0,0), 6);
            }
            draw_clip_rect(g, rect_make(ir.x + 8, ir.y, ir.w - 52, ir.h), CTX[ci].lbl, th->text_primary, 1, 0);
            if (CTX[ci].hint[0])
                draw_clip_rect(g, rect_make(ir.x + ir.w - 44, ir.y, 38, ir.h), CTX[ci].hint, th->text_muted, 1, 2);
            if (hov && ui->input.released) {
                uint64_t va = sc->ctx_va;
                sc->ctx_open = false;
                switch (ci) {
                case 0: scalpel_follow(sc); break;
                case 1: app->page = PAGE_INTEL; sc->intel_subtab = 0; break;
                case 2: app->page = PAGE_GRAPH; break;
                case 3: {
                    EmuTrace tr;
                    if (va && emu_run(&sc->bin, va, 512, NULL, NULL, NULL, &tr)) {
                        char em[160];
                        snprintf(em, sizeof em, "Emulated 0x%llx: %d insns, %d calls, %d runtime buf(s)",
                                 (unsigned long long)va, tr.steps_executed, tr.ncalls, tr.nbufs);
                        scalpel_set_status(sc, "%s", em);
                        collab_msg_send(&sc->collab, "dyn", "*", "finding", va, em);
                    }
                    break;
                }
                case 4: sc->side_tab = SIDE_XREFS; sc->side_scroll = 0; sc->focus = FOCUS_SIDE; break;
                case 5:
                    if (va) {
                        scalpel_display_name(sc, va, sc->rename_buf, sizeof sc->rename_buf);
                        sc->show_rename_bar = true; sc->show_comment_bar = false; sc->focus_rename = true;
                    }
                    break;
                case 6:
                    if (va) {
                        const char *cm = collab_get_comment(&sc->collab, va);
                        snprintf(sc->comment_buf, sizeof sc->comment_buf, "%s", cm ? cm : "");
                        sc->show_comment_bar = true; sc->show_rename_bar = false; sc->focus_comment = true;
                    }
                    break;
                case 7: scalpel_toggle_bookmark(sc); break;
                case 8: if (va) copy_va_clipboard(sc, va); break;
                case 9: {
                    size_t so = sc->sel_end > sc->sel_start ? sc->sel_start : sc->ctx_off;
                    size_t sl = sc->sel_end > sc->sel_start ? sc->sel_end - sc->sel_start : 8;
                    copy_hex_clipboard(sc, so, sl);
                    break;
                }
                case 10: {
                    char ttl[96];
                    char dn[64];
                    scalpel_display_name(sc, va, dn, sizeof dn);
                    snprintf(ttl, sizeof ttl, "Analyze %s (0x%llx)", dn, (unsigned long long)va);
                    collab_task_create(&sc->collab, ttl, "Queued via workspace right-click", va, 2, 0, "human", "");
                    if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
                    scalpel_set_status(sc, "added agent task for 0x%llx", (unsigned long long)va);
                    break;
                }
                case 11:
                    if (scalpel_chronicle_commit(sc, "human", "analyst", "workspace checkpoint", NULL))
                        scalpel_set_status(sc, "Chronicle committed %.10s", sc->collab.chron.head_commit);
                    break;
                default: break;
                }
                break;
            }
        }
        if ((ui->input.pressed || ui->input.r_pressed) && !mouse_in(ui, menu))
            sc->ctx_open = false;
    }
    (void)strip;
    /* title sync moved to draw_shell (was stale on non-workspace pages) */
}

/* ---------------- keyboard ---------------- */
static void hex_move(ScalpelState *sc, int64_t delta, bool extend) {
    size_t nc;
    if (!sc->bin.data || sc->bin.len == 0) return;
    if (delta < 0) {
        size_t d = (size_t)(-delta);
        nc = sc->cursor > d ? sc->cursor - d : 0;
    } else {
        nc = sc->cursor + (size_t)delta;
        if (nc >= sc->bin.len) nc = sc->bin.len - 1;
    }
    sc->cursor = nc;
    sc->nibble_high = true;
    if (extend) {
        sc->sel_start = sc->sel_anchor < nc ? sc->sel_anchor : nc;
        sc->sel_end = (sc->sel_anchor < nc ? nc : sc->sel_anchor) + 1;
    } else {
        sc->sel_anchor = sc->sel_start = sc->sel_end = nc;
    }
}
static void disasm_move(ScalpelState *sc, int dir) {
    int i, ni;
    if (!sc->bin.data) return;
    i = analysis_insn_find(sc->idx, sc->nidx, sc->cursor);
    if (i >= 0 && sc->nidx > 0) {
        ni = clampi2(i + dir, 0, sc->nidx - 1);
        scalpel_goto_off(sc, sc->idx[ni].off, false);
        return;
    }
    /* fallback: step by decoded length */
    if (dir > 0) {
        Insn ins;
        disasm_at_off(&sc->bin, sc->cursor, &ins);
        scalpel_goto_off(sc, sc->cursor + (size_t)(ins.len > 0 ? ins.len : 1), false);
    } else if (sc->cursor > 0) {
        scalpel_goto_off(sc, sc->cursor - 1, false);
    }
}
static void side_move(ScalpelState *sc, int d) {
    int total = side_count(sc);
    int vis;
    if (total <= 0) return;
    sc->side_sel = clampi2(sc->side_sel + d, 0, total - 1);
    /* keep the keyboard selection on screen */
    vis = sc->side_visible_rows > 0 ? sc->side_visible_rows : 20;
    if (sc->side_sel < sc->side_scroll) sc->side_scroll = sc->side_sel;
    else if (sc->side_sel >= sc->side_scroll + vis) sc->side_scroll = sc->side_sel - vis + 1;
}

void scalpel_toolbar_open(App *app) {
    if (app) app->sc.focus_path = true;
}
void scalpel_toolbar_save(App *app) {
    if (app) app_request_change(app, CHANGE_SAVE, NULL, app->page);
}

bool scalpel_on_key(App *app, int scancode, int mods_bits, bool repeat) {
    ScalpelState *sc;
    bool ctrl, alt, shift;
    if (!app) return false;
    sc = &app->sc;
    if (!sc->loaded || !sc->bin.data) return false;
    /* text fields own the keyboard while focused (checked one frame late,
       which is exactly how ui_text_input focus behaves) */
    if (app->ui.focused != 0) {
        if (scancode == SDL_SCANCODE_ESCAPE) app->ui.focused = 0;
        return false;
    }
    ctrl = (mods_bits & (SDL_KMOD_CTRL | SDL_KMOD_GUI)) != 0;
    alt = (mods_bits & SDL_KMOD_ALT) != 0;
    shift = (mods_bits & SDL_KMOD_SHIFT) != 0;

    if (app->page == PAGE_GRAPH) {
        float step = 56.0f / (sc->graph_zoom > 0.01f ? sc->graph_zoom : 1.0f);
        if (scancode == SDL_SCANCODE_LEFT) { sc->graph_pan_x += step; return true; }
        if (scancode == SDL_SCANCODE_RIGHT) { sc->graph_pan_x -= step; return true; }
        if (scancode == SDL_SCANCODE_UP) { sc->graph_pan_y += step; return true; }
        if (scancode == SDL_SCANCODE_DOWN) { sc->graph_pan_y -= step; return true; }
        if (!repeat && (scancode == SDL_SCANCODE_EQUALS || scancode == SDL_SCANCODE_KP_PLUS)) {
            float nz = sc->graph_zoom > 0.01f ? sc->graph_zoom * 1.15f : 1.0f;
            sc->graph_zoom = nz > 2.5f ? 2.5f : nz;
            return true;
        }
        if (!repeat && (scancode == SDL_SCANCODE_MINUS || scancode == SDL_SCANCODE_KP_MINUS)) {
            float nz = sc->graph_zoom > 0.01f ? sc->graph_zoom / 1.15f : 0.87f;
            sc->graph_zoom = nz < 0.25f ? 0.25f : nz;
            return true;
        }
        if (!repeat && scancode == SDL_SCANCODE_F && !ctrl) { sc->graph_zoom = -1.0f; return true; }
        /* other keys (B/P/Enter/history) fall through to workspace handling */
    }

    if (ctrl && scancode == SDL_SCANCODE_G && !repeat) { sc->focus_goto = true; return true; }
    if (ctrl && scancode == SDL_SCANCODE_F && !repeat) { sc->focus_find = true; return true; }
    if (ctrl && scancode == SDL_SCANCODE_Z && !repeat) { scalpel_undo_patch(sc); return true; }
    if (alt && scancode == SDL_SCANCODE_LEFT && !repeat) { scalpel_hist_back(sc); return true; }
    if (alt && scancode == SDL_SCANCODE_RIGHT && !repeat) { scalpel_hist_fwd(sc); return true; }
    if (ctrl && scancode == SDL_SCANCODE_HOME && !repeat) {
        scalpel_goto_off(sc, 0, true);
        return true;
    }
    if (ctrl && scancode == SDL_SCANCODE_END && !repeat) {
        scalpel_goto_off(sc, sc->bin.len - 1, true);
        return true;
    }

    /* discrete toggles (no repeat). In patch mode with hex focus the
       B/E/F keys are hex digits for the patch editor, not toggles. */
    if (!repeat && !ctrl && !alt) {
        bool patch_hex = (app->page == PAGE_WORKSPACE && sc->patch_mode && sc->focus == FOCUS_HEX);
        if (patch_hex && (scancode == SDL_SCANCODE_B || scancode == SDL_SCANCODE_E ||
                          scancode == SDL_SCANCODE_F)) return false;
        if (scancode == SDL_SCANCODE_B) { scalpel_toggle_bookmark(sc); return true; }
        if (scancode == SDL_SCANCODE_P) {
            sc->patch_mode = !sc->patch_mode;
            sc->nibble_high = true;
            scalpel_set_status(sc, sc->patch_mode ? "patch mode ON - type hex digits to edit" : "patch mode OFF");
            return true;
        }
        if (scancode == SDL_SCANCODE_G) { sc->focus_goto = true; return true; }
        if (scancode == SDL_SCANCODE_F) { sc->focus_find = true; return true; }
        if (scancode == SDL_SCANCODE_L) {
            sc->follow_lock = !sc->follow_lock;
            scalpel_set_status(sc, "follow lock %s", sc->follow_lock ? "ON" : "OFF");
            return true;
        }
        if (scancode == SDL_SCANCODE_E) {
            sc->show_entropy = !sc->show_entropy;
            return true;
        }
        if (scancode == SDL_SCANCODE_N) {
            uint64_t cva = 0;
            binary_off_to_va(&sc->bin, sc->cursor, &cva);
            if (cva) {
                scalpel_display_name(sc, cva, sc->rename_buf, sizeof sc->rename_buf);
                sc->show_rename_bar = true; sc->show_comment_bar = false; sc->focus_rename = true;
                return true;
            }
        }
        if (scancode == SDL_SCANCODE_SEMICOLON) {
            uint64_t cva = 0;
            const char *cm;
            binary_off_to_va(&sc->bin, sc->cursor, &cva);
            if (cva) {
                cm = collab_get_comment(&sc->collab, cva);
                snprintf(sc->comment_buf, sizeof sc->comment_buf, "%s", cm ? cm : "");
                sc->show_comment_bar = true; sc->show_rename_bar = false; sc->focus_comment = true;
                return true;
            }
        }
        if (scancode == SDL_SCANCODE_X) {
            sc->side_tab = SIDE_XREFS;
            sc->side_scroll = 0; sc->side_sel = 0;
            sc->focus = FOCUS_SIDE;
            return true;
        }
        if (scancode == SDL_SCANCODE_F3) {
            scalpel_find_next(sc, shift);
            return true;
        }
        if (scancode == SDL_SCANCODE_TAB) {
            /* cycle pane focus (matches the View-menu Tab hints) */
            sc->focus = (sc->focus == FOCUS_HEX) ? FOCUS_DISASM :
                        (sc->focus == FOCUS_DISASM) ? FOCUS_SIDE :
                        (sc->focus == FOCUS_SIDE) ? FOCUS_CONSOLE : FOCUS_HEX;
            return true;
        }
        if (scancode == SDL_SCANCODE_RIGHTBRACKET) { scalpel_next_function(sc, 1); return true; }
        if (scancode == SDL_SCANCODE_LEFTBRACKET) { scalpel_next_function(sc, -1); return true; }
        if (scancode == SDL_SCANCODE_RETURN || scancode == SDL_SCANCODE_KP_ENTER) {
            if (sc->focus == FOCUS_SIDE) side_goto_ordinal(sc, sc->side_sel);
            else scalpel_follow(sc);
            return true;
        }
        if (scancode == SDL_SCANCODE_BACKSPACE) {
            /* a pending patch nibble eats the backspace (cancels it); else history */
            if (sc->patch_mode && sc->focus == FOCUS_HEX && !sc->nibble_high) return false;
            scalpel_hist_back(sc);
            return true;
        }
    }
    if (repeat) return false; /* held-key repeats handled in scalpel_on_held_keys */

    switch (sc->focus) {
    case FOCUS_SIDE:
        if (scancode == SDL_SCANCODE_DOWN) { side_move(sc, 1); return true; }
        if (scancode == SDL_SCANCODE_UP) { side_move(sc, -1); return true; }
        if (scancode == SDL_SCANCODE_PAGEDOWN) { side_move(sc, 20); return true; }
        if (scancode == SDL_SCANCODE_PAGEUP) { side_move(sc, -20); return true; }
        break;
    case FOCUS_DISASM:
        if (scancode == SDL_SCANCODE_DOWN) { disasm_move(sc, 1); return true; }
        if (scancode == SDL_SCANCODE_UP) { disasm_move(sc, -1); return true; }
        if (scancode == SDL_SCANCODE_PAGEDOWN) {
            int k, n = sc->dis_visible_rows > 0 ? sc->dis_visible_rows : 20;
            for (k = 0; k < n; k++) disasm_move(sc, 1);
            return true;
        }
        if (scancode == SDL_SCANCODE_PAGEUP) {
            int k, n = sc->dis_visible_rows > 0 ? sc->dis_visible_rows : 20;
            for (k = 0; k < n; k++) disasm_move(sc, -1);
            return true;
        }
        if (scancode == SDL_SCANCODE_LEFT) { hex_move(sc, -1, shift); return true; }
        if (scancode == SDL_SCANCODE_RIGHT) { hex_move(sc, 1, shift); return true; }
        break;
    case FOCUS_HEX:
    default:
        if (scancode == SDL_SCANCODE_LEFT) { hex_move(sc, -1, shift); return true; }
        if (scancode == SDL_SCANCODE_RIGHT) { hex_move(sc, 1, shift); return true; }
        if (scancode == SDL_SCANCODE_DOWN) { hex_move(sc, 16, shift); return true; }
        if (scancode == SDL_SCANCODE_UP) { hex_move(sc, -16, shift); return true; }
        if (scancode == SDL_SCANCODE_PAGEDOWN) {
            hex_move(sc, (int64_t)(sc->hex_visible_rows > 0 ? sc->hex_visible_rows : 20) * 16, shift);
            return true;
        }
        if (scancode == SDL_SCANCODE_PAGEUP) {
            hex_move(sc, -(int64_t)(sc->hex_visible_rows > 0 ? sc->hex_visible_rows : 20) * 16, shift);
            return true;
        }
        if (scancode == SDL_SCANCODE_HOME) { hex_move(sc, -(int64_t)(sc->cursor % 16), shift); return true; }
        if (scancode == SDL_SCANCODE_END) { hex_move(sc, (int64_t)(15 - (sc->cursor % 16)), shift); return true; }
        break;
    }
    return false;
}

void scalpel_on_held_keys(App *app) {
    static double last_tick = 0.0;
    ScalpelState *sc;
    Ui *ui;
    const bool *k;
    bool shift;
    if (!app) return;
    sc = &app->sc; ui = &app->ui;
    if (!sc->loaded || !sc->bin.data || ui->focused != 0 || !ui->input.keys) return;
    if (ui->time - last_tick < 0.085) return;
    k = ui->input.keys;
    shift = (ui->input.mods & SDL_KMOD_SHIFT) != 0;
    if (app->page == PAGE_GRAPH) {
        float step = 56.0f / (sc->graph_zoom > 0.01f ? sc->graph_zoom : 1.0f);
        if (k[SDL_SCANCODE_LEFT]) { sc->graph_pan_x += step; last_tick = ui->time; }
        else if (k[SDL_SCANCODE_RIGHT]) { sc->graph_pan_x -= step; last_tick = ui->time; }
        else if (k[SDL_SCANCODE_UP]) { sc->graph_pan_y += step; last_tick = ui->time; }
        else if (k[SDL_SCANCODE_DOWN]) { sc->graph_pan_y -= step; last_tick = ui->time; }
        return;
    }
    if (sc->focus == FOCUS_SIDE) {
        if (k[SDL_SCANCODE_DOWN]) { side_move(sc, 1); last_tick = ui->time; }
        else if (k[SDL_SCANCODE_UP]) { side_move(sc, -1); last_tick = ui->time; }
        return;
    }
    if (sc->focus == FOCUS_DISASM) {
        if (k[SDL_SCANCODE_DOWN]) { disasm_move(sc, 1); last_tick = ui->time; }
        else if (k[SDL_SCANCODE_UP]) { disasm_move(sc, -1); last_tick = ui->time; }
        else if (k[SDL_SCANCODE_LEFT]) { hex_move(sc, -1, shift); last_tick = ui->time; }
        else if (k[SDL_SCANCODE_RIGHT]) { hex_move(sc, 1, shift); last_tick = ui->time; }
        return;
    }
    /* hex (default) */
    if (k[SDL_SCANCODE_LEFT]) { hex_move(sc, -1, shift); last_tick = ui->time; }
    else if (k[SDL_SCANCODE_RIGHT]) { hex_move(sc, 1, shift); last_tick = ui->time; }
    else if (k[SDL_SCANCODE_DOWN]) { hex_move(sc, 16, shift); last_tick = ui->time; }
    else if (k[SDL_SCANCODE_UP]) { hex_move(sc, -16, shift); last_tick = ui->time; }
}
