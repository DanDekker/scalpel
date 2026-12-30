/* scalpel_intel_ui.c - Reverse-engineering Intelligence & Structured Pseudocode
   GUI page (PAGE_INTEL). Displays function metrics, capability tags, callers,
   callees, strings, live C-like pseudocode, binary security triage, and call
   graph navigation. First-party C99. */
#include "scalpel_ui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IROW_H 18

static void itext(Gfx *g, Rect r, const char *s, Color c, int align, int scale) {
    char buf[512];
    size_t n;
    if (!s) return;
    n = strlen(s);
    if (n >= sizeof buf) n = sizeof buf - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    while (n > 0 && gfx_text_width(buf, scale) > (int)r.w) buf[--n] = '\0';
    gfx_text_rect(g, r, buf, c, scale, align);
}

static bool imouse(Ui *ui, Rect r) {
    return rect_contains(r, (float)ui->input.mx, (float)ui->input.my);
}

static void draw_intel_vscroll(Ui *ui, Rect track, int *scroll, int visible, int total) {
    static bool dragging = false;
    Gfx *g = ui->gfx; Theme *th = ui->th;
    float frac, th_h, thumb_y;
    int max_s;
    if (!ui->input.down) dragging = false;
    if (total <= visible || track.h < 20.0f) return;
    max_s = total - visible;
    frac = (float)visible / (float)total;
    th_h = track.h * frac;
    if (th_h < 22.0f) th_h = 22.0f;
    if (th_h > track.h) th_h = track.h;
    thumb_y = track.y + (max_s > 0 ? (float)(*scroll) / (float)max_s * (track.h - th_h) : 0.0f);
    gfx_fill_rounded(g, track, color_with_alpha(th->track, 160), color_rgba(0,0,0,0), 3);
    {
        Rect thumb = rect_make(track.x, thumb_y, track.w, th_h);
        bool hov = imouse(ui, track);
        if (hov) { ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND); }
        gfx_fill_rounded(g, thumb, (hov || dragging) ? th->accent : th->border_strong, color_rgba(0,0,0,0), 3);
        if (hov && ui->input.pressed) dragging = true;
        if (dragging && ui->input.down && track.h > th_h) {
            float t = ((float)ui->input.my - track.y - th_h * 0.5f) / (track.h - th_h);
            if (t < 0.0f) t = 0.0f;
            if (t > 1.0f) t = 1.0f;
            *scroll = (int)(t * (float)max_s + 0.5f);
        }
    }
}

static int current_func_index(const ScalpelState *sc) {
    uint64_t va = 0;
    int i, best = -1;
    if (!sc->loaded || !sc->bin.data || sc->nfuncs <= 0) return -1;
    binary_off_to_va(&sc->bin, sc->cursor, &va);
    for (i = 0; i < sc->nfuncs; i++) {
        if (va >= sc->funcs[i].addr) {
            best = i;
            if (sc->funcs[i].size && va - sc->funcs[i].addr < sc->funcs[i].size) return i;
        } else break;
    }
    return best >= 0 ? best : 0;
}

static void ensure_pseudocode(ScalpelState *sc, const BinFunction *fn) {
    IntelCtx ic;
    if (!sc || !fn) return;
    if (sc->intel_func_va == fn->addr && sc->intel_collab_rev == sc->collab.rev && sc->intel_pseudo)
        return;
    if (!sc->intel_pseudo) {
        sc->intel_pseudo_cap = 65536;
        sc->intel_pseudo = (char *)malloc(sc->intel_pseudo_cap);
        if (!sc->intel_pseudo) { sc->intel_pseudo_cap = 0; return; }
    }
    scalpel_intel_ctx(sc, &ic);
    intel_decompile_func(&ic, fn, sc->intel_pseudo, sc->intel_pseudo_cap);
    sc->intel_func_va = fn->addr;
    sc->intel_collab_rev = sc->collab.rev;
    sc->intel_scroll = 0;
    {
        const char *pr = collab_get_proto(&sc->collab, fn->addr);
        snprintf(sc->proto_buf, sizeof sc->proto_buf, "%s", pr ? pr : "");
    }
}

static Color pseudo_line_color(Theme *th, const char *line) {
    while (*line == ' ') line++;
    if (!strncmp(line, "/*", 2) || !strncmp(line, "*", 1) || !strncmp(line, "//", 2)) {
        if (strstr(line, "WARNING")) return th->danger;
        return th->text_muted;
    }
    if (!strncmp(line, "loc_", 4)) return th->accent;
    if (!strncmp(line, "return", 6) || !strncmp(line, "if ", 3) || !strncmp(line, "goto ", 5))
        return th->text_primary;
    if (strstr(line, "/* API:")) return th->ok;
    if (strstr(line, "/* loop")) return th->warn;
    return th->text_secondary;
}

static void draw_intel_func_view(App *app, Rect body) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    int fi_idx = current_func_index(sc);
    const BinFunction *fn;
    IntelCtx ic;
    FuncIntel fi;
    float left_w = body.w * 0.34f;
    Rect left, right;
    char line[256], caps[160];
    int i;

    if (fi_idx < 0 || fi_idx >= sc->nfuncs) {
        itext(g, rect_make(body.x + 16, body.y + 16, body.w - 32, 18),
              "No functions discovered in this binary.", th->text_muted, 0, 1);
        return;
    }
    if (left_w < 260.0f) left_w = 260.0f;
    if (left_w > 390.0f) left_w = 390.0f;
    left = rect_make(body.x, body.y, left_w, body.h);
    right = rect_make(body.x + left_w + 10, body.y, body.w - left_w - 10, body.h);

    fn = &sc->funcs[fi_idx];
    ensure_pseudocode(sc, fn);
    scalpel_intel_ctx(sc, &ic);
    intel_analyze_func(&ic, fn, &fi);
    intel_format_caps(fi.caps, caps, sizeof caps);

    /* ---- Left: Function Profile Card ---- */
    gfx_fill_rounded(g, left, th->bg_raised, th->border, th->radius_sm);
    {
        float y = left.y + 10;
        float w = left.w - 20;
        float x = left.x + 10;
        Color rcol = fi.risk_score >= 65 ? th->danger : fi.risk_score >= 35 ? th->warn : th->ok;
        itext(g, rect_make(x, y, w, 20), fi.name, th->text_primary, 0, 1);
        y += 20;
        snprintf(line, sizeof line, "VA 0x%llx   size 0x%llx   args ~%d",
                 (unsigned long long)fi.addr, (unsigned long long)fi.size, fi.inferred_args);
        itext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 18;
        snprintf(line, sizeof line, "Risk %d/100   CFG %d blk / %d edge   cx %d   loops %d",
                 fi.risk_score, fi.nblocks, fi.nedges, fi.complexity, fi.nloops);
        itext(g, rect_make(x, y, w, 16), line, rcol, 0, 1);
        y += 18;
        /* risk meter bar */
        gfx_fill_rounded(g, rect_make(x, y, w, 5), th->track, color_rgba(0,0,0,0), 2);
        if (fi.risk_score > 0)
            gfx_fill_rounded(g, rect_make(x, y, w * (float)fi.risk_score / 100.0f, 5), rcol, color_rgba(0,0,0,0), 2);
        y += 11;
        snprintf(line, sizeof line, "Caps: %s", caps);
        itext(g, rect_make(x, y, w, 16), line, th->text_secondary, 0, 1);
        y += 18;
        snprintf(line, sizeof line, "Stack: %d B | Junk: %d | Hashes: %d | AntiDbg: %d",
                 fi.stack_frame, fi.n_junk, fi.n_api_hashes, fi.n_antidebug);
        itext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 22;

        /* Inline Prototype Editor */
        itext(g, rect_make(x, y, w, 14), "PROTOTYPE (Enter to save)", th->text_muted, 0, 1);
        y += 16;
        {
            uint32_t pid;
            ui_set_area(ui, rect_make(x, y, w, 28));
            ui_push_id(ui, "intel-proto");
            pid = ui_get_id(ui, "proto-in");
            ui_text_input_ph(ui, "proto-in", sc->proto_buf, sizeof sc->proto_buf, w - 58, "int func(int a)");
            if ((ui->input.enter && ui->focused == pid) || ui_button(ui, "Set")) {
                scalpel_set_proto(sc, fn->addr, sc->proto_buf, "human");
                scalpel_set_status(sc, "prototype updated for %s", fn->name);
                ui->focused = 0;
            }
            ui_pop_id(ui);
        }
        y += 34;

        /* Callers */
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 6;
        snprintf(line, sizeof line, "CALLERS (%d)", fi.ncallers);
        itext(g, rect_make(x, y, w, 15), line, th->text_muted, 0, 1);
        y += 17;
        for (i = 0; i < fi.ncallers && i < 5 && y + IROW_H < left.y + left.h - 90; i++) {
            char cn[96];
            Rect rr = rect_make(x, y, w, IROW_H - 1);
            bool hov = imouse(ui, rr);
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to decompile caller function");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            intel_resolve_name(&ic, fi.callers[i], cn, sizeof cn);
            snprintf(line, sizeof line, "<- %s (0x%llx)", cn, (unsigned long long)fi.callers[i]);
            itext(g, rect_make(rr.x + 4, rr.y, rr.w - 8, rr.h), line, hov ? th->accent : th->text_secondary, 0, 1);
            if (hov && ui->input.pressed) scalpel_goto_va(sc, fi.callers[i]);
            y += IROW_H;
        }
        if (fi.ncallers == 0) { itext(g, rect_make(x + 4, y, w, 15), "(none)", th->text_muted, 0, 1); y += 17; }

        /* Callees */
        y += 4;
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 6;
        snprintf(line, sizeof line, "CALLEES (%d)", fi.ncallees);
        itext(g, rect_make(x, y, w, 15), line, th->text_muted, 0, 1);
        y += 17;
        for (i = 0; i < fi.ncallees && i < 6 && y + IROW_H < left.y + left.h - 45; i++) {
            char cn[96];
            Rect rr = rect_make(x, y, w, IROW_H - 1);
            bool hov = imouse(ui, rr);
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to jump to callee");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            intel_resolve_name(&ic, fi.callees[i], cn, sizeof cn);
            snprintf(line, sizeof line, "-> %s (0x%llx)", cn, (unsigned long long)fi.callees[i]);
            itext(g, rect_make(rr.x + 4, rr.y, rr.w - 8, rr.h), line, hov ? th->accent : th->text_secondary, 0, 1);
            if (hov && ui->input.pressed) scalpel_goto_va(sc, fi.callees[i]);
            y += IROW_H;
        }
        if (fi.ncallees == 0) { itext(g, rect_make(x + 4, y, w, 15), "(leaf function)", th->text_muted, 0, 1); y += 17; }

        /* Strings */
        if (y + 36 < left.y + left.h) {
            y += 4;
            gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 6;
            snprintf(line, sizeof line, "REFERENCED STRINGS (%d)", fi.nstrs);
            itext(g, rect_make(x, y, w, 15), line, th->text_muted, 0, 1);
            y += 17;
            for (i = 0; i < fi.nstrs && y + IROW_H < left.y + left.h - 6; i++) {
                const BinString *bs = &sc->strings[fi.str_idx[i]];
                Rect rr = rect_make(x, y, w, IROW_H - 1);
                bool hov = imouse(ui, rr);
                if (hov) {
                    ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                    ui_tooltip(ui, "Click to view string in Workspace hex/disasm");
                    gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
                }
                snprintf(line, sizeof line, "\"%s\"", bs->text);
                itext(g, rect_make(rr.x + 4, rr.y, rr.w - 8, rr.h), line, hov ? th->ok : th->text_secondary, 0, 1);
                if (hov && ui->input.pressed) { scalpel_goto_off(sc, bs->off, true); app->page = PAGE_WORKSPACE; }
                y += IROW_H;
            }
        }
    }

    /* ---- Right: Structured C Pseudocode ---- */
    gfx_fill_rounded(g, right, th->bg_canvas, th->border, th->radius_sm);
    {
        Rect code_r = rect_make(right.x + 10, right.y + 28, right.w - 28, right.h - 34);
        Rect sb_r = rect_make(right.x + right.w - 13, right.y + 28, 7, right.h - 34);
        int visible = (int)(code_r.h / IROW_H);
        const char *p = sc->intel_pseudo ? sc->intel_pseudo : "";
        int total_lines = 0, cur_line = 0;
        const char *scan = p;
        char linfo[64];
        if (visible < 1) visible = 1;
        while (*scan) { if (*scan == '\n') total_lines++; scan++; }
        if (total_lines == 0 && p[0]) total_lines = 1;
        if (imouse(ui, right) && ui->input.wheel != 0)
            sc->intel_scroll -= ui->input.wheel * 3;
        if (sc->intel_scroll < 0) sc->intel_scroll = 0;
        if (sc->intel_scroll > total_lines - visible) sc->intel_scroll = total_lines - visible;
        if (sc->intel_scroll < 0) sc->intel_scroll = 0;

        itext(g, rect_make(right.x + 12, right.y + 6, right.w - 160, 16),
              "STRUCTURED PSEUDOCODE", th->text_muted, 0, 1);
        if (total_lines > visible)
            snprintf(linfo, sizeof linfo, "lines %d-%d / %d", sc->intel_scroll + 1,
                     sc->intel_scroll + visible < total_lines ? sc->intel_scroll + visible : total_lines,
                     total_lines);
        else
            snprintf(linfo, sizeof linfo, "%d lines", total_lines);
        itext(g, rect_make(right.x + right.w - 150, right.y + 6, 138, 16), linfo, th->text_disabled, 2, 1);
        gfx_fill_rect(g, rect_make(right.x + 8, right.y + 24, right.w - 16, 1), th->border);

        scan = p;
        while (*scan) {
            const char *nl = strchr(scan, '\n');
            size_t len = nl ? (size_t)(nl - scan) : strlen(scan);
            if (cur_line >= sc->intel_scroll && cur_line < sc->intel_scroll + visible) {
                char lbuf[384], num[16];
                float ly = code_r.y + (float)(cur_line - sc->intel_scroll) * IROW_H;
                size_t cp = len < sizeof lbuf - 1 ? len : sizeof lbuf - 1;
                memcpy(lbuf, scan, cp); lbuf[cp] = '\0';
                snprintf(num, sizeof num, "%3d", cur_line + 1);
                itext(g, rect_make(code_r.x, ly, 30, IROW_H - 1), num, th->text_disabled, 2, 1);
                itext(g, rect_make(code_r.x + 38, ly, code_r.w - 42, IROW_H - 1),
                      lbuf, pseudo_line_color(th, lbuf), 0, 1);
            }
            cur_line++;
            if (!nl) break;
            scan = nl + 1;
        }
        draw_intel_vscroll(ui, sb_r, &sc->intel_scroll, visible, total_lines);
    }
}

static void draw_intel_triage_view(App *app, Rect body) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    IntelCtx ic;
    BinaryTriage tr;
    float left_w = body.w * 0.42f;
    Rect left, right;
    char line[256];
    int i;

    scalpel_intel_ctx(sc, &ic);
    intel_triage(&ic, &tr);
    left = rect_make(body.x, body.y, left_w, body.h);
    right = rect_make(body.x + left_w + 10, body.y, body.w - left_w - 10, body.h);

    /* Left: Security Posture & Metadata */
    gfx_fill_rounded(g, left, th->bg_raised, th->border, th->radius_sm);
    {
        float x = left.x + 12, y = left.y + 10, w = left.w - 24;
        Color vc = tr.overall_risk >= 70 ? th->danger : tr.overall_risk >= 40 ? th->warn : th->ok;
        itext(g, rect_make(x, y, w, 18), "SECURITY TRIAGE & POSTURE", th->text_muted, 0, 1);
        y += 20;
        snprintf(line, sizeof line, "Risk %d/100 - %s", tr.overall_risk, tr.verdict);
        itext(g, rect_make(x, y, w, 18), line, vc, 0, 1);
        y += 20;
        gfx_fill_rounded(g, rect_make(x, y, w, 6), th->track, color_rgba(0,0,0,0), 3);
        gfx_fill_rounded(g, rect_make(x, y, w * (float)tr.overall_risk / 100.0f, 6), vc, color_rgba(0,0,0,0), 3);
        y += 14;
        snprintf(line, sizeof line, "NX %s  PIE %s  Canary %s  RELRO %s  Fortify %s  CET %s  Signed %s",
                 tr.has_nx ? "on" : "off", tr.has_pie ? "y" : "n",
                 tr.has_canary ? "y" : "n",
                 tr.has_full_relro ? "full" : (tr.has_relro ? "part" : "n"),
                 tr.has_fortify ? "y" : "n", tr.has_cet ? "y" : "n",
                 tr.is_signed ? "y" : "n");
        itext(g, rect_make(x, y, w, 16), line, th->text_secondary, 0, 1);
        y += 18;
        snprintf(line, sizeof line, "Entropy %.2f / %.2f   Packed %s   RWX %d",
                 tr.avg_entropy, tr.max_entropy, tr.likely_packed ? "likely" : "no", tr.rwx_sections);
        itext(g, rect_make(x, y, w, 16), line, tr.likely_packed ? th->danger : th->text_muted, 0, 1);
        y += 18;
        snprintf(line, sizeof line, "Deobf  %d str, %d flat, %d hash, %d anti-dbg, %d junk",
                 tr.deobf_strings, tr.deobf_flattened, tr.deobf_hashes_resolved,
                 tr.deobf_antidebug, tr.deobf_junk);
        itext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 18;
        snprintf(line, sizeof line, "SHA-256: %.44s...", sc->collab.chron.binary_sha256);
        itext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 22;
        ui_set_area(ui, rect_make(x, y, w, 30));
        ui_push_id(ui, "triage-actions");
        if (ui_button_primary(ui, "Auto-Plan Tasks for Agents")) {
            int c = collab_auto_plan(&sc->collab, &tr, &sc->deobf, sc->deobf_ran, "human");
            if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
            scalpel_set_status(sc, "auto-planned %d tasks on Agents board", c);
            app->page = PAGE_AGENTS;
        }
        ui_pop_id(ui);
        y += 38;
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 8;
        snprintf(line, sizeof line, "SUSPICIOUS APIS & RESOLVED HASHES (%d)", tr.nsusp_apis);
        itext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 18;
        for (i = 0; i < tr.nsusp_apis && y + IROW_H < left.y + left.h - 8; i++) {
            itext(g, rect_make(x + 4, y, w - 8, IROW_H - 1), tr.suspicious_apis[i], th->warn, 0, 1);
            y += IROW_H;
        }
        if (tr.nsusp_apis == 0)
            itext(g, rect_make(x + 4, y, w - 8, 16), "No high-risk APIs or hashes flagged.", th->text_muted, 0, 1);
    }

    /* Right: Top Priority Targets + Call Graph */
    gfx_fill_rounded(g, right, th->bg_raised, th->border, th->radius_sm);
    {
        float x = right.x + 12, y = right.y + 10, w = right.w - 24;
        CallGraphEdge cge[32];
        uint64_t cva = 0;
        int ncge;
        itext(g, rect_make(x, y, w, 16), "TOP PRIORITY FUNCTIONS (click to decompile)", th->text_muted, 0, 1);
        y += 20;
        for (i = 0; i < tr.ntop_targets && i < 10 && y + IROW_H < right.y + right.h * 0.58f; i++) {
            const TriageTarget *tt = &tr.top_targets[i];
            Rect rr = rect_make(x, y, w, IROW_H - 1);
            bool hov = imouse(ui, rr);
            char caps[96];
            Color rc = tt->risk_score >= 65 ? th->danger : tt->risk_score >= 35 ? th->warn : th->text_disabled;
            intel_format_caps(tt->caps, caps, sizeof caps);
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to decompile this priority function");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            gfx_fill_rounded(g, rect_make(rr.x + 4, rr.y + 6, 5, 5), rc, color_rgba(0,0,0,0), 3);
            snprintf(line, sizeof line, "%3d  %-20s  0x%llx  cx %d  %s",
                     tt->risk_score, tt->name, (unsigned long long)tt->addr,
                     tt->complexity, caps);
            itext(g, rect_make(rr.x + 14, rr.y, rr.w - 18, rr.h), line, hov ? th->text_primary : th->text_secondary, 0, 1);
            if (hov && ui->input.pressed) {
                scalpel_goto_va(sc, tt->addr);
                sc->intel_subtab = 0;
            }
            y += IROW_H;
        }
        y += 8;
        gfx_fill_rect(g, rect_make(x, y, w, 1), th->border); y += 8;
        binary_off_to_va(&sc->bin, sc->cursor, &cva);
        ncge = intel_call_graph(&ic, cva, 2, true, cge, 32);
        snprintf(line, sizeof line, "CALL GRAPH NEIGHBORHOOD (%d edges around 0x%llx)",
                 ncge, (unsigned long long)cva);
        itext(g, rect_make(x, y, w, 16), line, th->text_muted, 0, 1);
        y += 20;
        for (i = 0; i < ncge && y + IROW_H < right.y + right.h - 8; i++) {
            char n1[64], n2[64];
            Rect rr = rect_make(x, y, w, IROW_H - 1);
            bool hov = imouse(ui, rr);
            intel_resolve_name(&ic, cge[i].from_va, n1, sizeof n1);
            intel_resolve_name(&ic, cge[i].to_va, n2, sizeof n2);
            if (hov) {
                ui->hot = 1; ui_set_cursor(ui, UI_CUR_HAND);
                ui_tooltip(ui, "Click to follow call graph edge");
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 4);
            }
            snprintf(line, sizeof line, "%s  %s  -->  %s",
                     cge[i].depth < 0 ? "[caller]" : cge[i].depth == 1 ? "[call]  " : "[hop 2] ", n1, n2);
            itext(g, rect_make(rr.x + 4, rr.y, rr.w - 8, rr.h), line,
                  hov ? th->accent : (cge[i].depth < 0 ? th->ok : th->text_secondary), 0, 1);
            if (hov && ui->input.pressed) {
                scalpel_goto_va(sc, cge[i].depth < 0 ? cge[i].from_va : cge[i].to_va);
            }
            y += IROW_H;
        }
        if (ncge == 0)
            itext(g, rect_make(x + 4, y, w, 16), "No direct call edges found for current function.", th->text_muted, 0, 1);
    }
}

void scalpel_draw_intel(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    Rect body;
    int fi_idx;

    gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);
    if (!sc->loaded || !sc->bin.data) {
        itext(g, rect_make(area.x + 20, area.y + 20, area.w - 40, 18),
              "No binary loaded - open one in Workspace (key 1).", th->text_muted, 0, 1);
        return;
    }

    itext(g, rect_make(area.x + 14, area.y + 8, 280, 20), "Intelligence & Pseudocode", th->text_primary, 0, 2);
    fi_idx = current_func_index(sc);

    /* Top action bar */
    ui_set_area(ui, rect_make(area.x + 14, area.y + 36, area.w - 28, 30));
    ui_push_id(ui, "intel-bar");
    if ((sc->intel_subtab == 0 ? ui_button_primary : ui_button_ghost)(ui, "Pseudocode & Profile")) sc->intel_subtab = 0;
    if (ui->hot == ui_get_id(ui, "Pseudocode & Profile")) ui_tooltip(ui, "Structured C pseudocode, callers, callees, and strings");
    if ((sc->intel_subtab == 1 ? ui_button_primary : ui_button_ghost)(ui, "Triage & Call Graph")) sc->intel_subtab = 1;
    if (ui->hot == ui_get_id(ui, "Triage & Call Graph")) ui_tooltip(ui, "Binary security posture, risk scoring, and N-hop call graph");
    if (ui_button_ghost(ui, "Prev func") && sc->nfuncs > 0) {
        int nf = fi_idx > 0 ? fi_idx - 1 : sc->nfuncs - 1;
        scalpel_goto_off(sc, sc->funcs[nf].off, true);
    }
    if (ui->hot == ui_get_id(ui, "Prev func")) ui_tooltip(ui, "Previous function ([)");
    if (ui_button_ghost(ui, "Next func") && sc->nfuncs > 0) {
        int nf = (fi_idx + 1) % sc->nfuncs;
        scalpel_goto_off(sc, sc->funcs[nf].off, true);
    }
    if (ui->hot == ui_get_id(ui, "Next func")) ui_tooltip(ui, "Next function (])");
    if (ui_button_ghost(ui, "Copy C") && sc->intel_pseudo && sc->intel_pseudo[0]) {
        SDL_SetClipboardText(sc->intel_pseudo);
        scalpel_set_status(sc, "copied pseudocode (%zu bytes) to clipboard", strlen(sc->intel_pseudo));
    }
    if (ui->hot == ui_get_id(ui, "Copy C")) ui_tooltip(ui, "Copy structured C pseudocode to clipboard");
    if (ui_button_ghost(ui, "Publish Finding") && fi_idx >= 0) {
        const BinFunction *fn = &sc->funcs[fi_idx];
        char ttl[96];
        snprintf(ttl, sizeof ttl, "Review function %s", fn->name);
        collab_finding_add(&sc->collab, fn->addr, fn->size, "logic", 2, 75,
                           ttl, "Flagged from Intel/Pseudocode view for multi-agent analysis.", "human");
        if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
        scalpel_set_status(sc, "published finding for %s to Agents board", fn->name);
    }
    if (ui->hot == ui_get_id(ui, "Publish Finding")) ui_tooltip(ui, "Post this function as a finding on the Agents & Chronicle board");
    if (ui_button_ghost(ui, "Graph")) app->page = PAGE_GRAPH;
    if (ui->hot == ui_get_id(ui, "Graph")) ui_tooltip(ui, "Open Control-Flow Graph (2)");
    if (ui_button_ghost(ui, "Workspace")) app->page = PAGE_WORKSPACE;
    if (ui->hot == ui_get_id(ui, "Workspace")) ui_tooltip(ui, "Return to Disassembly & Hex (1)");
    ui_pop_id(ui);

    body = rect_make(area.x + 10, area.y + 74, area.w - 20, area.h - 84);
    if (sc->intel_subtab == 0) draw_intel_func_view(app, body);
    else draw_intel_triage_view(app, body);
}
