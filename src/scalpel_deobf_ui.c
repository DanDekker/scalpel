/* scalpel_deobf_ui.c - Deobfuscation page: grouped findings list +
   detail pane (decoded text, recovered flow order, hash resolution).
   Actions: run pass, goto finding, apply XOR decode as a patch. */
#include "scalpel_ui.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROW_H2 20
static int sb_drag = 0;
static float sb_grab = 0.0f;

static void dtext(Gfx *g, Rect r, const char *s, Color c, int align, int scale) {
    /* truncate, then true optical centering via gfx_text_rect
       (note: dtext takes align before scale, gfx_text_rect the reverse) */
    char buf[384];
    size_t n = strlen(s);
    if (n >= sizeof buf) n = sizeof buf - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    while (n > 0 && gfx_text_width(buf, scale) > (int)r.w) buf[--n] = '\0';
    gfx_text_rect(g, r, buf, c, scale, align);
}
static bool min_rect(Ui *ui, Rect r) {
    return rect_contains(r, (float)ui->input.mx, (float)ui->input.my);
}
static const char *str_tag(int kind) {
    return kind == DEOBF_STR_STUB ? "XOR"
         : kind == DEOBF_STR_STACK ? "STK"
         : kind == DEOBF_STR_XOR_MULTI ? "MXR"
         : kind == DEOBF_STR_ADD ? "ADD" : "RUN";
}
static const char *hash_algo_name(int a) {
    return a == HASH_ROR13 ? "ROR13" : a == HASH_CRC32 ? "CRC32" : a == HASH_DJB2 ? "DJB2" : "FNV1A";
}
static int annot_count_kind(const ScalpelState *sc, int akind) {
    int i, n = 0;
    for (i = 0; i < sc->deobf.nannots; i++)
        if (sc->deobf.annots[i].kind == akind) n++;
    return n;
}
static const DeobfAnnot *annot_by_kind_idx(const ScalpelState *sc, int akind, int idx) {
    int i, seen = 0;
    for (i = 0; i < sc->deobf.nannots; i++) {
        if (sc->deobf.annots[i].kind != akind) continue;
        if (seen == idx) return &sc->deobf.annots[i];
        seen++;
    }
    return NULL;
}
/* groups: 0 strings, 1 flattened, 2 hashes, 3 junk, 4 opaque, 5 antidebug, 6 subst */
static int group_count(const ScalpelState *sc, int g) {
    switch (g) {
    case 0: return sc->deobf.nstrs;
    case 1: return sc->deobf.nflats;
    case 2: return sc->deobf.nhashes;
    case 3: return annot_count_kind(sc, ANN_JUNK);
    case 4: return annot_count_kind(sc, ANN_OPAQUE);
    case 5: return annot_count_kind(sc, ANN_ANTIDEBUG);
    default: return annot_count_kind(sc, ANN_SUBST);
    }
}
static const char *group_name(int g) {
    switch (g) {
    case 0: return "Decoded strings";
    case 1: return "Flattened functions";
    case 2: return "API hashes";
    case 3: return "Junk instructions";
    case 4: return "Opaque predicates";
    case 5: return "Anti-debug / VM";
    default: return "Substitution hints";
    }
}
static int total_rows(const ScalpelState *sc) {
    int g, t = 0;
    for (g = 0; g < 7; g++) {
        int c = group_count(sc, g);
        if (c > 0) t += 1 + c;
    }
    return t;
}
static void select_and_goto(App *app, int kind, int idx) {
    ScalpelState *sc = &app->sc;
    sc->deobf_sel_kind = kind;
    sc->deobf_sel_idx = idx;
    if (kind == 0 && idx >= 0 && idx < sc->deobf.nstrs) {
        const DecodedString *s = &sc->deobf.strs[idx];
        scalpel_goto_off(sc, s->off, true);
        sc->sel_start = s->off;
        sc->sel_end = s->off + (size_t)s->len;
        if (sc->sel_start > sc->bin.len) sc->sel_start = sc->bin.len;
        if (sc->sel_end > sc->bin.len) sc->sel_end = sc->bin.len;
        sc->sel_anchor = sc->sel_start;
    } else if (kind == 1 && idx >= 0 && idx < sc->deobf.nflats) {
        scalpel_goto_off(sc, sc->deobf.flats[idx].func_off, true);
    } else if (kind == 2 && idx >= 0 && idx < sc->deobf.nhashes) {
        scalpel_goto_off(sc, sc->deobf.hashes[idx].off, true);
    } else if (kind >= 3) {
        const DeobfAnnot *a = annot_by_kind_idx(sc, kind - 3, idx);
        if (a) scalpel_goto_off(sc, a->off, true);
    }
}

static float list_row_text(const ScalpelState *sc, int g, int idx, char *buf, size_t cap) {
    if (g == 0 && idx < sc->deobf.nstrs) {
        const DecodedString *s = &sc->deobf.strs[idx];
        snprintf(buf, cap, "[%s] \"%s\"", str_tag(s->kind), s->text);
    } else if (g == 1 && idx < sc->deobf.nflats) {
        const FlattenInfo *f = &sc->deobf.flats[idx];
        const BinSymbol *sym = binary_symbol_at(&sc->bin, f->func_addr);
        if (sym && sym->defined && sym->addr == f->func_addr && sym->name[0])
            snprintf(buf, cap, "%s -> %d blocks (%d dead)", sym->name, f->norder, f->ndead);
        else
            snprintf(buf, cap, "sub_%llx -> %d blocks (%d dead)",
                     (unsigned long long)f->func_addr, f->norder, f->ndead);
    } else if (g == 2 && idx < sc->deobf.nhashes) {
        const ApiHash *h = &sc->deobf.hashes[idx];
        if (h->resolved[0])
            snprintf(buf, cap, "%s %s", hash_algo_name(h->algo), h->resolved);
        else
            snprintf(buf, cap, "%s 0x%08x ?", hash_algo_name(h->algo), h->hash);
    } else {
        const DeobfAnnot *a = annot_by_kind_idx(sc, g - 3, idx);
        if (a) {
            char va[24];
            snprintf(va, sizeof va, "%llx", (unsigned long long)a->va);
            snprintf(buf, cap, "%s  %s", va, a->note);
        } else buf[0] = '\0';
    }
    return 0.0f;
}

/* Detail pane. order_clicks records up to 256 clickable recovered-order rows. */
typedef struct { Rect r; uint64_t va; } ClickRow;
static void draw_detail(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    float y = area.y + 14;
    ClickRow clicks[256];
    int nclick = 0, i;
    char line[384];

    gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);
    dtext(g, rect_make(area.x + 14, y, area.w - 28, 18), "Detail", th->text_primary, 0, 1);
    y += 26;
    if (sc->deobf_sel_kind < 0) {
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 16),
              "Select a finding on the left to inspect it.",
              th->text_muted, 0, 1);
        dtext(g, rect_make(area.x + 14, y + 18, area.w - 28, 16),
              "Strings can be patched back to plaintext (Ctrl+S saves).",
              th->text_muted, 0, 1);
        return;
    }
    if (sc->deobf_sel_kind == 0 && sc->deobf_sel_idx >= 0 && sc->deobf_sel_idx < sc->deobf.nstrs) {
        const DecodedString *s = &sc->deobf.strs[sc->deobf_sel_idx];
        const char *kname = s->kind == DEOBF_STR_STUB ? "XOR decoder stub"
                          : s->kind == DEOBF_STR_STACK ? "stack string"
                          : s->kind == DEOBF_STR_XOR_MULTI ? "multi-byte XOR run"
                          : s->kind == DEOBF_STR_ADD ? "ADD/SUB shifted string"
                          : "single-byte XOR run";
        snprintf(line, sizeof line, "%s", kname);
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 18), line, th->text_primary, 0, 2);
        y += 30;
        snprintf(line, sizeof line, "offset 0x%08zx   VA 0x%llx   length %d   key 0x%02x",
                 s->off, (unsigned long long)s->va, s->len, s->key);
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), line, th->text_secondary, 0, 1);
        y += 20;
        snprintf(line, sizeof line, "\"%s\"", s->text);
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 26), line, th->text_primary, 0, 2);
        y += 34;
        /* encoded preview */
        {
            char hex[160];
            int k, m = s->len < 48 ? s->len : 48;
            if (m < 0) m = 0;
            if (s->off >= sc->bin.len) m = 0;
            else if ((size_t)m > sc->bin.len - s->off) m = (int)(sc->bin.len - s->off);
            hex[0] = '\0';
            for (k = 0; k < m; k++) {
                char t[4];
                snprintf(t, sizeof t, "%02x", sc->bin.data[s->off + (size_t)k]);
                snprintf(hex + strlen(hex), sizeof hex - strlen(hex), "%s", t);
                if (k + 1 < m) snprintf(hex + strlen(hex), sizeof hex - strlen(hex), " ");
            }
            snprintf(line, sizeof line, "encoded: %s%s", hex, s->len > m ? " ..." : "");
            dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), line, th->text_muted, 0, 1);
            y += 22;
        }
        if (s->kind != DEOBF_STR_STACK) {
            float saved_ax = ui->area_x, saved_aw = ui->area_w;
            ui_set_area(ui, rect_make(area.x + 14, y, 280, 32));
            ui_push_id(ui, "deobf-apply");
            if (ui_button_primary(ui, "Apply XOR patch (plaintext)")) {
                size_t plen = s->len > 0 ? (size_t)s->len : 0;
                uint8_t *plain;
                if (s->off >= sc->bin.len) plen = 0;
                else if (plen > sc->bin.len - s->off) plen = sc->bin.len - s->off;
                plain = (uint8_t *)malloc(plen > 0 ? plen : 1);
                if (!plain) {
                    scalpel_set_status(sc, "out of memory");
                } else {
                    size_t k2;
                    int patched;
                    for (k2 = 0; k2 < plen; k2++)
                        plain[k2] = (uint8_t)(sc->bin.data[s->off + k2] ^ s->key);
                    patched = scalpel_patch_bytes(sc, s->off, plain, plen);
                    free(plain);
                    scalpel_set_status(sc, "decoded %d byte(s) to plaintext - Ctrl+S to save file", patched);
                    scalpel_consolef(sc, "applied XOR decode at 0x%zx (%d bytes, key 0x%02x) - Ctrl+S saves",
                                     s->off, patched, s->key);
                    scalpel_run_deobf(sc);
                    sc->deobf_sel_kind = -1;
                }
            }
            ui_pop_id(ui);
            ui->area_x = saved_ax; ui->area_w = saved_aw;
        } else {
            dtext(g, rect_make(area.x + 14, y, area.w - 28, 15),
                  "Stack string: bytes exist only as immediates - nothing to patch in the file.",
                  th->text_muted, 0, 1);
        }
        return;
    }
    if (sc->deobf_sel_kind == 1 && sc->deobf_sel_idx >= 0 && sc->deobf_sel_idx < sc->deobf.nflats) {
        const FlattenInfo *f = &sc->deobf.flats[sc->deobf_sel_idx];
        const BinSymbol *sym = binary_symbol_at(&sc->bin, f->func_addr);
        snprintf(line, sizeof line, "Flattened: %s",
                 (sym && sym->defined && sym->addr == f->func_addr && sym->name[0]) ? sym->name : "function");
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 22), line, th->text_primary, 0, 2);
        y += 28;
        snprintf(line, sizeof line, "func 0x%llx   dispatcher 0x%llx   %d blocks -> %d recovered, %d dead (bogus)",
                 (unsigned long long)f->func_addr, (unsigned long long)f->dispatcher_va,
                 f->nblocks, f->norder, f->ndead);
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), line, th->text_secondary, 0, 1);
        y += 24;
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), "Recovered execution order (click a block to go):", th->text_muted, 0, 1);
        y += 20;
        for (i = 0; i < f->norder && i < 256; i++) {
            Rect rr = rect_make(area.x + 14, y, area.w - 28, ROW_H2 - 2);
            if (min_rect(ui, rr)) {
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 5);
                ui->hot = 1;
            }
            snprintf(line, sizeof line, "%3d.  [state %d]  0x%llx", i + 1, f->order_state[i],
                     (unsigned long long)f->order[i]);
            dtext(g, rect_make(rr.x + 6, rr.y, rr.w - 12, rr.h), line, th->text_secondary, 0, 1);
            clicks[nclick].r = rr;
            clicks[nclick].va = f->order[i];
            nclick++;
            y += ROW_H2;
            if (y > area.y + area.h - 30) break;
        }
        if (f->ndead > 0) {
            y += 4;
            dtext(g, rect_make(area.x + 14, y, area.w - 28, 15),
                  "Dead (bogus) blocks never reached in recovered order:", th->text_muted, 0, 1);
            y += 18;
            for (i = 0; i < f->ndead && i < 24 && y < area.y + area.h - 22; i++) {
                snprintf(line, sizeof line, "dead  0x%llx", (unsigned long long)f->dead[i]);
                Rect rr = rect_make(area.x + 14, y, area.w - 28, ROW_H2 - 2);
                if (min_rect(ui, rr)) {
                    gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 5);
                    ui->hot = 1;
                }
                dtext(g, rect_make(rr.x + 6, rr.y, rr.w - 12, rr.h), line, th->text_muted, 0, 1);
                if (nclick < 256) {
                    clicks[nclick].r = rr;
                    clicks[nclick].va = f->dead[i];
                    nclick++;
                }
                y += ROW_H2;
            }
        }
        if (ui->input.pressed) {
            for (i = 0; i < nclick; i++)
                if (min_rect(ui, clicks[i].r) && scalpel_goto_va(sc, clicks[i].va)) break;
        }
        return;
    }
    if (sc->deobf_sel_kind == 2 && sc->deobf_sel_idx >= 0 && sc->deobf_sel_idx < sc->deobf.nhashes) {
        const ApiHash *h = &sc->deobf.hashes[sc->deobf_sel_idx];
        snprintf(line, sizeof line, "API hash (%s)", hash_algo_name(h->algo));
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 20), line, th->text_primary, 0, 2);
        y += 28;
        snprintf(line, sizeof line, "value 0x%08x   at offset 0x%zx", h->hash, h->off);
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), line, th->text_secondary, 0, 1);
        y += 22;
        snprintf(line, sizeof line, "resolved: %s", h->resolved[0] ? h->resolved : "(no dictionary match)");
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 20), line,
              h->resolved[0] ? th->ok : th->text_muted, 0, 2);
        return;
    }
    if (sc->deobf_sel_kind >= 3) {
        const DeobfAnnot *a = annot_by_kind_idx(sc, sc->deobf_sel_kind - 3, sc->deobf_sel_idx);
        const char *kn = sc->deobf_sel_kind == 3 ? "Junk instruction"
                       : sc->deobf_sel_kind == 4 ? "Opaque predicate"
                       : sc->deobf_sel_kind == 5 ? "Anti-debug / VM" : "Substitution hint";
        Insn ins;
        dtext(g, rect_make(area.x + 14, y, area.w - 28, 20), kn, th->text_primary, 0, 2);
        y += 28;
        if (a) {
            snprintf(line, sizeof line, "offset 0x%08zx   VA 0x%llx", a->off, (unsigned long long)a->va);
            dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), line, th->text_secondary, 0, 1);
            y += 20;
            dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), a->note, th->text_primary, 0, 1);
            y += 20;
            if (disasm_at_off(&sc->bin, a->off, &ins) >= 1) {
                snprintf(line, sizeof line, "insn: %s", ins.text);
                dtext(g, rect_make(area.x + 14, y, area.w - 28, 15), line, th->text_muted, 0, 1);
            }
        }
        return;
    }
    dtext(g, rect_make(area.x + 14, y, area.w - 28, 15),
          "Selection is stale - re-run the pass.", th->text_muted, 0, 1);
}

void scalpel_draw_deobf(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    Rect list, detail;
    float list_w = 360.0f;
    char hdr[256];
    int resolved = 0, i, visible, total, row, gg;

    if (!ui->input.down) sb_drag = 0;
    gfx_fill_rounded(g, area, th->bg_panel, th->border, th->radius_sm);
    if (!sc->loaded || !sc->bin.data) {
        dtext(g, rect_make(area.x + 20, area.y + 20, area.w - 40, 18),
              "No binary loaded - open one in the Workspace (key 1).", th->text_muted, 0, 1);
        return;
    }
    for (i = 0; i < sc->deobf.nhashes; i++)
        if (sc->deobf.hashes[i].resolved[0]) resolved++;
    snprintf(hdr, sizeof hdr, "%s - strings %d, flattened %d, hashes %d (%d resolved), junk %d",
             sc->deobf_ran ? "findings" : "not run yet",
             sc->deobf.nstrs, sc->deobf.nflats, sc->deobf.nhashes, resolved,
             annot_count_kind(sc, ANN_JUNK));
    dtext(g, rect_make(area.x + 14, area.y + 8, 380, 20), "Deobfuscation", th->text_primary, 0, 2);
    /* right-aligned button row: fixed areas overflow with wider faces */
    {
        const char *dim_label = sc->dim_junk ? "Junk dim: ON" : "Junk dim: OFF";
        float bw = (float)(gfx_text_width("Run deobfuscation", ui->th->font_scale) +
                           gfx_text_width(dim_label, ui->th->font_scale) +
                           gfx_text_width("Publish Finding", ui->th->font_scale) +
                           gfx_text_width("Workspace", ui->th->font_scale) +
                           gfx_text_width("Graph", ui->th->font_scale)) +
                   5.0f * (float)(ui->th->pad_md * 2) + 4.0f * (float)ui->th->pad_sm;
        float sub_w = area.w - bw - 38.0f; /* subtitle ends before the buttons start */
        if (sub_w < 80.0f) sub_w = 80.0f;
        dtext(g, rect_make(area.x + 14, area.y + 32, sub_w, 15), hdr, th->text_muted, 0, 1);
        ui_set_area(ui, rect_make(area.x + area.w - 10 - bw, area.y + 10, bw, 28));
    }
    ui_push_id(ui, "deobf-bar");
    if (ui_button_primary(ui, "Run deobfuscation")) {
        scalpel_run_deobf(sc);
        scalpel_set_status(sc, "deobfuscation pass complete");
        sc->deobf_scroll = 0;
        sc->deobf_sel_kind = -1;
    }
    if (ui->hot == ui_get_id(ui, "Run deobfuscation")) ui_tooltip(ui, "Scan binary for XOR/stack strings, CFF, API hashes, junk, and anti-debug");
    {
        const char *dl = sc->dim_junk ? "Junk dim: ON" : "Junk dim: OFF";
        if (ui_button(ui, dl)) sc->dim_junk = !sc->dim_junk;
        if (ui->hot == ui_get_id(ui, dl)) ui_tooltip(ui, "Visually dim detected junk/dead instructions in disassembly");
    }
    if (ui_button(ui, "Publish Finding")) {
        uint64_t fva = 0;
        char ftitle[96], fdet[256];
        binary_off_to_va(&sc->bin, sc->cursor, &fva);
        snprintf(ftitle, sizeof ftitle, "Deobf finding @ 0x%llx", (unsigned long long)fva);
        snprintf(fdet, sizeof fdet, "Published from Deobf page (kind %d, idx %d).", sc->deobf_sel_kind, sc->deobf_sel_idx);
        if (sc->deobf_sel_kind == 0 && sc->deobf_sel_idx >= 0 && sc->deobf_sel_idx < sc->deobf.nstrs) {
            snprintf(ftitle, sizeof ftitle, "Decoded string: \"%s\"", sc->deobf.strs[sc->deobf_sel_idx].text);
            fva = sc->deobf.strs[sc->deobf_sel_idx].va;
        } else if (sc->deobf_sel_kind == 1 && sc->deobf_sel_idx >= 0 && sc->deobf_sel_idx < sc->deobf.nflats) {
            snprintf(ftitle, sizeof ftitle, "Control-flow flattening @ 0x%llx",
                     (unsigned long long)sc->deobf.flats[sc->deobf_sel_idx].func_addr);
            fva = sc->deobf.flats[sc->deobf_sel_idx].func_addr;
        } else if (sc->deobf_sel_kind == 2 && sc->deobf_sel_idx >= 0 && sc->deobf_sel_idx < sc->deobf.nhashes) {
            snprintf(ftitle, sizeof ftitle, "API hash 0x%08x -> %s",
                     sc->deobf.hashes[sc->deobf_sel_idx].hash,
                     sc->deobf.hashes[sc->deobf_sel_idx].resolved[0] ? sc->deobf.hashes[sc->deobf_sel_idx].resolved : "unresolved");
        }
        collab_finding_add(&sc->collab, fva, 0, "obfuscation", 2, 85, ftitle, fdet, "human");
        if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
        scalpel_set_status(sc, "published finding to Agents board");
    }
    if (ui->hot == ui_get_id(ui, "Publish Finding")) ui_tooltip(ui, "Share selected deobfuscation finding on Agents & Chronicle board");
    if (ui_button_ghost(ui, "Workspace"))
        app->page = PAGE_WORKSPACE;
    if (ui->hot == ui_get_id(ui, "Workspace")) ui_tooltip(ui, "Jump to finding in Disassembly & Hex (1)");
    if (ui_button_ghost(ui, "Graph"))
        app->page = PAGE_GRAPH;
    if (ui->hot == ui_get_id(ui, "Graph")) ui_tooltip(ui, "View Control-Flow Graph (2)");
    ui_pop_id(ui);

    list = rect_make(area.x + 10, area.y + 56, list_w, area.h - 66);
    detail = rect_make(area.x + list_w + 20, area.y + 56, area.w - list_w - 30, area.h - 66);
    gfx_fill_rect(g, rect_make(list.x + list.w + 4, list.y, 1, list.h), th->border);

    if (!sc->deobf_ran) {
        dtext(g, rect_make(list.x + 8, list.y + 8, list.w - 16, 16),
              "No results yet. Press Run deobfuscation (auto-runs on open for files <= 32MB).",
              th->text_muted, 0, 1);
        draw_detail(app, detail);
        return;
    }
    total = total_rows(sc);
    visible = (int)(list.h / ROW_H2);
    if (visible < 1) visible = 1;
    if (sc->deobf_scroll < 0) sc->deobf_scroll = 0;
    if (sc->deobf_scroll > total - visible) sc->deobf_scroll = total - visible;
    if (sc->deobf_scroll < 0) sc->deobf_scroll = 0;
    if (min_rect(ui, list) && ui->input.wheel != 0) {
        sc->deobf_scroll -= ui->input.wheel * 3;
        if (sc->deobf_scroll < 0) sc->deobf_scroll = 0;
        if (sc->deobf_scroll > total - visible) sc->deobf_scroll = total - visible;
        if (sc->deobf_scroll < 0) sc->deobf_scroll = 0;
    }
    row = 0;
    for (gg = 0; gg < 7; gg++) {
        int c = group_count(sc, gg), idx;
        char gh[160];
        if (c <= 0) continue;
        /* group header row */
        if (row >= sc->deobf_scroll && row < sc->deobf_scroll + visible) {
            Rect rr = rect_make(list.x + 2, list.y + (row - sc->deobf_scroll) * ROW_H2, list.w - 14, ROW_H2 - 2);
            snprintf(gh, sizeof gh, "%s (%d)", group_name(gg), c);
            gfx_fill_rect(g, rect_make(rr.x, rr.y + rr.h - 1, rr.w, 1), th->border);
            dtext(g, rect_make(rr.x + 6, rr.y, rr.w - 12, rr.h), gh, th->text_secondary, 0, 1);
        }
        row++;
        for (idx = 0; idx < c; idx++, row++) {
            Rect rr;
            char txt[256];
            bool sel;
            if (row < sc->deobf_scroll || row >= sc->deobf_scroll + visible) continue;
            rr = rect_make(list.x + 2, list.y + (row - sc->deobf_scroll) * ROW_H2, list.w - 14, ROW_H2 - 2);
            sel = (sc->deobf_sel_kind == gg && sc->deobf_sel_idx == idx);
            if (sel) gfx_fill_rounded(g, rr, th->selection, color_rgba(0,0,0,0), 5);
            else if (min_rect(ui, rr)) {
                gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0,0,0,0), 5);
                ui->hot = 1;
                ui_set_cursor(ui, UI_CUR_HAND);
            }
            list_row_text(sc, gg, idx, txt, sizeof txt);
            {
                /* row color = finding kind: green recovered/resolved,
                   amber junk/opaque, red anti-debug, blue flattened */
                Color rc = th->text_secondary;
                if (gg == 0) rc = th->ok;
                else if (gg == 1) rc = th->accent;
                else if (gg == 2) rc = sc->deobf.hashes[idx].resolved[0] ? th->ok : th->text_muted;
                else if (gg == 3 || gg == 4) rc = th->warn;
                else if (gg == 5) rc = th->danger;
                dtext(g, rect_make(rr.x + 8, rr.y, rr.w - 14, rr.h), txt,
                      sel ? th->text_primary : rc, 0, 1);
            }
            if (ui->input.pressed && min_rect(ui, rr)) select_and_goto(app, gg, idx);
        }
    }
    if (total == 0)
        dtext(g, rect_make(list.x + 8, list.y + 8, list.w - 16, 16),
              "Nothing found. This binary shows no common obfuscation patterns.", th->text_muted, 0, 1);
    /* mini scrollbar */
    if (total > visible) {
        Rect track = rect_make(list.x + list.w - 8, list.y, 6, list.h);
        float thumb_h = track.h * (float)visible / (float)total;
        float thumb_y;
        int max_first = total - visible;
        if (thumb_h < 24) thumb_h = 24;
        thumb_y = track.y + (track.h - thumb_h) * (float)sc->deobf_scroll / (float)(max_first > 0 ? max_first : 1);
        gfx_fill_rounded(g, track, th->bg_raised, color_rgba(0,0,0,0), 3);
        gfx_fill_rounded(g, rect_make(track.x, thumb_y, track.w, thumb_h),
                         sb_drag ? th->text_muted : th->thumb, color_rgba(0,0,0,0), 3);
        if (min_rect(ui, track)) ui->hot = 1;
        if (ui->input.pressed && min_rect(ui, track)) {
            Rect thumb = rect_make(track.x, thumb_y, track.w, thumb_h);
            if (min_rect(ui, thumb)) {
                sb_drag = 1;
                sb_grab = (float)ui->input.my - thumb_y;
            } else {
                float frac = ((float)ui->input.my - track.y) / track.h;
                sc->deobf_scroll = (int)(frac * (float)total - visible / 2.0f);
                if (sc->deobf_scroll < 0) sc->deobf_scroll = 0;
                if (sc->deobf_scroll > max_first) sc->deobf_scroll = max_first;
            }
        }
        if (sb_drag && ui->input.down && max_first > 0) {
            float span = track.h - thumb_h;
            if (span > 0) {
                float f = ((float)ui->input.my - sb_grab - track.y) / span;
                sc->deobf_scroll = (int)(f * (float)max_first + 0.5f);
                if (sc->deobf_scroll < 0) sc->deobf_scroll = 0;
                if (sc->deobf_scroll > max_first) sc->deobf_scroll = max_first;
            }
        }
    }
    draw_detail(app, detail);
}
