/* app_app.c - lifecycle, splash, menu shell, toolbar, pages.
   First-party C99 on SDL3. The RE workspace itself lives in
   scalpel_ui.c; this file owns chrome (menus, toolbar, status bar)
   and routes input to it. */
#include "app_app.h"
#include "app_platform.h"
#include "scalpel_ui.h"
#include "scalpel_emu.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <math.h>

static void menu_do(App *app, const char *item); /* fwd (menus below) */

void app_request_change(App *app, ChangeKind kind, const char *path, Page destination) {
    PendingChange *change = &app->change;
    /* A second drop or close event must never replace a visible request. */
    if (change->kind != CHANGE_NONE) return;
    if (kind == CHANGE_REVERT && !app->sc.npatch) {
        scalpel_set_status(&app->sc, "No patches to revert.");
        return;
    }
    if (kind == CHANGE_OPEN) {
        if (!path || !path[0]) return;
        if (strlen(path) >= sizeof change->path) {
            scalpel_set_status(&app->sc, "open failed: path too long");
            return;
        }
        snprintf(change->path, sizeof change->path, "%s", path);
    }
    change->kind = kind;
    change->destination = destination;
}

/* Discard authorizes a replacement. Only a successful load actually
   drops the old bytes, so a failed Open still leaves the edits intact. */
static void finish_change(App *app, ChangeChoice choice) {
    PendingChange *change = &app->change;
    ScalpelState *sc = &app->sc;
    if (choice == CHOICE_SAVE || choice == CHOICE_PATH) {
        if (change->path_invalid) {
            change->choice = CHOICE_PATH;
            return;
        }
        bool saved = change->need_path ? scalpel_save_new(sc, change->save_path) : scalpel_save(sc);
        if (!saved) {
            change->need_path = change->save_failed = true;
            change->choice = CHOICE_PATH;
            return;
        }
        if (change->need_path) app->open_path_invalid = false;
    }
    if (choice != CHOICE_CANCEL) {
        switch (change->kind) {
        case CHANGE_OPEN:
            if (scalpel_open_path(sc, change->path)) {
                app->open_path_invalid = false;
                app->page = change->destination;
            }
            break;
        case CHANGE_DEMO:
            if (scalpel_load_demo(sc)) {
                app->open_path_invalid = false;
                app->page = change->destination;
            }
            break;
        case CHANGE_REVERT: scalpel_revert_patches(sc); break;
        case CHANGE_QUIT: app->running = false; break;
        case CHANGE_SAVE: break;
        case CHANGE_NONE: break;
        }
    }
    if (change->confirming || change->kind != CHANGE_SAVE) {
        app->ui.active = 0;
        app->ui.focused = choice == CHOICE_CANCEL ? change->return_focus : 0;
    }
    *change = (PendingChange){0};
}

static void confirm_key(App *app, SDL_Scancode key, SDL_Keymod mods) {
    PendingChange *change = &app->change;
    int count = change->kind == CHANGE_REVERT ? 2 : change->need_path ? 4 : 3;
    if (key == SDL_SCANCODE_ESCAPE) {
        change->choice = CHOICE_CANCEL;
        change->activate = true;
    } else if (change->activate) {
        return;
    } else if (key == SDL_SCANCODE_RETURN || key == SDL_SCANCODE_KP_ENTER) {
        change->activate = true;
    } else if (key == SDL_SCANCODE_S && (mods & (SDL_KMOD_CTRL | SDL_KMOD_GUI)) &&
               change->kind != CHANGE_REVERT) {
        if (change->choice != CHOICE_PATH) change->choice = CHOICE_SAVE;
        change->activate = true;
    } else if (key == SDL_SCANCODE_TAB || key == SDL_SCANCODE_LEFT || key == SDL_SCANCODE_RIGHT) {
        bool prev = key == SDL_SCANCODE_LEFT || (key == SDL_SCANCODE_TAB && (mods & SDL_KMOD_SHIFT));
        do {
            change->choice = (ChangeChoice)((change->choice + (prev ? count - 1 : 1)) % count);
        } while (change->kind == CHANGE_SAVE && change->choice == CHOICE_DISCARD);
    }
}

/* Toolbar widgets are drawn after the hex pane. A shortcut gives the
   toolbar ownership of the remaining input before its widget is drawn. */
static bool toolbar_taking_focus(const App *app) {
    return app->page == PAGE_WORKSPACE &&
           (app->sc.focus_path || app->sc.focus_goto || app->sc.focus_find);
}

void app_poll_input(App *app, Input *in) {
    SDL_Event ev;
    memset(in, 0, sizeof *in);
    in->keys = SDL_GetKeyboardState(NULL);
    in->mods = SDL_GetModState();
    while (SDL_PollEvent(&ev)) {
        switch (ev.type) {
        case SDL_EVENT_QUIT:
        case SDL_EVENT_WINDOW_CLOSE_REQUESTED:
            app_request_change(app, CHANGE_QUIT, NULL, app->page);
            break;
        case SDL_EVENT_WINDOW_RESIZED:
            if (app->shell_sized) {
                app->win_w = ev.window.data1 < 900 ? 900 : ev.window.data1;
                app->win_h = ev.window.data2 < 560 ? 560 : ev.window.data2;
            } else {
                app->win_w = ev.window.data1; app->win_h = ev.window.data2;
            }
            break;
        case SDL_EVENT_WINDOW_PIXEL_SIZE_CHANGED: {
            int pw = 0, ph = 0;
            SDL_GetWindowSizeInPixels(app->window, &pw, &ph);
            if (pw > 0 && app->win_w > 0) {
                float ns = (float)pw / (float)app->win_w;
                if (ns != app->gfx.pixel_scale) {
                    app->gfx.pixel_scale = ns;
                    gfx_invalidate_glyphs(&app->gfx);
                    LOGI("pixel density changed: %.2fx", (double)ns);
                }
            }
            break;
        }
        case SDL_EVENT_DROP_BEGIN:
            app->drop_hover = true;
            break;
        case SDL_EVENT_DROP_COMPLETE:
            app->drop_hover = false;
            break;
        case SDL_EVENT_DROP_FILE:
            app->drop_hover = false;
            if (ev.drop.data) {
                Page dest = (app->page == PAGE_HOME) ? PAGE_WORKSPACE : app->page;
                app_request_change(app, CHANGE_OPEN, ev.drop.data, dest);
                if (app->screen == SCREEN_SPLASH) app->screen = SCREEN_SHELL;
            }
            break;
        case SDL_EVENT_MOUSE_BUTTON_DOWN:
            if (ev.button.button == SDL_BUTTON_LEFT) in->pressed = true;
            else if (ev.button.button == SDL_BUTTON_RIGHT) in->r_pressed = true;
            break;
        case SDL_EVENT_MOUSE_BUTTON_UP:
            if (ev.button.button == SDL_BUTTON_LEFT) in->released = true;
            else if (ev.button.button == SDL_BUTTON_RIGHT) in->r_released = true;
            break;
        case SDL_EVENT_MOUSE_WHEEL: {
            float wy = ev.wheel.y;
            if (wy > 1000.0f) wy = 1000.0f; else if (wy < -1000.0f) wy = -1000.0f;
            in->wheel += (int)wy; break;
        }
        case SDL_EVENT_TEXT_INPUT: {
            const char *t = ev.text.text; size_t n;
            if (!t) break;
            n = strlen(t);
            if (n >= sizeof in->text - (size_t)in->text_len) {
                in->text_overflow = true;
                break;
            }
            memcpy(in->text + in->text_len, t, n + 1);
            in->text_len += (int)n;
            break;
        }
        case SDL_EVENT_KEY_DOWN:
            if (ev.key.scancode == SDL_SCANCODE_BACKSPACE) in->backspace++;
            if (ev.key.scancode == SDL_SCANCODE_V && !ev.key.repeat &&
                (ev.key.mod & (SDL_KMOD_CTRL | SDL_KMOD_GUI))) in->paste = true;
            if (ev.key.scancode == SDL_SCANCODE_U && !ev.key.repeat &&
                (ev.key.mod & (SDL_KMOD_CTRL | SDL_KMOD_GUI))) in->clear_field = true;
            if (app->change.confirming) {
                if (!ev.key.repeat) confirm_key(app, ev.key.scancode, ev.key.mod);
                break;
            }
            if (app->screen == SCREEN_SHELL && !ev.key.repeat &&
                (ev.key.mod & (SDL_KMOD_CTRL | SDL_KMOD_GUI)) &&
                ev.key.scancode == SDL_SCANCODE_K) {
                app->pal_open = !app->pal_open;
                if (app->pal_open) {
                    app->pal_query[0] = '\0';
                    app->pal_sel = 0;
                    app->pal_focus = true;
                    app->menu_open = -1;
                    app->sc.ctx_open = false;
                } else {
                    app->ui.focused = 0;
                }
                break;
            }
            if (app->pal_open) {
                if (ev.key.scancode == SDL_SCANCODE_ESCAPE) {
                    app->pal_open = false;
                    app->ui.focused = 0;
                    in->text_len = in->backspace = in->enter = 0;
                    in->text[0] = '\0';
                } else if (ev.key.scancode == SDL_SCANCODE_DOWN) {
                    app->pal_sel++;
                } else if (ev.key.scancode == SDL_SCANCODE_UP) {
                    if (app->pal_sel > 0) app->pal_sel--;
                } else if (ev.key.scancode == SDL_SCANCODE_RETURN || ev.key.scancode == SDL_SCANCODE_KP_ENTER) {
                    in->enter = 1;
                }
                break;
            }
            if (ev.key.scancode == SDL_SCANCODE_RETURN || ev.key.scancode == SDL_SCANCODE_KP_ENTER) in->enter = 1;
            if (ev.key.scancode == SDL_SCANCODE_TAB) in->tab = 1;
            if (ev.key.scancode == SDL_SCANCODE_ESCAPE && app->screen == SCREEN_SHELL) {
                if (ev.key.repeat) break;
                if (app->sc.ctx_open) app->sc.ctx_open = false;
                else if (app->sc.show_rename_bar || app->sc.show_comment_bar) {
                    app->sc.show_rename_bar = app->sc.show_comment_bar = false;
                    app->ui.focused = 0;
                }
                else if (app->menu_open >= 0) app->menu_open = -1;
                else if (app->ui.focused || toolbar_taking_focus(app)) {
                    /* Text queued for the dismissed field stays out of the editor. */
                    in->text_len = in->backspace = in->enter = 0;
                    in->text[0] = '\0';
                    in->paste = in->text_overflow = false;
                    app->ui.focused = 0;
                    app->sc.focus_path = app->sc.focus_goto = app->sc.focus_find = false;
                }
                else app_request_change(app, CHANGE_QUIT, NULL, app->page);
                break;
            }
            if ((ev.key.mod & (SDL_KMOD_CTRL | SDL_KMOD_GUI)) && ev.key.scancode == SDL_SCANCODE_Q) {
                if (!ev.key.repeat) menu_do(app, "Quit");
                break;
            }
            if (app->screen == SCREEN_SHELL && (ev.key.mod & (SDL_KMOD_CTRL | SDL_KMOD_GUI)) &&
                ev.key.scancode == SDL_SCANCODE_S) {
                if (!ev.key.repeat) menu_do(app, "Save Patches");
                break;
            }
            if (toolbar_taking_focus(app)) break;
            if (app->screen == SCREEN_SHELL && app->ui.focused == 0) {
                /* patch mode with hex focus owns hex-digit keys (0-9/A-F):
                   they type nibbles, they must not flip pages */
                int sk = (int)ev.key.scancode;
                bool patch_hex = (app->page == PAGE_WORKSPACE && app->sc.patch_mode &&
                                  app->sc.focus == FOCUS_HEX);
                /* SDL scancodes run 1..9,0 ascending on both the top row and
                   the keypad; the pad also emits text nibbles, so it must not flip pages */
                bool hex_digit = (sk >= (int)SDL_SCANCODE_1 && sk <= (int)SDL_SCANCODE_0) ||
                                 (sk >= (int)SDL_SCANCODE_KP_1 && sk <= (int)SDL_SCANCODE_KP_0) ||
                                 (sk >= (int)SDL_SCANCODE_A && sk <= (int)SDL_SCANCODE_F);
                if (!(patch_hex && hex_digit)) {
                    if (ev.key.scancode == SDL_SCANCODE_0) app->page = PAGE_HOME;
                    if (ev.key.scancode == SDL_SCANCODE_1) app->page = PAGE_WORKSPACE;
                    if (ev.key.scancode == SDL_SCANCODE_2) app->page = PAGE_GRAPH;
                    if (ev.key.scancode == SDL_SCANCODE_3) app->page = PAGE_DEOBF;
                    if (ev.key.scancode == SDL_SCANCODE_4) app->page = PAGE_INTEL;
                    if (ev.key.scancode == SDL_SCANCODE_5) app->page = PAGE_AGENTS;
                    if (ev.key.scancode == SDL_SCANCODE_6) app->page = PAGE_HELP;
                    if (ev.key.scancode == SDL_SCANCODE_7) app->page = PAGE_PALETTE;
                    if (ev.key.scancode == SDL_SCANCODE_8) app->page = PAGE_SETTINGS;
                }
                /* menu shortcuts shown in the dropdowns (Ctrl or Cmd) */
                if (ev.key.mod & (SDL_KMOD_CTRL | SDL_KMOD_GUI)) {
                    if (ev.key.scancode == SDL_SCANCODE_O) menu_do(app, "Open...");
                    else if (ev.key.scancode == SDL_SCANCODE_COMMA) menu_do(app, "Preferences");
                }
            }
            if (app->screen == SCREEN_SHELL &&
                (app->page == PAGE_WORKSPACE || app->page == PAGE_GRAPH || app->page == PAGE_DEOBF ||
                 app->page == PAGE_INTEL || app->page == PAGE_AGENTS)) {
                scalpel_on_key(app, (int)ev.key.scancode, (int)ev.key.mod, ev.key.repeat != 0);
            }
            break;
        default: break;
        }
    }
    {
        float mx = 0, my = 0;
        Uint32 mask = SDL_GetMouseState(&mx, &my);
        in->mx = (int)mx; in->my = (int)my;
        /* pressed/released imply down state this frame */
        if (mask & SDL_BUTTON_MASK(SDL_BUTTON_LEFT)) in->down = true;
        if (in->pressed) in->down = true;
        if (in->released) in->down = (mask & SDL_BUTTON_MASK(SDL_BUTTON_LEFT)) != 0;
    }
    if (app->screen == SCREEN_SPLASH && (in->pressed || in->enter)) {
        if (app->splash_t > 0.35) app->screen = SCREEN_SHELL;
    }
}

static float splash_alpha(double t) {
    if (t < 0.35) return (float)(t / 0.35);
    if (t > 1.75) { float a = 1.0f - (float)((t - 1.75) / 0.35); return a < 0 ? 0 : a; }
    return 1.0f;
}

static void draw_splash(App *app) {
    Gfx *g = &app->gfx; Theme *th = &app->theme;
    double t = app->splash_t;
    float a = splash_alpha(t);
    uint8_t al = (uint8_t)(a * 255);
    int cx = app->win_w / 2, cy = app->win_h / 2 - 44;
    Color fg = color_with_alpha(th->text_primary, al);
    gfx_clear(g, th->bg_panel);
    gfx_fill_rounded(g, rect_make(0, 0, (float)app->win_w, (float)app->win_h),
                     color_with_alpha(th->bg_panel, 235), color_with_alpha(th->border_strong, al), 18);
    gfx_fill_rect(g, rect_make(18, 1, (float)app->win_w - 36, 1), color_with_alpha(th->bg_hover, al));
    {
        float grow = clampf((float)(t / 0.35), 0.0f, 1.0f);
        int ms = 34 + (int)(10 * grow + 0.5f);
        gfx_logo_mark(g, cx, cy, ms, fg, th->bg_panel);
    }
    {
        int sc = 2; const char *name = APP_NAME;
        int tw = gfx_text_width(name, sc);
        gfx_text(g, cx - tw / 2, cy + 36, name, fg, sc);
    }
    {
        float p = clampf((float)(t / 1.45), 0.0f, 1.0f);
        const char *phase;
        p = 1.0f - (1.0f - p) * (1.0f - p);
        phase = t < 0.6 ? "INITIALIZING" : t < 1.2 ? "LOADING BINARY" : t < 1.8 ? "PREPARING WORKSPACE" : "READY";
        {
            char pct[16]; snprintf(pct, sizeof pct, "%d%%", (int)(p * 100 + 0.5f));
            int pw = gfx_text_width(pct, 1);
            Rect bar = rect_make((float)(cx - (112 + 8 + pw + 4) / 2), (float)(cy + 66), 112, 6);
            gfx_fill_rounded(g, bar, color_with_alpha(th->track, al), color_rgba(0,0,0,0), 3);
            if (p > 0.02f) {
                float fw = bar.w * p; if (fw < 6) fw = 6;
                gfx_fill_rounded(g, rect_make(bar.x, bar.y, fw, bar.h), color_with_alpha(th->thumb, al), color_rgba(0,0,0,0), 3);
            }
            gfx_text_rect(g, rect_make(bar.x + bar.w + 8, bar.y - 5, (float)pw + 4, 16), pct, color_with_alpha(th->text_secondary, al), 1, 0);
        }
        gfx_text_rect(g, rect_make(0, (float)(cy + 84), (float)app->win_w, 12), phase, color_with_alpha(th->text_muted, al), 1, 1);
    }
    gfx_text_rect(g, rect_make(12, (float)(app->win_h - 22), 80, 12), "v" APP_VERSION, color_with_alpha(th->text_muted, al), 1, 0);
    gfx_text_rect(g, rect_make(0, (float)(app->win_h - 22), (float)app->win_w - 12, 12), "C99", color_with_alpha(th->text_muted, al), 1, 2);
    if (t >= 2.1) app->screen = SCREEN_SHELL;
}

/* Scalpel theme: template ramp with sharper, denser metrics for RE work
   (small radius reads as an instrument; scale-1 text fits more rows). */
static Theme scalpel_theme(bool light) {
    Theme t = light ? theme_light() : theme_default();
    t.radius = 10; t.radius_sm = 8;
    t.control_h = 32;
    t.font_scale = 1; t.title_scale = 2;
    return t;
}
static void apply_color_mode(App *app) {
    Theme m = app->theme;
    Theme t = scalpel_theme(app->light_mode);
    t.radius = m.radius; t.radius_sm = m.radius_sm; t.border_width = m.border_width;
    t.pad_sm = m.pad_sm; t.pad_md = m.pad_md; t.pad_lg = m.pad_lg;
    t.gap = m.gap; t.control_h = m.control_h;
    t.font_scale = m.font_scale; t.title_scale = m.title_scale;
    app->theme = t; app->gfx.theme = t;
    gfx_invalidate_backdrop(&app->gfx);
    if (app->window) platform_titlebar_blend(app->window, ((uint32_t)t.bg_panel.r << 16) | ((uint32_t)t.bg_panel.g << 8) | t.bg_panel.b);
}
static void reset_theme(App *app) {
    app->theme = scalpel_theme(app->light_mode);
    app->gfx.theme = app->theme;
    gfx_invalidate_backdrop(&app->gfx);
    if (app->window) platform_titlebar_blend(app->window, ((uint32_t)app->theme.bg_panel.r << 16) | ((uint32_t)app->theme.bg_panel.g << 8) | app->theme.bg_panel.b);
}

static void hex_of(Color c, char *out, size_t n) {
    snprintf(out, n, "#%02X%02X%02X", c.r, c.g, c.b);
}
static void swatch_row(App *app, Color c, const char *name) {
    Ui *ui = &app->ui; char hex[16]; hex_of(c, hex, sizeof hex);
    Rect r = ui_alloc(ui, 300, 38);
    gfx_fill_rounded(ui->gfx, rect_make(r.x, r.y, 36, 36), c, ui->th->border, ui->th->radius_sm);
    gfx_text_rect(ui->gfx, rect_make(r.x + 48, r.y, 240, 19), name, ui->th->text_primary, 1, 0);
    gfx_text_rect(ui->gfx, rect_make(r.x + 48, r.y + 19, 240, 19), hex, ui->th->text_muted, 1, 0);
}
static void page_palette(App *app) {
    Ui *ui = &app->ui; int i;
    ui_heading(ui, "Palette");
    ui_label(ui, "Monochrome ramp. Edit include/app_theme.h to re-skin.");
    ui_section(ui, "SURFACES");
    swatch_row(app, ui->th->bg_canvas, "bg_canvas"); swatch_row(app, ui->th->bg_panel, "bg_panel");
    ui_newline(ui, 30); swatch_row(app, ui->th->bg_raised, "bg_raised"); swatch_row(app, ui->th->bg_hover, "bg_hover");
    ui_newline(ui, 30); swatch_row(app, ui->th->bg_inverse, "bg_inverse"); swatch_row(app, ui->th->border, "border");
    ui_newline(ui, 38);
    ui_section(ui, "TEXT");
    swatch_row(app, ui->th->text_primary, "text_primary"); swatch_row(app, ui->th->text_secondary, "text_secondary");
    ui_newline(ui, 30); swatch_row(app, ui->th->text_muted, "text_muted"); swatch_row(app, ui->th->fill_primary, "fill_primary");
    ui_newline(ui, 38);
    ui_section(ui, "GRAY RAMP  0 - 10");
    for (i = 0; i <= 10; i++) {
        char nm[8]; snprintf(nm, sizeof nm, "%d", i * 10);
        Rect r = ui_alloc(ui, 84, 52);
        Color gc = gray_step(i);
        gfx_fill_rounded(ui->gfx, rect_make(r.x, r.y, 72, 34), gc, ui->th->border, ui->th->radius_sm);
        gfx_text_rect(ui->gfx, rect_make(r.x, r.y + 36, 72, 14), nm, ui->th->text_muted, 1, 1);
        if ((i + 1) % 6 == 0) { ui_newline(ui, 52); }
    }
    if (app->ui.cursor_x != app->ui.area_x) ui_newline(ui, 44);
    ui_label_color(ui, "Near-neutral ramp. Light whites carry a slight warm tint.", ui->th->text_muted);
}

/* Draw one help line wrapped to col_w at the current cursor column.
   Long lines fold at word boundaries instead of overprinting the next
   column (the old two-column layout garbled at 900px). */
static void help_line(Ui *ui, const char *s, float col_w) {
    int sc = ui->th->font_scale;
    while (s && *s) {
        char seg[256];
        size_t n = strlen(s), i, fit = 0, brk = 0;
        if (n >= sizeof seg) n = sizeof seg - 1;
        if (gfx_text_width(s, sc) <= (int)col_w) {
            ui_label_color(ui, s, ui->th->text_secondary);
            return;
        }
        for (i = 1; i <= n; i++) {
            seg[i - 1] = s[i - 1];
            seg[i] = '\0';
            if (gfx_text_width(seg, sc) <= (int)col_w) { fit = i; if (s[i - 1] == ' ') brk = i; }
        }
        if (fit == 0) fit = 1;               /* single char wider than column: force progress */
        if (brk == 0 || brk > fit) brk = fit;
        seg[brk] = '\0';
        ui_label_color(ui, seg, ui->th->text_secondary);
        s += brk;
        while (*s == ' ') s++;
    }
}

static void page_help(App *app) {
    Ui *ui = &app->ui;
    ScalpelState *sc = &app->sc;
    static const char *const LINES1[] = {
        "Ctrl+K  Command Palette (fuzzy search actions, functions, symbols, VAs)",
        "R-Click Context menu on Disassembly & Hex (follow, decompile, copy, task)",
        "Ctrl+O  Open file (type path in toolbar, or drag-drop)",
        "Ctrl+S  Save patches to the opened file; Ctrl+Z undo last patch",
        "Ctrl+G  Go to address (hex 0x.., decimal offset, or symbol/rename)",
        "Ctrl+F  Find text / hex / masked hex (48 8b ?? e8); F3 / Shift+F3",
        "N / ;   Inline rename symbol / set inline comment at cursor VA",
        "X       Show incoming & outgoing Xrefs for cursor in sidebar",
        "P / B   Toggle patch mode (type hex) / Toggle bookmark at cursor",
        "L / E   Toggle follow lock / entropy strip (hover for offset/entropy)",
        "Enter   Follow branch/call/data ref at cursor; Backspace = history back",
        "Tab     Cycle pane focus; [ / ] Previous / next function",
        "0..8    Home Work Graph Deobf Intel Agents/Chronicle Help Palette Settings",
        "Graph:  drag pan, wheel zoom, arrows pan, +/- zoom, F fit, click/dbl-click",
        "Esc     Cancel prompt/palette/context menu, close menu, blur field, or quit",
        NULL
    };
    static const char *const LINES2[] = {
        "Parsers & Disasm: ELF32/64, PE32/PE32+, Mach-O 32/64 & fat; x86-64 + ARM64/SVE/SME.",
        "Intelligence: Directed xrefs, N-hop call graphs, security triage, structured C pseudocode (key 4).",
        "Multi-Agent MCP: scalpel --mcp [file] (stdio) or --mcp-http [port] (Streamable HTTP + SSE), or live inside GUI (key 5).",
        "Chronicle VCS: First-party SHA-256 causal DAG, timelines (branches), time-travel checkout, 3-way semantic merge, .chron bundles.",
        "Shared Space: --session <path> syncs Chronicle, tasks, locks, findings, and agent bus live across processes.",
        NULL
    };
    int i, nkeys = 0;
    ui_heading(ui, "Keyboard Shortcuts");
    ui_label(ui, "Scalpel - advanced reverse engineering workspace.");
    ui_section(ui, "KEYS");
    /* two columns, wrapped: one column overflows short windows, and
       unwrapped two-column text overprinted at 900px */
    while (LINES1[nkeys]) nkeys++;
    {
        int half = (nkeys + 1) / 2;
        float x0 = ui->cursor_x, y0 = ui->cursor_y, y_end;
        float col_w = ui->area_w / 2.0f - 14.0f;
        if (col_w < 120.0f) col_w = 120.0f;
        for (i = 0; i < half; i++) help_line(ui, LINES1[i], col_w);
        y_end = ui->cursor_y;
        ui->cursor_x = x0 + ui->area_w / 2.0f;
        ui->cursor_y = y0;
        for (; i < nkeys; i++) help_line(ui, LINES1[i], col_w);
        if (ui->cursor_y < y_end) ui->cursor_y = y_end;
        ui->cursor_x = x0;
    }
    ui_section(ui, "ENGINE");
    for (i = 0; LINES2[i]; i++) ui_label_color(ui, LINES2[i], ui->th->text_secondary);
    ui_section(ui, "CURRENT FILE");
    {
        char info[256];
        if (sc->loaded && sc->bin.data) {
            const char *raw = sc->is_demo ? "(demo binary)" : sc->bin.path;
            const char *slash = strrchr(raw, '/');
            const char *base = slash ? slash + 1 : raw; /* basename: full paths overflow the row */
            snprintf(info, sizeof info, "%s - %s, %s, %zu bytes, %d patch%s, %d unsaved byte%s",
                     base[0] ? base : raw,
                     binary_format_name(sc->bin.format), binary_arch_name(sc->bin.arch),
                     sc->bin.len, sc->npatch, sc->npatch == 1 ? "" : "es",
                     sc->nunsaved, sc->nunsaved == 1 ? "" : "s");
        } else {
            snprintf(info, sizeof info, "nothing loaded");
        }
        ui_label_color(ui, info, ui->th->text_secondary);
    }
    ui_push_id(ui, "help-actions");
    if (ui_button_primary(ui, "Back to workspace")) app->page = PAGE_WORKSPACE;
    ui_pop_id(ui);
}

/* ---------------- home (landing) page ---------------- */
static void home_text(Gfx *g, Rect r, const char *s, Color c, int scale, int align) {
    char buf[512]; size_t n = strlen(s);
    if (n >= sizeof buf) n = sizeof buf - 1;
    memcpy(buf, s, n); buf[n] = '\0';
    while (n > 0 && gfx_text_width(buf, scale) > (int)r.w) buf[--n] = '\0';
    gfx_text_rect(g, r, buf, c, scale, align);
}
static float home_btn_w(Theme *th, const char *label) {
    return (float)gfx_text_width(label, th->font_scale) + (float)th->pad_md * 2.0f;
}
static void page_home(App *app, Rect area) {
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    float col_w = area.w < 760.0f ? area.w - 32.0f : 720.0f;
    float col_x = area.x + (area.w - col_w) / 2.0f;
    float cx = area.x + area.w / 2.0f;
    bool loaded = sc->loaded && sc->bin.data;
    float y = area.y + 18.0f;
    gfx_logo_mark(g, (int)cx, (int)(y + 26), 44, th->accent, th->bg_canvas);
    home_text(g, rect_make(col_x, y + 58, col_w, 36), APP_NAME, th->text_primary, th->title_scale, 1);
    home_text(g, rect_make(col_x, y + 100, col_w, 16), "Drop any binary here - autonomous agents immediately reverse engineer it", th->text_secondary, 1, 1);
    home_text(g, rect_make(col_x, y + 120, col_w, 16),
              "Keys - Cryptography - Locks - Deobfuscation - Sandboxed Dynamic Emulation - Chronicle", th->text_muted, 1, 1);
    {
        float tw = home_btn_w(th, "Open a file...") + home_btn_w(th, "Load demo binary")
                 + (loaded ? home_btn_w(th, "Enter workspace") : 0.0f) + 20.0f;
        ui_set_area(ui, rect_make(cx - tw / 2.0f, y + 150, tw, (float)th->control_h));
        ui_push_id(ui, "home-actions");
        if (loaded) {
            if (ui_button_primary(ui, "Enter workspace")) app->page = PAGE_WORKSPACE;
            if (ui_button(ui, "Open a file...")) { app->page = PAGE_WORKSPACE; scalpel_toolbar_open(app); }
        } else {
            if (ui_button_primary(ui, "Open a file...")) { app->page = PAGE_WORKSPACE; scalpel_toolbar_open(app); }
        }
        if (ui_button(ui, "Load demo binary")) app_request_change(app, CHANGE_DEMO, NULL, app->page);
        ui_pop_id(ui);
    }
    y += 150.0f + (float)th->control_h + 26.0f;
    {   /* current-binary card */
        static const char *const NAMES[8] = { "File", "Format", "Architecture", "Size",
            "Entry point", "Sections / Functions / Strings", "Entropy (avg)", "Deobfuscation" };
        char vals[8][192]; int nrows = 0, i;
        float card_h;
        if (loaded) {
            int resolved = 0, hi;
            const char *raw = sc->is_demo ? "(demo binary)" : sc->bin.path;
            const char *slash = strrchr(raw, '/');
            const char *base = slash ? slash + 1 : raw;
            for (hi = 0; hi < sc->deobf.nhashes; hi++) if (sc->deobf.hashes[hi].resolved[0]) resolved++;
            nrows = 8;
            snprintf(vals[0], sizeof vals[0], "%s", base[0] ? base : raw);
            snprintf(vals[1], sizeof vals[1], "%s", binary_format_name(sc->bin.format));
            snprintf(vals[2], sizeof vals[2], "%s", binary_arch_name(sc->bin.arch));
            snprintf(vals[3], sizeof vals[3], "%zu bytes", sc->bin.len);
            snprintf(vals[4], sizeof vals[4], "0x%llx", (unsigned long long)sc->bin.entry);
            snprintf(vals[5], sizeof vals[5], "%d sections - %d functions - %d strings",
                     sc->bin.nsec, sc->nfuncs, sc->nstrings);
            snprintf(vals[6], sizeof vals[6], "%.2f", sc->entropy.avg);
            if (sc->deobf_ran)
                snprintf(vals[7], sizeof vals[7], "%d strings - %d flattened - %d/%d hashes resolved - %d notes",
                         sc->deobf.nstrs, sc->deobf.nflats, resolved, sc->deobf.nhashes, sc->deobf.nannots);
            else
                snprintf(vals[7], sizeof vals[7], "not run yet - press 3 (Deobf) or the Analyze menu");
        }
        card_h = loaded ? 36.0f + (float)nrows * 20.0f + 12.0f : 72.0f;
        gfx_fill_rounded(g, rect_make(col_x, y, col_w, card_h), th->bg_panel, th->border, th->radius_sm);
        home_text(g, rect_make(col_x + 18, y + 9, col_w - 36, 16), "CURRENT BINARY", th->text_muted, 1, 0);
        if (!loaded) {
            home_text(g, rect_make(col_x + 18, y + 36, col_w - 36, 18),
                      "No binary loaded - open a file or load the demo above.", th->danger, 1, 0);
        } else {
            for (i = 0; i < nrows; i++) {
                float ry = y + 34.0f + (float)i * 20.0f;
                home_text(g, rect_make(col_x + 18, ry, 250, 18), NAMES[i], th->text_muted, 1, 0);
                home_text(g, rect_make(col_x + 18, ry, col_w - 36, 18), vals[i],
                          i == 7 && sc->deobf_ran ? th->ok : th->text_primary, 1, 2);
            }
        }
        y += card_h + 14.0f;
    }
    {   /* recent files card */
        int rows = sc->nrecents > 5 ? 5 : sc->nrecents;
        float card_h = 36.0f + (float)(rows > 0 ? rows : 1) * 20.0f + 12.0f;
        int i;
        gfx_fill_rounded(g, rect_make(col_x, y, col_w, card_h), th->bg_panel, th->border, th->radius_sm);
        home_text(g, rect_make(col_x + 18, y + 9, col_w - 36, 16), "RECENT FILES", th->text_muted, 1, 0);
        if (rows == 0)
            home_text(g, rect_make(col_x + 18, y + 34, col_w - 36, 18),
                      "Nothing opened yet - files you open will pin here.", th->text_muted, 1, 0);
        for (i = 0; i < rows; i++) {
            float ry = y + 34.0f + (float)i * 20.0f;
            Rect rr = rect_make(col_x + 10, ry - 1, col_w - 20, 20);
            bool hov = rect_contains(rr, (float)ui->input.mx, (float)ui->input.my);
            if (hov) { ui->hot = 1; gfx_fill_rounded(g, rr, th->bg_hover, color_rgba(0, 0, 0, 0), 6); }
            home_text(g, rect_make(col_x + 18, ry, col_w - 36, 18), sc->recents[i],
                      hov ? th->accent : th->text_secondary, 1, 0);
            if (hov && ui->input.released)
                app_request_change(app, CHANGE_OPEN, sc->recents[i], PAGE_WORKSPACE);
        }
        y += card_h + 16.0f;
    }
    if (y + 16 <= area.y + area.h)
        home_text(g, rect_make(area.x, y, area.w, 16),
                  "Drop ELF / PE / Mach-O / firmware anywhere  |  Cmd+K command palette  |  Ctrl+O open  |  Ctrl+S save",
                  th->text_muted, 1, 1);
}

static void page_settings(App *app) {
    Ui *ui = &app->ui;
    ScalpelState *sc = &app->sc;
    ui_heading(ui, "Settings");
    ui_label(ui, "Live theme + workspace tweaks. Persist theme values in app_theme.h / scalpel_theme().");
    ui_section(ui, "APPEARANCE");
    if (ui_toggle(ui, "Light mode", &app->light_mode)) apply_color_mode(app);
    ui_advance(ui, 40);
    ui_slider_int(ui, "Corner radius", &app->theme.radius, 0, 14);
    app->theme.radius_sm = app->theme.radius > 2 ? app->theme.radius - 2 : 0;
    ui_slider_int(ui, "Font scale", &app->theme.font_scale, 1, 2);
    ui_slider_int(ui, "Control height", &app->theme.control_h, 24, 44);
    ui_section(ui, "WORKSPACE");
    ui_checkbox(ui, "Entropy strip", &sc->show_entropy); ui_newline(ui, 34);
    ui_checkbox(ui, "Console pane", &sc->show_console); ui_newline(ui, 34);
    ui_checkbox(ui, "Follow lock (disasm follows cursor)", &sc->follow_lock); ui_newline(ui, 34);
    ui_toggle(ui, "Patch mode (type hex to edit)", &sc->patch_mode); ui_newline(ui, 34);
    ui_push_id(ui, "set-actions");
    if (ui_button(ui, "Re-analyze")) {
        scalpel_reanalyze(sc);
        scalpel_set_status(sc, "re-analyzed");
    }
    if (ui_button_ghost(ui, "Load demo binary")) app_request_change(app, CHANGE_DEMO, NULL, app->page);
    if (ui_button(ui, "Reset theme")) reset_theme(app);
    ui_pop_id(ui);
    ui_newline(ui, 38);
    ui_section(ui, "MCP & CHRONICLE HUB");
    ui_slider_int(ui, "MCP HTTP Port", &sc->mcp_port, 1024, 65000);
    ui_push_id(ui, "set-mcp");
    if ((app->mcp_srv ? ui_button_primary : ui_button)(ui, app->mcp_srv ? "Stop Live MCP Hub" : "Start Live MCP Hub"))
        app_mcp_toggle(app);
    if (ui_button_ghost(ui, "Open Agents & Chronicle")) app->page = PAGE_AGENTS;
    ui_pop_id(ui);
    ui_newline(ui, 34);
    ui_label_color(ui, "Esc quits. Window is resizable. See README.md.", ui->th->text_muted);
}

/* ---------------- menu bar + dropdowns ---------------- */
#define NMENUS 6
static const char *MENUS[NMENUS] = { "File", "Edit", "View", "Analyze", "Go", "Help" };
static const char *MENU_ITEMS[NMENUS][10] = {
    { "Open...", "Save Patches", "Revert Patches", "Undo Patch", "Load Demo Binary", "-", "Quit", NULL, NULL, NULL },
    { "Go to Address", "Find", "Find Next", "Toggle Bookmark", "Toggle Patch Mode", "Rename Symbol", "Set Comment", NULL, NULL, NULL },
    { "Control Flow Graph", "Intel & Pseudocode", "Agents & Chronicle", "Hex Editor", "Disassembly", "Entropy Strip", "Console", "Follow Lock", "Light Mode", NULL },
    { "Re-analyze", "Run Deobfuscation", "Auto-Plan Tasks", "Chronicle Checkpoint", "Sections Tab", "Functions Tab", "Strings Tab", "Xrefs Tab", "Symbols Tab", NULL },
    { "Entry Point", "Next Function", "Previous Function", "Back", "Forward", "-", "Top of File", NULL, NULL, NULL },
    { "Keyboard Shortcuts", "Preferences", "About Scalpel", NULL, NULL, NULL, NULL, NULL, NULL, NULL }
};
static const char *MENU_HINTS[NMENUS][10] = {
    { "Ctrl+O", "Ctrl+S", "", "Ctrl+Z", "", "", "Ctrl+Q", NULL, NULL, NULL },
    { "Ctrl+G", "Ctrl+F", "F3", "B", "P", "N", ";", NULL, NULL, NULL },
    { "2", "4", "5", "Tab", "Tab", "E", "", "L", "", NULL },
    { "", "3", "", "", "", "", "", "X", "", NULL },
    { "", "]", "[", "Alt+Left", "Alt+Right", "", "Ctrl+Home", NULL, NULL, NULL },
    { "6", "Ctrl+,", "", NULL, NULL, NULL, NULL, NULL, NULL, NULL }
};
static bool menu_hit(App *app, Rect r) {
    return rect_contains(r, (float)app->ui.input.mx, (float)app->ui.input.my);
}
static void menu_do(App *app, const char *item) {
    ScalpelState *sc = &app->sc;
    snprintf(app->menu_action, sizeof app->menu_action, "%s", item);
    app->menu_action_t = app->ui.time;
    LOGI("menu: %s", item);
    if (!strcmp(item, "Quit")) app_request_change(app, CHANGE_QUIT, NULL, app->page);
    else if (!strcmp(item, "Open...")) { app->page = PAGE_WORKSPACE; scalpel_toolbar_open(app); }
    else if (!strcmp(item, "Save Patches")) scalpel_toolbar_save(app);
    else if (!strcmp(item, "Revert Patches")) app_request_change(app, CHANGE_REVERT, NULL, app->page);
    else if (!strcmp(item, "Undo Patch")) scalpel_undo_patch(sc);
    else if (!strcmp(item, "Load Demo Binary")) app_request_change(app, CHANGE_DEMO, NULL, PAGE_WORKSPACE);
    else if (!strcmp(item, "Go to Address")) { app->page = PAGE_WORKSPACE; sc->focus_goto = true; }
    else if (!strcmp(item, "Find")) { app->page = PAGE_WORKSPACE; sc->focus_find = true; }
    else if (!strcmp(item, "Find Next")) { app->page = PAGE_WORKSPACE; scalpel_find_next(sc, false); }
    else if (!strcmp(item, "Toggle Bookmark")) scalpel_toggle_bookmark(sc);
    else if (!strcmp(item, "Toggle Patch Mode")) {
        sc->patch_mode = !sc->patch_mode;
        scalpel_set_status(sc, sc->patch_mode ? "patch mode ON" : "patch mode OFF");
    }
    else if (!strcmp(item, "Rename Symbol")) {
        uint64_t cva = 0;
        app->page = PAGE_WORKSPACE;
        if (binary_off_to_va(&sc->bin, sc->cursor, &cva)) {
            scalpel_display_name(sc, cva, sc->rename_buf, sizeof sc->rename_buf);
            sc->show_rename_bar = true; sc->show_comment_bar = false; sc->focus_rename = true;
        }
    }
    else if (!strcmp(item, "Set Comment")) {
        uint64_t cva = 0;
        app->page = PAGE_WORKSPACE;
        if (binary_off_to_va(&sc->bin, sc->cursor, &cva)) {
            const char *cm = collab_get_comment(&sc->collab, cva);
            snprintf(sc->comment_buf, sizeof sc->comment_buf, "%s", cm ? cm : "");
            sc->show_comment_bar = true; sc->show_rename_bar = false; sc->focus_comment = true;
        }
    }
    else if (!strcmp(item, "Control Flow Graph")) app->page = PAGE_GRAPH;
    else if (!strcmp(item, "Intel & Pseudocode")) app->page = PAGE_INTEL;
    else if (!strcmp(item, "Agents & Chronicle")) app->page = PAGE_AGENTS;
    else if (!strcmp(item, "Hex Editor")) { sc->focus = FOCUS_HEX; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Disassembly")) { sc->focus = FOCUS_DISASM; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Entropy Strip")) sc->show_entropy = !sc->show_entropy;
    else if (!strcmp(item, "Console")) sc->show_console = !sc->show_console;
    else if (!strcmp(item, "Follow Lock")) sc->follow_lock = !sc->follow_lock;
    else if (!strcmp(item, "Light Mode")) { app->light_mode = !app->light_mode; apply_color_mode(app); }
    else if (!strcmp(item, "Re-analyze")) { scalpel_reanalyze(sc); scalpel_set_status(sc, "re-analyzed"); }
    else if (!strcmp(item, "Run Deobfuscation")) {
        app->page = PAGE_DEOBF;
        scalpel_run_deobf(sc);
        scalpel_set_status(sc, "deobfuscation pass complete");
    }
    else if (!strcmp(item, "Auto-Plan Tasks")) {
        IntelCtx ic; BinaryTriage tr; int c;
        scalpel_intel_ctx(sc, &ic); intel_triage(&ic, &tr);
        c = collab_auto_plan(&sc->collab, &tr, &sc->deobf, sc->deobf_ran, "human");
        if (sc->collab.session_path[0]) collab_session_save(&sc->collab);
        scalpel_set_status(sc, "auto-planned %d tasks", c);
        app->page = PAGE_AGENTS; sc->agents_subtab = 0;
    }
    else if (!strcmp(item, "Chronicle Checkpoint")) {
        if (scalpel_chronicle_commit(sc, "human", "analyst", "GUI checkpoint", NULL))
            scalpel_set_status(sc, "Chronicle committed %.10s", sc->collab.chron.head_commit);
    }
    else if (!strcmp(item, "Sections Tab")) { sc->side_tab = SIDE_SECTIONS; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Functions Tab")) { sc->side_tab = SIDE_FUNCTIONS; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Strings Tab")) { sc->side_tab = SIDE_STRINGS; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Xrefs Tab")) { sc->side_tab = SIDE_XREFS; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Symbols Tab")) { sc->side_tab = SIDE_SYMBOLS; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Bookmarks Tab")) { sc->side_tab = SIDE_BOOKMARKS; app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Entry Point")) {
        app->page = PAGE_WORKSPACE;
        if (sc->bin.entry && !scalpel_goto_va(sc, sc->bin.entry))
            scalpel_set_status(sc, "entry point not mapped in sections");
    }
    else if (!strcmp(item, "Next Function") || !strcmp(item, "Previous Function")) {
        app->page = PAGE_WORKSPACE;
        scalpel_next_function(sc, !strcmp(item, "Next Function") ? 1 : -1);
    }
    else if (!strcmp(item, "Back")) scalpel_hist_back(sc);
    else if (!strcmp(item, "Forward")) scalpel_hist_fwd(sc);
    else if (!strcmp(item, "Top of File")) { scalpel_goto_off(sc, 0, true); app->page = PAGE_WORKSPACE; }
    else if (!strcmp(item, "Keyboard Shortcuts")) app->page = PAGE_HELP;
    else if (!strcmp(item, "Preferences")) app->page = PAGE_SETTINGS;
    else if (!strcmp(item, "About Scalpel")) app->page = PAGE_HELP;
    app->menu_open = -1;
}
static Rect draw_dropdown(App *app, float x, float y) {
    Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    int m = app->menu_open, i, n = 0;
    Rect panel;
    float age, fade;
    bool tick;
    if (m < 0 || m >= NMENUS) return rect_make(0, 0, 0, 0);
    while (MENU_ITEMS[m][n]) n++;
    age = (float)(app->ui.time - app->menu_open_t);
    if (age < 0) age = 0;
    fade = clampf(age / 0.14f, 0.0f, 1.0f);
    y -= (1.0f - fade) * 4;
    panel = rect_make(x, y, 224, (float)(n * 32 + 12));
    gfx_fill_rounded(g, rect_make(x - 3, y + 4, 230, panel.h + 4), color_rgba(0, 0, 0, 42), color_rgba(0,0,0,0), 14);
    gfx_fill_rounded(g, rect_make(x - 1, y + 3, 226, panel.h + 2), color_rgba(0, 0, 0, 60), color_rgba(0,0,0,0), 13);
    gfx_fill_rounded(g, rect_make(x, y + 2, 224, panel.h), color_rgba(0, 0, 0, 80), color_rgba(0,0,0,0), 12);
    gfx_glass_panel(g, panel, th->radius);
    for (i = 0; i < n; i++) {
        const char *it = MENU_ITEMS[m][i];
        Rect ir = rect_make(x + 6, y + 6 + (float)(i * 32), 212, 30);
        if (!strcmp(it, "-")) {
            gfx_fill_rect(g, rect_make(ir.x + 16, ir.y + 15, ir.w - 32, 1), th->border);
            continue;
        }
        if (menu_hit(app, ir)) {
            app->ui.hot = 1;
            gfx_fill_rounded(g, ir, th->bg_active, color_rgba(0,0,0,0), 8);
            if (app->ui.input.released) menu_do(app, it);
        }
        tick = false;
        if (m == 2) { /* View toggles (name-based so menu order can evolve) */
            if (!strcmp(it, "Control Flow Graph")) tick = (app->page == PAGE_GRAPH);
            else if (!strcmp(it, "Intel & Pseudocode")) tick = (app->page == PAGE_INTEL);
            else if (!strcmp(it, "Agents & Chronicle")) tick = (app->page == PAGE_AGENTS);
            else if (!strcmp(it, "Hex Editor")) tick = (sc->focus == FOCUS_HEX);
            else if (!strcmp(it, "Disassembly")) tick = (sc->focus == FOCUS_DISASM);
            else if (!strcmp(it, "Entropy Strip")) tick = sc->show_entropy;
            else if (!strcmp(it, "Console")) tick = sc->show_console;
            else if (!strcmp(it, "Follow Lock")) tick = sc->follow_lock;
            else if (!strcmp(it, "Light Mode")) tick = app->light_mode;
        }
        if (tick)
            gfx_text_rect(g, rect_make(ir.x + 6, ir.y, 14, ir.h), ">",
                          color_with_alpha(th->text_primary, (uint8_t)(fade * 255)), 1, 1);
        gfx_text_rect(g, rect_make(ir.x + 24, ir.y, ir.w - 30, ir.h), it,
                      color_with_alpha(th->text_primary, (uint8_t)(fade * 255)), 1, 0);
        if (MENU_HINTS[m][i] && MENU_HINTS[m][i][0])
            gfx_text_rect(g, rect_make(ir.x, ir.y, ir.w - 10, ir.h), MENU_HINTS[m][i],
                          color_with_alpha(th->text_muted, (uint8_t)(fade * 255)), 1, 2);
    }
    return panel;
}

/* ---------------- toolbar + status bar ---------------- */
static void draw_toolbar_workspace(App *app, float y, float h) {
    Ui *ui = &app->ui; ScalpelState *sc = &app->sc;
    Gfx *g = &app->gfx; Theme *th = &app->theme;
    float path_w = (float)app->win_w * 0.24f;
    uint32_t path_id, goto_id, find_id;
    if (path_w < 170) path_w = 170;
    if (path_w > 320) path_w = 320;
    ui_set_area(ui, rect_make(12, y + (h - 28) / 2, (float)app->win_w - 24, 28));
    ui_push_id(ui, "toolbar");
    path_id = ui_get_id(ui, "path-input");
    goto_id = ui_get_id(ui, "goto-input");
    find_id = ui_get_id(ui, "find-input");
    if (sc->focus_path) { ui->focused = path_id; sc->focus_path = false; }
    if (sc->focus_goto) { ui->focused = goto_id; sc->focus_goto = false; }
    if (sc->focus_find) { ui->focused = find_id; sc->focus_find = false; }
    /* patch toggle first (state visible at a glance) */
    if ((sc->patch_mode ? ui_button_primary(ui, "Patch ON") : ui_button(ui, "Patch"))) {
        sc->patch_mode = !sc->patch_mode;
        scalpel_set_status(sc, sc->patch_mode ? "patch mode ON - type hex digits to edit" : "patch mode OFF");
    }
    ui_path_input(ui, "path-input", sc->path_buf, sizeof sc->path_buf, path_w,
                  "File path", &app->open_path_invalid);
    if (app->open_path_invalid && ui->focused == path_id)
        scalpel_set_status(sc, "Use one path under 512 bytes.");
    if (ui_button(ui, "Open") || (ui->input.enter && ui->focused == path_id)) {
        if (sc->path_buf[0] && !app->open_path_invalid) {
            app_request_change(app, CHANGE_OPEN, sc->path_buf, PAGE_WORKSPACE);
            ui->focused = 0;
        } else sc->focus_path = true;
    }
    if (ui_button(ui, "Save")) scalpel_toolbar_save(app);
    ui_text_input_ph(ui, "goto-input", sc->goto_buf, sizeof sc->goto_buf, 138, "Address/offset");
    if (ui->input.enter && ui->focused == goto_id && sc->goto_buf[0]) {
        scalpel_goto_text(sc, sc->goto_buf);
        ui->focused = 0;
    }
    if (ui_button(ui, "Go")) {
        if (sc->goto_buf[0]) scalpel_goto_text(sc, sc->goto_buf);
        else sc->focus_goto = true;
    }
    ui_text_input_ph(ui, "find-input", sc->find_buf, sizeof sc->find_buf, 138,
                     sc->find_mode == 0 ? "Find text..." : "Hex (48 ?? e8)");
    if (ui->input.enter && ui->focused == find_id && sc->find_buf[0]) {
        scalpel_find_next(sc, (ui->input.mods & SDL_KMOD_SHIFT) != 0);
        ui->focused = 0;
    }
    if (ui_button(ui, "<")) {
        if (sc->find_buf[0]) scalpel_find_next(sc, true);
        else sc->focus_find = true;
    }
    if (ui_button(ui, "Find")) {
        if (sc->find_buf[0]) scalpel_find_next(sc, false);
        else sc->focus_find = true;
    }
    if (ui_button_ghost(ui, sc->find_mode == 0 ? "Text" : "Hex")) {
        sc->find_mode = sc->find_mode == 0 ? 1 : 0;
        scalpel_set_status(sc, sc->find_mode ? "find mode: hex / masked hex (48 8b ?? e8)" : "find mode: text");
    }
    ui_pop_id(ui);
    (void)g; (void)th;
}

static void draw_toolbar_plain(App *app, float y, float h) {
    /* Calm Mission Strip (replaces the old duplicate 9-tab bar!) */
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    const SwarmState *sw = &sc->swarm;
    bool active = (sw->phase != SWARM_IDLE && sw->phase != SWARM_DONE);
    float prog = scalpel_swarm_progress(sw);
    char left[160], mid[220];
    float left_w = 240.0f;
    float right_w = 220.0f;
    float mid_x = 14.0f + left_w + 12.0f;
    float mid_w = (float)app->win_w - mid_x - right_w - 14.0f;

    if (sc->loaded && sc->bin.data) {
        const char *raw = sc->is_demo ? "demo" : sc->bin.path;
        const char *sl = strrchr(raw, '/');
        const char *base = sl ? sl + 1 : raw;
        snprintf(left, sizeof left, "%s  %s/%s",
                 base[0] ? base : raw, binary_format_name(sc->bin.format), binary_arch_name(sc->bin.arch));
    } else {
        snprintf(left, sizeof left, "Drop any binary to start");
    }
    home_text(g, rect_make(14, y, left_w, h), left, th->text_secondary, 1, 0);

    if (mid_w > 160.0f && sc->loaded) {
        if (active) {
            float bar_y = y + h - 9.0f;
            Color bar_col = sw->paused ? th->warn : th->accent;
            snprintf(mid, sizeof mid, "%s  %d%%  %s",
                     sw->paused ? "Paused" : scalpel_swarm_phase_name(sw->phase),
                     (int)(prog * 100.0f), sw->activity);
            home_text(g, rect_make(mid_x, y + 5, mid_w, 18), mid, th->text_secondary, 1, 0);
            gfx_fill_rounded(g, rect_make(mid_x, bar_y, mid_w, 3), th->track, color_rgba(0,0,0,0), 2);
            if (prog > 0.01f)
                gfx_fill_rounded(g, rect_make(mid_x, bar_y, mid_w * prog, 3), bar_col, color_rgba(0,0,0,0), 2);
        } else {
            snprintf(mid, sizeof mid, "%s",
                     sw->summary[0] ? sw->summary : "Ready");
            home_text(g, rect_make(mid_x, y, mid_w, h), mid, th->text_muted, 1, 0);
        }
    }

    ui_set_area(ui, rect_make((float)app->win_w - right_w - 8.0f, y + (h - 28.0f) / 2.0f, right_w, 28.0f));
    ui_push_id(ui, "mission-bar");
    if (active) {
        const char *pl = sw->paused ? "Resume" : "Pause";
        if (ui_button_ghost(ui, pl)) sc->swarm.paused = !sc->swarm.paused;
        if (ui->hot == ui_get_id(ui, pl)) ui_tooltip(ui, sw->paused ? "Resume autonomous agent swarm" : "Pause autonomous agent swarm");
    } else if (sc->loaded) {
        if (ui_button_ghost(ui, "Re-scan")) scalpel_swarm_restart(sc);
        if (ui->hot == ui_get_id(ui, "Re-scan")) ui_tooltip(ui, "Re-run all 8 autonomous swarm phases on this binary");
    }
    if (app->page != PAGE_WORKSPACE) {
        if (ui_button(ui, "Inspect")) app->page = PAGE_WORKSPACE;
        if (ui->hot == ui_get_id(ui, "Inspect")) ui_tooltip(ui, "Return to Disassembly, Hex & Live Discoveries (1)");
    }
    ui_pop_id(ui);
}

#define STATUS_H 26
static void draw_statusbar(App *app) {
    Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    float y = (float)app->win_h - STATUS_H;
    char left[300], center[384], right[200];
    gfx_fill_rect(g, rect_make(0, y, (float)app->win_w, STATUS_H), th->bg_panel);
    gfx_fill_rect(g, rect_make(0, y, (float)app->win_w, 1), th->border);
    if (sc->loaded && sc->bin.data) {
        const char *raw = sc->is_demo ? "(demo)" : sc->bin.path;
        const char *slash = strrchr(raw, '/');
        const char *base = slash ? slash + 1 : raw; /* basename: full paths overflow the third */
        const BinSection *sec = binary_section_at_off(&sc->bin, sc->cursor);
        uint64_t va = 0;
        binary_off_to_va(&sc->bin, sc->cursor, &va);
        snprintf(left, sizeof left, "%s%s  %s / %s",
                 base, sc->dirty ? " *" : "",
                 binary_format_name(sc->bin.format), binary_arch_name(sc->bin.arch));
        if (time_seconds() < sc->status_until && sc->status[0]) {
            snprintf(center, sizeof center, "%s", sc->status);
        } else {
            Insn ins;
            disasm_at_off(&sc->bin, sc->cursor, &ins);
            if (!sec || !(sec->flags & BIN_SEC_ALLOC)) va = 0; /* file-only sections have no VA */
            if (va) {
                if (sc->npatch > 0)
                    snprintf(center, sizeof center, "0x%llx  %s  %s  (%d patch%s, H %.2f)",
                             (unsigned long long)va, sec && sec->name[0] ? sec->name : "-",
                             ins.text, sc->npatch, sc->npatch == 1 ? "" : "es", sc->entropy.avg);
                else
                    snprintf(center, sizeof center, "0x%llx  %s  %s  (H %.2f)",
                             (unsigned long long)va, sec && sec->name[0] ? sec->name : "-",
                             ins.text, sc->entropy.avg);
            } else {
                snprintf(center, sizeof center, "off 0x%zx  %s  %s  (H %.2f)",
                         sc->cursor, sec && sec->name[0] ? sec->name : "-",
                         ins.text, sc->entropy.avg);
            }
        }
        if (sc->dirty)
            snprintf(right, sizeof right, "%d unsaved byte%s", sc->nunsaved, sc->nunsaved == 1 ? "" : "s");
        else if (app->mcp_srv)
            snprintf(right, sizeof right, "MCP :%d  %s (%d)",
                     mcp_http_port(app->mcp_srv),
                     sc->collab.chron.head_branch[0] ? sc->collab.chron.head_branch : "detached",
                     sc->collab.chron.ncommits);
        else
            snprintf(right, sizeof right, "%s (%d)",
                     sc->collab.chron.head_branch[0] ? sc->collab.chron.head_branch : "detached",
                     sc->collab.chron.ncommits);
    } else {
        snprintf(left, sizeof left, "no file loaded");
        snprintf(center, sizeof center, "%s", sc->status);
        snprintf(right, sizeof right, "v%s", APP_VERSION);
    }
    {
        float tw3 = (float)app->win_w / 3.0f;
        bool toast = time_seconds() < sc->status_until && sc->status[0];
        /* segments must not collide at minimum width: clip to segment */
        {   char *seg[2] = { left, center }; int maxw[2] = { (int)tw3 - 36, (int)tw3 - 16 }; int si;
            for (si = 0; si < 2; si++) {
                size_t pn = strlen(seg[si]);
                while (pn > 0 && gfx_text_width(seg[si], 1) > maxw[si]) seg[si][--pn] = '\0';
            }
        }
        /* unsaved patches demand attention: the whole center segment
           takes the danger color until the file is saved (Ctrl+S) */
        Color cc = toast ? th->text_secondary
                 : (sc->loaded && sc->dirty) ? th->danger : th->text_muted;
        gfx_text_rect(g, rect_make(12, y, tw3 - 24, STATUS_H), left, th->text_muted, 1, 0);
        gfx_text_rect(g, rect_make(tw3, y, tw3, STATUS_H), center, cc, 1, 1);
    }
    gfx_text_rect(g, rect_make(0, y, (float)app->win_w - 12, STATUS_H), right, th->text_muted, 1, 2);
}

static void draw_shell(App *app) {
    Gfx *g = &app->gfx; Ui *ui = &app->ui; Theme *th = &app->theme;
    const float MENUH = 36, TOOLH = 44, TOP = MENUH + TOOLH;
    float menu_x[NMENUS]; Rect panel;
    int mi;
    Input live = ui->input;
    bool dropdown = app->menu_open >= 0;
    bool suppress_content = dropdown || toolbar_taking_focus(app);
    bool hex_input = app->page == PAGE_WORKSPACE && !suppress_content && !ui->focused;
    /* widget focus (sliders) must not leak across pages: it would own
       the arrow keys and block the digit shortcuts on the new page */
    if ((int)app->page != app->last_page) { app->ui.focused = 0; app->last_page = (int)app->page; }
    gfx_canvas(g, app->win_w, app->win_h);
    /* ---- content ---- */
    /* A click on Revert or Load Demo must not also select the row or
       change a control underneath the File menu. */
    if (suppress_content) ui->input = (Input){ .mx = -1, .my = -1 };
    if (app->page == PAGE_WORKSPACE) {
        scalpel_on_held_keys(app);
        scalpel_draw_workspace(app, rect_make(10, TOP + 8, (float)app->win_w - 20,
                                              (float)app->win_h - TOP - STATUS_H - 16));
    } else if (app->page == PAGE_GRAPH) {
        scalpel_on_held_keys(app);
        scalpel_draw_graph(app, rect_make(10, TOP + 8, (float)app->win_w - 20,
                                          (float)app->win_h - TOP - STATUS_H - 16));
    } else if (app->page == PAGE_DEOBF) {
        scalpel_draw_deobf(app, rect_make(10, TOP + 8, (float)app->win_w - 20,
                                          (float)app->win_h - TOP - STATUS_H - 16));
    } else if (app->page == PAGE_INTEL) {
        scalpel_draw_intel(app, rect_make(10, TOP + 8, (float)app->win_w - 20,
                                          (float)app->win_h - TOP - STATUS_H - 16));
    } else if (app->page == PAGE_AGENTS) {
        scalpel_draw_agents(app, rect_make(10, TOP + 8, (float)app->win_w - 20,
                                           (float)app->win_h - TOP - STATUS_H - 16));
    } else if (app->page == PAGE_HOME) {
        page_home(app, rect_make(10, TOP + 8, (float)app->win_w - 20,
                                 (float)app->win_h - TOP - STATUS_H - 16));
    } else {
        ui_set_area(ui, rect_make(32, TOP + 24, (float)app->win_w - 64, (float)app->win_h - TOP - STATUS_H - 48));
        switch (app->page) {
        case PAGE_HELP: page_help(app); break;
        case PAGE_PALETTE: page_palette(app); break;
        case PAGE_SETTINGS: page_settings(app); break;
        default: break;
        }
    }
    /* ---- chrome (after content: opaque bars cover panned/zoomed
       graph nodes that escape the content area) ---- */
    if (suppress_content) ui->input = live;
    /* ---- menu bar ---- */
    gfx_fill_rect(g, rect_make(0, 0, (float)app->win_w, MENUH), th->bg_panel);
    gfx_logo_mark(g, 22, (int)(MENUH / 2), 16, th->text_primary, th->bg_panel);
    {
        float x = 40;
        for (mi = 0; mi < NMENUS; mi++) {
            float w = (float)gfx_text_width(MENUS[mi], 1) + 20;
            Rect mr = rect_make(x, 4, w, MENUH - 8);
            menu_x[mi] = x;
            if (menu_hit(app, mr)) app->ui.hot = 1;
            if (app->menu_open == mi || menu_hit(app, mr))
                gfx_fill_rounded(g, mr, app->menu_open == mi ? th->bg_active : th->bg_hover, color_rgba(0,0,0,0), 7);
            gfx_text_rect(g, mr, MENUS[mi], app->menu_open == mi ? th->text_primary : th->text_secondary, 1, 1);
            if (app->ui.input.pressed && menu_hit(app, mr)) {
                app->menu_open = app->menu_open == mi ? -1 : mi;
                if (app->menu_open >= 0) app->menu_open_t = app->ui.time;
            }
            else if (app->menu_open >= 0 && app->menu_open != mi && menu_hit(app, mr)) {
                app->menu_open = mi;
                app->menu_open_t = app->ui.time;
            }
            x += w + 4;
        }
        /* Calm 4-view navigation right in the menu bar (down from 9 cluttered tabs!) */
        if (app->win_w >= 820) {
            static const struct { const char *lbl; Page pg; const char *tip; } TABS[] = {
                { "Inspect", PAGE_WORKSPACE, "Inspect: Disassembly, Hex & Live Discoveries (1)" },
                { "Graph",   PAGE_GRAPH,     "Control-Flow Graph with branch colors & minimap (2)" },
                { "Code",    PAGE_INTEL,     "Structured C Pseudocode, Profile & Call Graph (4)" },
                { "Swarm",   PAGE_AGENTS,    "Autonomous Agents, All Findings, MCP & Chronicle (5)" }
            };
            float px = x + 14;
            size_t ti;
            gfx_fill_rect(g, rect_make(x + 5, 8, 1, MENUH - 16), th->border);
            for (ti = 0; ti < sizeof TABS / sizeof TABS[0]; ti++) {
                float tw = (float)gfx_text_width(TABS[ti].lbl, 1) + 20;
                Rect pr = rect_make(px, 5, tw, MENUH - 10);
                bool active = (app->page == TABS[ti].pg);
                bool hov = menu_hit(app, pr);
                if (px + tw > (float)app->win_w - 220) break;
                if (hov) { app->ui.hot = 1; ui_set_cursor(ui, UI_CUR_HAND); ui_tooltip(ui, TABS[ti].tip); }
                if (hov && !active) gfx_fill_rounded(g, pr, th->bg_hover, color_rgba(0,0,0,0), 6);
                gfx_text_rect(g, pr, TABS[ti].lbl, active ? th->text_primary : (hov ? th->text_secondary : th->text_muted), 1, 1);
                if (active)
                    gfx_fill_rect(g, rect_make(pr.x + 8, MENUH - 3, pr.w - 16, 2), th->text_primary);
                if (app->ui.input.pressed && hov) {
                    app->page = TABS[ti].pg;
                    app->menu_open = -1;
                }
                px += tw + 4;
            }
        }
        /* Right-side interactive pills: [Cmd+K] + live Autonomous Swarm / Discoveries pill */
        {
            const SwarmState *sw = &app->sc.swarm;
            bool sw_working = (sw->phase != SWARM_IDLE && sw->phase != SWARM_DONE && !sw->paused);
            char badge[64];
            float rx = (float)app->win_w - 10;
            float bw, kw;
            Rect br, kr;
            bool bhov, khov;
            if (sw_working)
                snprintf(badge, sizeof badge, "Agents %d%%", (int)(scalpel_swarm_progress(sw) * 100.0f));
            else if (app->sc.collab.nfindings > 0)
                snprintf(badge, sizeof badge, "%d findings", app->sc.collab.nfindings);
            else if (app->mcp_srv)
                snprintf(badge, sizeof badge, "MCP :%d", mcp_http_port(app->mcp_srv));
            else
                snprintf(badge, sizeof badge, "Swarm");
            bw = (float)gfx_text_width(badge, 1) + (sw_working || app->mcp_srv ? 28 : 18);
            br = rect_make(rx - bw, 5, bw, MENUH - 10);
            bhov = menu_hit(app, br);
            if (bhov) {
                char tip[240];
                app->ui.hot = 1;
                ui_set_cursor(ui, UI_CUR_HAND);
                if (sw_working)
                    snprintf(tip, sizeof tip, "Autonomous swarm active: %s (click to inspect)", sw->activity);
                else if (app->mcp_srv)
                    snprintf(tip, sizeof tip, "%s | MCP live :%d - click for Swarm & Chronicle",
                             sw->summary[0] ? sw->summary : "Swarm ready", mcp_http_port(app->mcp_srv));
                else
                    snprintf(tip, sizeof tip, "%s - click to open Swarm & Chronicle",
                             sw->summary[0] ? sw->summary : "Click to open Agents & Chronicle");
                ui_tooltip(ui, tip);
            }
            {
                bool show_dot = sw_working || app->mcp_srv != NULL;
                Color dot = sw_working ? th->accent : th->ok;
                Color bfill = bhov ? th->bg_hover
                            : (app->sc.show_swarm_rail && app->page == PAGE_WORKSPACE ? th->bg_active : color_rgba(0,0,0,0));
                Color btxt  = (sw_working || bhov) ? th->text_primary : th->text_secondary;
                if (bfill.a) gfx_fill_rounded(g, br, bfill, color_rgba(0,0,0,0), 6);
                if (show_dot)
                    gfx_fill_rounded(g, rect_make(br.x + 8, br.y + (br.h - 6) * 0.5f, 6, 6), dot, color_rgba(0,0,0,0), 3);
                gfx_text_rect(g, rect_make(br.x + (show_dot ? 18 : 8), br.y, br.w - (show_dot ? 26 : 16), br.h),
                              badge, btxt, 1, 1);
            }
            if (app->ui.input.pressed && bhov) {
                if (app->page == PAGE_WORKSPACE && app->win_w >= 1060)
                    app->sc.show_swarm_rail = !app->sc.show_swarm_rail;
                else
                    app->page = PAGE_AGENTS;
                app->menu_open = -1;
            }
            rx = br.x - 4;
            kw = (float)gfx_text_width("Cmd+K", 1) + 14;
            kr = rect_make(rx - kw, 5, kw, MENUH - 10);
            khov = menu_hit(app, kr);
            if (khov) { app->ui.hot = 1; ui_set_cursor(ui, UI_CUR_HAND); ui_tooltip(ui, "Open Command Palette (Ctrl+K / Cmd+K)"); }
            if (khov) gfx_fill_rounded(g, kr, th->bg_hover, color_rgba(0,0,0,0), 6);
            gfx_text_rect(g, kr, "Cmd+K", khov ? th->text_primary : th->text_muted, 1, 1);
            if (app->ui.input.pressed && khov) {
                app->pal_open = true;
                app->pal_query[0] = '\0';
                app->pal_sel = 0;
                app->pal_focus = true;
                app->menu_open = -1;
            }
        }
    }
    gfx_fill_rect(g, rect_make(0, MENUH - 1, (float)app->win_w, 1), th->border);
    /* ---- toolbar ---- */
    gfx_fill_rect(g, rect_make(0, MENUH, (float)app->win_w, TOOLH), th->bg_panel); /* toolbar plate */
    if (dropdown) ui->input = (Input){ .mx = -1, .my = -1 };
    if (app->page == PAGE_WORKSPACE) {
        draw_toolbar_workspace(app, MENUH, TOOLH);
        if (hex_input) scalpel_on_hex_input(app);
    } else draw_toolbar_plain(app, MENUH, TOOLH);
    scalpel_sync_title(app);
    ui->input = live;
    gfx_fill_rect(g, rect_make(0, TOP - 1, (float)app->win_w, 1), th->border);
    draw_statusbar(app);
    /* ---- dropdown overlay (drawn last, on top) ---- */
    panel = rect_make(0, 0, 0, 0);
    if (app->menu_open >= 0) panel = draw_dropdown(app, menu_x[app->menu_open], MENUH + 2);
    if (app->menu_open >= 0 && app->ui.input.pressed) {
        float mx = (float)app->ui.input.mx, my = (float)app->ui.input.my;
        if (!rect_contains(panel, mx, my) && my > MENUH) app->menu_open = -1;
    }
    /* ---- Drag-and-drop full-window veil ---- */
    if (app->drop_hover) {
        float cw = 460.0f, ch = 152.0f;
        Rect card = rect_make(((float)app->win_w - cw) / 2.0f, ((float)app->win_h - ch) / 2.0f, cw, ch);
        gfx_fill_rect(g, rect_make(0, 0, (float)app->win_w, (float)app->win_h), color_gray_a(0, 128));
        gfx_glass_panel(g, card, th->radius);
        gfx_stroke_rounded(g, card, th->accent, th->radius);
        home_text(g, rect_make(card.x + 20, card.y + 30, card.w - 40, 26),
                  "Drop binary to analyze", th->text_primary, 2, 1);
        home_text(g, rect_make(card.x + 20, card.y + 68, card.w - 40, 18),
                  "6 autonomous agents immediately hunt keys, crypto, locks,", th->text_secondary, 1, 1);
        home_text(g, rect_make(card.x + 20, card.y + 88, card.w - 40, 18),
                  "IOCs, obfuscation, dynamic behavior & commit to Chronicle.", th->text_secondary, 1, 1);
        home_text(g, rect_make(card.x + 20, card.y + 116, card.w - 40, 16),
                  "ELF  -  PE / DLL  -  Mach-O / Universal  -  Raw / Firmware", th->accent, 1, 1);
    }
    /* ---- menu action toast, bottom-right above status bar ---- */
    if (app->menu_action[0] && app->ui.time - app->menu_action_t > 2.5)
        app->menu_action[0] = '\0'; /* auto-dismiss */
    if (app->menu_action[0]) {
        char toast[80]; snprintf(toast, sizeof toast, "%s", app->menu_action);
        int tw = gfx_text_width(toast, 1);
        Rect tr = rect_make((float)app->win_w - tw - 36, (float)app->win_h - STATUS_H - 36, (float)tw + 20, 28);
        gfx_fill_rounded(g, tr, th->bg_raised, th->border, 8);
        gfx_text_rect(g, tr, toast, th->text_secondary, 1, 1);
    }
}

/* Keep the filename visible even if its directory does not fit. */
static void confirm_path(App *app, Rect row, const char *label, const char *path) {
    Gfx *g = &app->gfx;
    const char *tail = path;
    int width = (int)row.w - 80;
    gfx_text_rect(g, row, label, app->theme.text_secondary, 1, 0);
    if (gfx_text_width(tail, 1) > width) {
        width -= gfx_text_width("...", 1);
        while (*tail && gfx_text_width(tail, 1) > width) {
            tail++;
            while (((unsigned char)*tail & 0xc0) == 0x80) tail++;
        }
        gfx_text_rect(g, rect_make(row.x + 80, row.y, 32, row.h), "...", app->theme.text_primary, 1, 0);
    }
    gfx_text_rect(g, rect_make(row.x + row.w - width, row.y, (float)width, row.h),
                  tail, app->theme.text_primary, 1, 0);
}

static void draw_confirmation(App *app) {
    PendingChange *change = &app->change;
    ScalpelState *sc = &app->sc;
    Ui *ui = &app->ui;
    Theme *th = &app->theme;
    Gfx *g = &app->gfx;
    bool revert = change->kind == CHANGE_REVERT;
    bool need_path = change->need_path;
    bool save_only = change->kind == CHANGE_SAVE;
    const char *title = revert ? "Revert all patches?"
                      : save_only ? (sc->is_demo ? "Save the demo" : "Save a copy")
                      : change->kind == CHANGE_QUIT ? "Save changes before quitting?"
                      : change->kind == CHANGE_DEMO ? "Save changes before loading the demo?"
                      : "Save changes before opening a file?";
    const char *buttons[] = { "Cancel", revert ? "Revert" : "Discard",
                              need_path && !sc->is_demo ? "Save copy" : "Save" };
    int i, count = revert ? 2 : 3;
    float h = (float)th->control_h;
    float height = 148 + h + (change->kind == CHANGE_OPEN ? 24 : 0) + (need_path ? h + 12 : 0);
    Rect card = rect_make((float)(app->win_w - 552) / 2, (app->win_h - height) / 2, 552, height);
    float x = card.x + 24, y = card.y + 56, w = card.w - 48;
    char detail[96];
    const char *hint = detail;
    if (save_only)
        hint = "The workspace will switch to the new file.";
    else if (revert)
        snprintf(detail, sizeof detail, "This restores %d original byte%s and clears undo history.",
                 sc->npatch, sc->npatch == 1 ? "" : "s");
    else
        snprintf(detail, sizeof detail, "Discarding will remove your changes to %d byte%s.",
                 sc->nunsaved, sc->nunsaved == 1 ? "" : "s");

    gfx_fill_rect(g, rect_make(0, 0, (float)app->win_w, (float)app->win_h), color_gray_a(0, 132));
    gfx_fill_rounded(g, card, th->bg_panel, th->border_strong, th->radius);
    gfx_text_rect(g, rect_make(x, card.y + 20, w, 24), title, th->text_primary, 2, 0);
    confirm_path(app, rect_make(x, y, w, 20), "Editing", sc->is_demo ? "Demo binary" : sc->bin.path);
    if (change->kind == CHANGE_OPEN) {
        y += 24;
        confirm_path(app, rect_make(x, y, w, 20), "Opening", change->path);
    }
    ui_push_id(ui, "unsaved");
    if (need_path) {
        uint32_t id = ui_get_id(ui, "save-path");
        ui->focused = change->choice == CHOICE_PATH ? id : 0;
        ui_set_area(ui, rect_make(x, y + 28, w, h));
        if (ui_path_input(ui, "save-path", change->save_path, sizeof change->save_path,
                          w, sc->is_demo ? "New file path for the demo" : "New file path for a copy",
                          &change->path_invalid))
            change->save_failed = false;
        if (ui->focused == id && !change->activate) change->choice = CHOICE_PATH;
        y += h + 12;
    }
    if (change->save_failed) hint = sc->status;
    if (change->path_invalid) hint = "Enter a single file path shorter than 512 bytes.";
    home_text(g, rect_make(x, y + 28, w, 20), hint,
              change->save_failed ? th->text_primary : th->text_secondary, 1, 0);
    ui_set_area(ui, rect_make(x, card.y + card.h - h - 24, w, h));
    for (i = 0; i < count; i++) {
        float bw = home_btn_w(th, buttons[i]);
        if (i == CHOICE_DISCARD && save_only) continue;
        if (i == CHOICE_SAVE) ui->cursor_x = x + w - bw;
        if (i == CHOICE_DISCARD) ui->cursor_x = x + w - bw - (revert ? 0 : home_btn_w(th, buttons[2]) + th->pad_sm);
        if ((int)change->choice == i)
            gfx_stroke_rounded(g, rect_make(ui->cursor_x - 3, ui->cursor_y - 3, bw + 6, h + 6),
                               th->text_primary, th->radius + 3);
        if (ui_button(ui, buttons[i]) && !change->activate) {
            change->choice = (ChangeChoice)i;
            change->activate = true;
        }
    }
    ui_pop_id(ui);
    if (change->activate) {
        change->activate = false;
        finish_change(app, change->choice);
    }
}

bool app_mcp_toggle(App *app) {
    char err[160];
    if (!app) return false;
    if (app->mcp_srv) {
        mcp_http_stop(app->mcp_srv);
        app->mcp_srv = NULL;
        app->sc.mcp_running = false;
        scalpel_set_status(&app->sc, "MCP Hub stopped");
        scalpel_consolef(&app->sc, "MCP Hub stopped");
        return false;
    }
    if (app->sc.mcp_port <= 0) app->sc.mcp_port = 7777;
    app->mcp_srv = mcp_http_start(app->sc.mcp_port, err, sizeof err);
    if (!app->mcp_srv) {
        scalpel_set_status(&app->sc, "MCP Hub failed: %s", err);
        scalpel_consolef(&app->sc, "MCP Hub failed: %s", err);
        app->sc.mcp_running = false;
        return false;
    }
    app->sc.mcp_port = mcp_http_port(app->mcp_srv);
    app->sc.mcp_running = true;
    scalpel_set_status(&app->sc, "MCP + Chronicle Hub LIVE on http://127.0.0.1:%d/mcp", app->sc.mcp_port);
    scalpel_consolef(&app->sc, "MCP + Chronicle Hub listening on http://127.0.0.1:%d/mcp", app->sc.mcp_port);
    return true;
}

void app_process_collab_cmds(App *app) {
    CollabGuiCmd cmd;
    uint64_t cva = 0;
    if (!app) return;
    app->sc.collab.gui_attached = true;
    app->sc.collab.gui_page = (int)app->page;
    app->sc.collab.gui_cursor_off = app->sc.cursor;
    app->sc.collab.gui_light_mode = app->light_mode;
    if (binary_off_to_va(&app->sc.bin, app->sc.cursor, &cva))
        app->sc.collab.gui_cursor_va = cva;

    while (collab_gui_pop(&app->sc.collab, &cmd)) {
        switch (cmd.kind) {
        case GUI_CMD_GOTO:
            if (cmd.va) scalpel_goto_va(&app->sc, cmd.va);
            break;
        case GUI_CMD_SELECT:
            if (cmd.va) {
                size_t off = 0;
                if (binary_va_to_off(&app->sc.bin, cmd.va, &off)) {
                    scalpel_goto_off(&app->sc, off, true);
                    app->sc.sel_start = off;
                    app->sc.sel_end = off + (size_t)(cmd.len ? cmd.len : 1);
                    if (app->sc.sel_end > app->sc.bin.len) app->sc.sel_end = app->sc.bin.len;
                    app->sc.sel_anchor = off;
                }
            }
            break;
        case GUI_CMD_PAGE:
            if (cmd.ival >= 0 && cmd.ival < PAGE_COUNT) app->page = (Page)cmd.ival;
            break;
        case GUI_CMD_TOAST:
            scalpel_set_status(&app->sc, "[%s] %s", cmd.author[0] ? cmd.author : "agent", cmd.text);
            break;
        case GUI_CMD_THEME:
            if (!strcmp(cmd.text, "light")) app->light_mode = true;
            else if (!strcmp(cmd.text, "dark")) app->light_mode = false;
            else app->light_mode = !app->light_mode;
            apply_color_mode(app);
            break;
        default:
            break;
        }
    }
}

/* ---------------- Command Palette (Ctrl+K / Cmd+K) ---------------- */
typedef struct {
    int  kind;  /* 0=action, 1=function, 2=direct address */
    int  idx;   /* action id or func index */
    char title[128];
    char subtitle[96];
    char hint[24];
} PalItem;

static bool pal_fuzzy(const char *hay, const char *q) {
    if (!q || !q[0]) return true;
    if (!hay || !hay[0]) return false;
    {
        size_t ql = strlen(q), i, j;
        for (i = 0; hay[i]; i++) {
            for (j = 0; j < ql && hay[i + j]; j++)
                if (tolower((unsigned char)hay[i + j]) != tolower((unsigned char)q[j])) break;
            if (j == ql) return true;
        }
    }
    while (*hay && *q) {
        if (tolower((unsigned char)*hay) == tolower((unsigned char)*q)) q++;
        hay++;
    }
    return *q == '\0';
}

static void pal_exec_action(App *app, const PalItem *it) {
    ScalpelState *sc = &app->sc;
    if (it->kind == 1 && it->idx >= 0 && it->idx < sc->nfuncs) {
        scalpel_goto_off(sc, sc->funcs[it->idx].off, true);
        sc->dis_top_off = sc->funcs[it->idx].off;
        app->page = PAGE_WORKSPACE;
        scalpel_set_status(sc, "jumped to %s", sc->funcs[it->idx].name);
        return;
    }
    if (it->kind == 2) {
        if (scalpel_goto_text(sc, app->pal_query)) app->page = PAGE_WORKSPACE;
        return;
    }
    switch (it->idx) {
    case 0:  app->page = PAGE_WORKSPACE; break;
    case 1:  app->page = PAGE_GRAPH; break;
    case 2:  app->page = PAGE_DEOBF; break;
    case 3:  app->page = PAGE_INTEL; sc->intel_subtab = 0; break;
    case 4:  app->page = PAGE_INTEL; sc->intel_subtab = 1; break;
    case 5:  app->page = PAGE_AGENTS; sc->agents_subtab = 0; break;
    case 6:  app->page = PAGE_AGENTS; sc->agents_subtab = 2; break;
    case 7:  app_mcp_toggle(app); break;
    case 8:  menu_do(app, "Auto-Plan Tasks"); break;
    case 9:  menu_do(app, "Chronicle Checkpoint"); break;
    case 10: menu_do(app, "Run Deobfuscation"); break;
    case 11: menu_do(app, "Rename Symbol"); break;
    case 12: menu_do(app, "Set Comment"); break;
    case 13: menu_do(app, "Xrefs Tab"); break;
    case 14: menu_do(app, "Toggle Patch Mode"); break;
    case 15: menu_do(app, "Toggle Bookmark"); break;
    case 16: menu_do(app, "Save Patches"); break;
    case 17: menu_do(app, "Undo Patch"); break;
    case 18: menu_do(app, "Entry Point"); break;
    case 19: menu_do(app, "Light Mode"); break;
    case 20: menu_do(app, "Open..."); break;
    case 21: menu_do(app, "Re-analyze"); break;
    case 22: app->page = PAGE_HELP; break;
    case 23: app->page = PAGE_SETTINGS; break;
    case 24: app->page = PAGE_HOME; break;
    case 25: scalpel_swarm_restart(sc); scalpel_set_status(sc, "restarted 6-agent autonomous swarm"); break;
    case 26: sc->show_swarm_rail = !sc->show_swarm_rail; app->page = PAGE_WORKSPACE; break;
    case 27: {
        uint64_t va = 0;
        EmuTrace tr;
        binary_off_to_va(&sc->bin, sc->cursor, &va);
        if (va && emu_run(&sc->bin, va, 512, NULL, NULL, NULL, &tr)) {
            char msg[160];
            snprintf(msg, sizeof msg, "Emulated 0x%llx: %d steps, %d calls, %d runtime bufs (%s)",
                     (unsigned long long)va, tr.steps_executed, tr.ncalls, tr.nbufs, tr.stop_reason);
            scalpel_consolef(sc, "%s", msg);
            scalpel_set_status(sc, "%s", msg);
            collab_msg_send(&sc->collab, "dyn", "*", "finding", va, msg);
        } else {
            scalpel_set_status(sc, "emulation failed at cursor");
        }
        break;
    }
    default: break;
    }
}

static void draw_command_palette(App *app) {
    static const struct { int id; const char *title, *sub, *hint; } ACTS[] = {
        { 25, "Run / Restart Autonomous Swarm",          "Scout, Hunter, Deobf, Reverser, Emulator, Auditor", "" },
        { 27, "Emulate Function in Sandbox (Dynamic)",   "Run x86-64/ARM64 micro-emulator at cursor VA",      "" },
        { 26, "Toggle Live Discoveries & Swarm Panel",   "Show/hide right-hand swarm dock in Inspect",        "" },
        { 3,  "Decompile Current Function (Pseudocode)", "Code page - C-like pseudocode & profile",           "4" },
        { 4,  "Binary Security Triage & Call Graph",     "Mitigations, packing, priority targets",            "4" },
        { 6,  "Chronicle VCS: Timelines & Time-Travel",  "Branches, commit DAG, 3-way merge",                 "5" },
        { 9,  "Chronicle: Commit Workspace Checkpoint",  "Snapshot patches, renames & findings",              "" },
        { 5,  "Swarm Mission Control & All Findings",    "Live agents, keys/crypto/locks, message bus",       "5" },
        { 7,  "Start / Stop Live MCP HTTP Hub",          "Streamable HTTP + SSE + Chronicle Sync",   "" },
        { 8,  "Auto-Plan Multi-Agent Tasks",             "Generate tasks from binary triage",        "" },
        { 1,  "View Control-Flow Graph (CFG)",           "Layered blocks, branch polarity, minimap", "2" },
        { 10, "Run Deobfuscation Pass",                  "Stack strings, XOR, flattening, hashes",   "3" },
        { 11, "Rename Symbol at Cursor",                 "Propagates to disasm, CFG, pseudocode",    "N" },
        { 12, "Set Inline Comment at Cursor",            "Visible in disasm, pseudocode & MCP",      ";" },
        { 13, "Show Cross-References (Xrefs) at Cursor", "Incoming callers & outgoing refs",         "X" },
        { 14, "Toggle Hex Patch Mode",                   "Type hex digits directly over bytes",      "P" },
        { 15, "Toggle Bookmark at Cursor",               "Pin offset in Bookmarks sidebar",          "B" },
        { 16, "Save Binary Patches",                     "Write patched image to disk",              "Ctrl+S" },
        { 17, "Undo Last Patch",                         "Restore pre-patch bytes",                  "Ctrl+Z" },
        { 18, "Jump to Entry Point",                     "Navigate to binary entry VA",              "" },
        { 20, "Open Binary File...",                     "Focus toolbar path input",                 "Ctrl+O" },
        { 21, "Re-analyze Binary",                       "Refresh strings, functions, xrefs, deobf", "" },
        { 19, "Toggle Light / Dark Theme",               "Switch monochrome light/dark mode",        "" },
        { 0,  "Go to Workspace",                         "Disassembly + Hex + Sidebar",              "1" },
        { 24, "Go to Home",                              "Binary overview & recent files",           "0" },
        { 22, "Keyboard Shortcuts & Help",               "Full shortcuts & CLI reference",           "6" },
        { 23, "Settings & Preferences",                  "UI metrics & MCP port",                    "8" }
    };
    Ui *ui = &app->ui; Gfx *g = &app->gfx; Theme *th = &app->theme;
    ScalpelState *sc = &app->sc;
    PalItem items[12];
    int nitems = 0, i;
    float pw = app->win_w < 600 ? (float)app->win_w - 40.0f : 560.0f;
    float px = ((float)app->win_w - pw) / 2.0f;
    float py = 84.0f;
    float ph;
    Rect card;
    uint32_t qid;

    if (app->pal_query[0] == '0' && (app->pal_query[1] == 'x' || app->pal_query[1] == 'X')) {
        items[nitems].kind = 2; items[nitems].idx = 0;
        snprintf(items[nitems].title, sizeof items[0].title, "Go to address %s", app->pal_query);
        snprintf(items[nitems].subtitle, sizeof items[0].subtitle, "Jump in Disassembly & Hex");
        snprintf(items[nitems].hint, sizeof items[0].hint, "Enter");
        nitems++;
    }
    for (i = 0; i < (int)(sizeof ACTS / sizeof ACTS[0]) && nitems < 10; i++) {
        if (pal_fuzzy(ACTS[i].title, app->pal_query) || pal_fuzzy(ACTS[i].sub, app->pal_query)) {
            items[nitems].kind = 0; items[nitems].idx = ACTS[i].id;
            snprintf(items[nitems].title, sizeof items[0].title, "%s", ACTS[i].title);
            snprintf(items[nitems].subtitle, sizeof items[0].subtitle, "%s", ACTS[i].sub);
            snprintf(items[nitems].hint, sizeof items[0].hint, "%s", ACTS[i].hint);
            nitems++;
        }
    }
    if (sc->loaded && app->pal_query[0]) {
        for (i = 0; i < sc->nfuncs && nitems < 10; i++) {
            if (pal_fuzzy(sc->funcs[i].name, app->pal_query)) {
                items[nitems].kind = 1; items[nitems].idx = i;
                snprintf(items[nitems].title, sizeof items[0].title, "fn  %s", sc->funcs[i].name);
                snprintf(items[nitems].subtitle, sizeof items[0].subtitle, "Function @ 0x%llx (size 0x%llx)",
                         (unsigned long long)sc->funcs[i].addr, (unsigned long long)sc->funcs[i].size);
                snprintf(items[nitems].hint, sizeof items[0].hint, "Jump");
                nitems++;
            }
        }
    }
    if (nitems == 0) app->pal_sel = 0;
    else if (app->pal_sel >= nitems) app->pal_sel = nitems - 1;
    else if (app->pal_sel < 0) app->pal_sel = 0;

    ph = 64.0f + (float)(nitems > 0 ? nitems : 1) * 38.0f + 26.0f;
    card = rect_make(px, py, pw, ph);

    gfx_fill_rect(g, rect_make(0, 0, (float)app->win_w, (float)app->win_h), color_gray_a(0, 120));
    gfx_fill_rounded(g, rect_make(card.x - 2, card.y + 6, card.w + 4, card.h + 4), color_rgba(0,0,0,75), color_rgba(0,0,0,0), 14);
    gfx_glass_panel(g, card, th->radius);

    if (ui->input.pressed && !rect_contains(card, (float)ui->input.mx, (float)ui->input.my)) {
        app->pal_open = false;
        ui->focused = 0;
        return;
    }

    ui_set_area(ui, rect_make(card.x + 14, card.y + 14, card.w - 28, (float)th->control_h));
    ui_push_id(ui, "cmd-pal");
    qid = ui_get_id(ui, "q");
    if (app->pal_focus) { ui->focused = qid; app->pal_focus = false; }
    if (ui_text_input_ph(ui, "q", app->pal_query, sizeof app->pal_query, card.w - 28,
                         "Type a command, page, function name, or 0xVA...")) {
        app->pal_sel = 0;
    }
    ui_pop_id(ui);
    gfx_fill_rect(g, rect_make(card.x + 10, card.y + 54, card.w - 20, 1), th->border);

    for (i = 0; i < nitems; i++) {
        Rect rr = rect_make(card.x + 10, card.y + 60.0f + (float)i * 38.0f, card.w - 20, 34);
        bool hov = rect_contains(rr, (float)ui->input.mx, (float)ui->input.my);
        bool sel = (i == app->pal_sel);
        if (hov) { ui->hot = 1; app->pal_sel = i; sel = true; }
        if (sel) gfx_fill_rounded(g, rr, th->accent_soft, th->accent, 7);
        home_text(g, rect_make(rr.x + 10, rr.y + 2, rr.w - 86, 16), items[i].title,
                  sel ? th->accent : th->text_primary, 1, 0);
        home_text(g, rect_make(rr.x + 10, rr.y + 18, rr.w - 86, 14), items[i].subtitle,
                  th->text_muted, 1, 0);
        if (items[i].hint[0])
            home_text(g, rect_make(rr.x + rr.w - 72, rr.y, 62, rr.h), items[i].hint,
                      sel ? th->accent : th->text_muted, 1, 2);
        if (hov && ui->input.released) {
            app->pal_open = false;
            ui->focused = 0;
            pal_exec_action(app, &items[i]);
            return;
        }
    }
    if (nitems == 0) {
        home_text(g, rect_make(card.x + 20, card.y + 68, card.w - 40, 20),
                  "No matching commands or functions.", th->text_muted, 1, 0);
    }
    home_text(g, rect_make(card.x + 14, card.y + card.h - 20, card.w - 28, 14),
              "Up/Down select  -  Enter execute  -  Esc close", th->text_muted, 1, 1);

    if (ui->input.enter && nitems > 0) {
        PalItem chosen = items[app->pal_sel];
        app->pal_open = false;
        ui->focused = 0;
        pal_exec_action(app, &chosen);
    }
}

void app_draw_frame(App *app) {
    Ui *ui = &app->ui;
    PendingChange *change = &app->change;
    if (change->confirming) {
        /* Draw the current page under the dialog, with no pointer, text,
           or held keys reaching the editor or other page controls. */
        Input live = ui->input;
        ui->input = (Input){ .mx = -1, .my = -1 };
        draw_shell(app);
        ui->input = live;
        draw_confirmation(app);
        ui_draw_tooltip(ui, app->win_w, app->win_h);
        return;
    }
    /* Keep the displayed workspace stable while a decision is pending. */
    if (app->mcp_srv) mcp_http_poll(app->mcp_srv, &app->sc, 0);
    if (app->sc.collab.session_path[0] && ui->time - app->last_session_sync > 0.5) {
        app->last_session_sync = ui->time;
        if (collab_session_sync(&app->sc.collab)) scalpel_sync_func_names(&app->sc);
    }
    /* Advance the autonomous 6-agent RE swarm smoothly every frame! */
    scalpel_swarm_tick(&app->sc, ui->time);
    app_process_collab_cmds(app);
    if (app->pal_open) {
        Input live = ui->input;
        ui->input = (Input){ .mx = -1, .my = -1 };
        draw_shell(app);
        ui->input = live;
        draw_command_palette(app);
        ui_draw_tooltip(ui, app->win_w, app->win_h);
        return;
    }
    if (app->screen == SCREEN_SPLASH) draw_splash(app);
    else draw_shell(app);
    ui_draw_tooltip(ui, app->win_w, app->win_h);
    if (change->kind == CHANGE_NONE) return;
    /* Text input edits the hex buffer during drawing, after SDL events.
       Check for unsaved work here, even if Quit arrived in the same batch. */
    /* The demo has no save target. The Open field may name a completely
       different file, so ask for a separate destination even on Ctrl+S. */
    if (change->kind == CHANGE_SAVE && !app->sc.is_demo) {
        finish_change(app, CHOICE_SAVE);
        if (!change->save_failed) return;
    }
    if (change->kind == CHANGE_REVERT || change->kind == CHANGE_SAVE || app->sc.dirty) {
        change->confirming = true;
        change->return_focus = ui->focused;
        change->need_path = change->save_failed || (app->sc.is_demo && change->kind != CHANGE_REVERT);
        change->choice = change->need_path ? CHOICE_PATH : CHOICE_CANCEL;
        app->menu_open = -1;
        app->menu_action[0] = '\0';
        ui->active = ui->focused = 0;
    } else {
        finish_change(app, CHOICE_DISCARD);
    }
}

/* SDL WINDOWPOS_CENTERED picks the display under the cursor, which can
   strand the window half off-screen; center on the primary display. */
static void center_on_primary(SDL_Window *w, int ww, int hh) {
    SDL_DisplayID id = SDL_GetPrimaryDisplay();
    SDL_Rect r;
    int x = SDL_WINDOWPOS_CENTERED, y = SDL_WINDOWPOS_CENTERED;
    if (id && SDL_GetDisplayBounds(id, &r)) {
        x = r.x + (r.w - ww) / 2;
        y = r.y + (r.h - hh) / 2;
        if (x < r.x) x = r.x;
        if (y < r.y) y = r.y;
    }
    SDL_SetWindowPosition(w, x, y);
}

int app_run(const char *open_path) {
    return app_run_ex(open_path, NULL, 0);
}

int app_run_ex(const char *open_path, const char *session_path, int listen_port) {
    App app;
    memset(&app, 0, sizeof app);
    app.light_mode = true; /* light theme is the default */
    app.theme = scalpel_theme(true);
    /* splash is its own small window; the shell expands it later */
    app.win_w = 340; app.win_h = 210;
    app.running = true;
    app.screen = SCREEN_SPLASH;
    app.page = PAGE_WORKSPACE;
    app.menu_open = -1; app.menu_action[0] = '\0'; app.last_page = -1;
    if ((!open_path || !open_path[0]) && !getenv("SCALPEL_OPEN")) app.page = PAGE_HOME; /* landing page */
    { const char *pg = getenv("SCALPEL_PAGE"); if (!pg) pg = getenv("APP_SHELL_PAGE");
      if (pg && pg[0] >= '0' && pg[0] <= '8') app.page = (Page)(pg[0] - '0'); }
    { const char *lm = getenv("SCALPEL_LIGHT"); if (!lm) lm = getenv("APP_SHELL_LIGHT");
      if (lm && lm[0] == '0') { app.light_mode = false; app.theme = scalpel_theme(false); } }
    { const char *mn = getenv("SCALPEL_MENU"); /* visual-test hook: open dropdown 0-5 at startup */
      if (mn && mn[0] >= '0' && mn[0] <= '5') { app.menu_open = mn[0] - '0'; app.menu_open_t = 0.0; } }
    scalpel_init(&app.sc, open_path);
    if (session_path && session_path[0]) scalpel_set_session(&app.sc, session_path);
    if (listen_port > 0) {
        app.sc.mcp_port = listen_port;
        app_mcp_toggle(&app);
    } else {
        /* Auto-start local MCP Hub in GUI mode so external AI agents can join live! */
        char merr[128];
        app.mcp_srv = mcp_http_start(app.sc.mcp_port > 0 ? app.sc.mcp_port : 7777, merr, sizeof merr);
        if (app.mcp_srv) app.sc.mcp_running = true;
    }
    if (!arena_init(&app.arena, 1024 * 1024)) { LOGE("arena init failed"); scalpel_free(&app.sc); return 1; }
    if (!SDL_Init(SDL_INIT_VIDEO)) { LOGE("SDL_Init: %s", SDL_GetError()); arena_free(&app.arena); scalpel_free(&app.sc); return 1; }
    app.window = SDL_CreateWindow(APP_NAME, app.win_w, app.win_h,
                                  SDL_WINDOW_BORDERLESS | SDL_WINDOW_HIGH_PIXEL_DENSITY);
    if (!app.window) { LOGE("SDL_CreateWindow: %s", SDL_GetError()); SDL_Quit(); arena_free(&app.arena); scalpel_free(&app.sc); return 1; }
    center_on_primary(app.window, app.win_w, app.win_h);
    SDL_StartTextInput(app.window);
    app.gfx.theme = app.theme;
    {
        int pw = 0, ph = 0;
        SDL_GetWindowSizeInPixels(app.window, &pw, &ph);
        app.gfx.pixel_scale = app.win_w > 0 && pw > 0 ? (float)pw / (float)app.win_w : 1.0f;
        LOGI("pixel density %.2fx (%dx%d device px)", (double)app.gfx.pixel_scale, pw, ph);
    }
    if (!gfx_gpu_init(&app.gfx, app.window)) { LOGE("GPU init failed"); SDL_DestroyWindow(app.window); SDL_Quit(); arena_free(&app.arena); return 1; }
    platform_round_corners(app.window, 18);
    if (!gfx_load_font(&app.gfx)) { LOGE("compiled-in font failed"); gfx_free_font(&app.gfx); gfx_gpu_shutdown(&app.gfx); SDL_DestroyWindow(app.window); SDL_Quit(); arena_free(&app.arena); return 1; }
    ui_init(&app.ui, &app.gfx);
    LOGI("%s v%s starting (%dx%d)", APP_NAME, APP_VERSION, app.win_w, app.win_h);
    {
        double start = time_seconds(); double splash_start = start;
        Input in; memset(&in, 0, sizeof in);
        while (app.running) {
            double frame_start = time_seconds();
            app_poll_input(&app, &in);
            /* keep theme copies in sync (Settings mutates app.theme) */
            app.gfx.theme = app.theme; app.ui.th = &app.gfx.theme;
            if (app.screen == SCREEN_SPLASH) app.splash_t = frame_start - splash_start;
            if (app.screen == SCREEN_SHELL && !app.shell_sized) {
                app.shell_sized = 1;
                app.win_w = 1280; app.win_h = 800;
                SDL_SetWindowBordered(app.window, true);
                SDL_SetWindowTitle(app.window, APP_NAME);
                SDL_SetWindowResizable(app.window, true);
                platform_round_corners(app.window, 0);
                platform_titlebar_blend(app.window, ((uint32_t)app.theme.bg_panel.r << 16) | ((uint32_t)app.theme.bg_panel.g << 8) | app.theme.bg_panel.b);
                SDL_SetWindowMinimumSize(app.window, 900, 560);
                SDL_SetWindowSize(app.window, app.win_w, app.win_h);
                center_on_primary(app.window, app.win_w, app.win_h);
                SDL_RaiseWindow(app.window);
            }
            if (app.screen == SCREEN_SPLASH) (void)gfx_prewarm(&app.gfx, 12);
            if (app.screen == SCREEN_SHELL) gfx_make_backdrop(&app.gfx, app.win_w, app.win_h);
            gfx_frame_begin(&app.gfx, app.win_w, app.win_h);
            ui_begin_frame(&app.ui, &in, frame_start - start);
            app_draw_frame(&app);
            ui_end_frame(&app.ui);
            gfx_present(&app.gfx);
        }
    }
    if (app.mcp_srv) { mcp_http_stop(app.mcp_srv); app.mcp_srv = NULL; }
    SDL_StopTextInput(app.window);
    gfx_free_font(&app.gfx);
    gfx_gpu_shutdown(&app.gfx);
    SDL_DestroyWindow(app.window);
    SDL_Quit();
    arena_free(&app.arena);
    scalpel_free(&app.sc);
    LOGI("clean exit");
    return 0;
}
