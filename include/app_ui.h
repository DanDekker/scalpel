/* app_ui.h - drawing + immediate-mode UI. First-party C99.
   The ONLY platform dependency is SDL3 (window/input/surface).
   Everything above that - layout, widgets, text - is ours. */
#ifndef APP_UI_H
#define APP_UI_H

#include "app_types.h"
#include "app_theme.h"
#include <SDL3/SDL.h>

/* --- gfx primitives (implemented in app_ui.c) --- */
#include "font.h"
#define GFX_GLYPH_CACHE 1024
typedef struct {
    uint16_t gid; int em64;
    float u0, v0, u1, v1; int page; /* glyph atlas region */
    int x, y, w, h; /* device px */
} GlyphTex;
typedef struct {
    SDL_GPUDevice *dev; Theme theme;
    FontFace face; bool face_ok;
    float pixel_scale; /* device px per logical px (HiDPI) */
    GlyphTex glyphs[GFX_GLYPH_CACHE]; int glyph_count;
    int warm_pos; /* prewarm cursor: glyphs rasterized during splash */
    void *gpu; /* GpuState, owned by app_ui.c */
    int view_w, view_h; /* logical viewport for this frame */
} Gfx;
bool gfx_gpu_init(Gfx *g, SDL_Window *win);
void gfx_gpu_shutdown(Gfx *g);
void gfx_frame_begin(Gfx *g, int w, int h);
void gfx_present(Gfx *g);
void gfx_make_backdrop(Gfx *g, int w, int h); /* (re)build blurred canvas */
void gfx_invalidate_backdrop(Gfx *g); /* force backdrop rebuild next frame (theme change) */
bool gfx_load_font(Gfx *g); /* decode compiled-in face */
int gfx_prewarm(Gfx *g, int budget); /* rasterize `budget` glyphs; returns remaining */
void gfx_free_font(Gfx *g);
void gfx_invalidate_glyphs(Gfx *g); /* drop atlas (face kept); call on DPI change */
void gfx_set_color(Gfx *g, Color c);
void gfx_clear(Gfx *g, Color c);
void gfx_fill_rect(Gfx *g, Rect r, Color c);
void gfx_stroke_rect(Gfx *g, Rect r, Color c, int width);
void gfx_fill_rounded(Gfx *g, Rect r, Color fill, Color border, int radius);
void gfx_glass_panel(Gfx *g, Rect r, int radius); /* liquid-glass surface */
void gfx_stroke_rounded(Gfx *g, Rect r, Color c, int radius); /* 1px rounded outline */
void gfx_canvas(Gfx *g, int w, int h);            /* lit gradient backdrop */
void gfx_line(Gfx *g, int x0, int y0, int x1, int y1, Color c);
int  gfx_text_width(const char *s, int scale);   /* px */
int  gfx_text_height(int scale);
void gfx_text(Gfx *g, int x, int y, const char *s, Color c, int scale);
void gfx_text_rect(Gfx *g, Rect r, const char *s, Color c, int scale, int align); /* 0L 1C 2R */
void gfx_logo_mark(Gfx *g, int cx, int cy, int size, Color fg, Color bg);

/* --- input snapshot for one frame --- */
typedef struct {
    int mx, my;
    bool down, pressed, released;   /* left button */
    bool r_pressed, r_released;     /* right button (context menus) */
    int wheel;
    const bool *keys;   /* SDL_GetKeyboardState snapshot */
    SDL_Keymod mods;    /* modifier state snapshot (Ctrl/Alt/Shift/GUI) */
    char text[512]; int text_len;    /* one complete workspace path */
    bool text_overflow, paste, clear_field;
    int backspace, enter, tab;
} Input;

typedef enum {
    UI_CUR_DEFAULT = 0,
    UI_CUR_HAND,
    UI_CUR_IBEAM,
    UI_CUR_RESIZE_EW,
    UI_CUR_RESIZE_NS
} UiCursor;

/* --- immediate-mode context --- */
#define UI_MAX_ID_DEPTH 16
#define UI_MAX_ANIM 64
/* minimum click target (px) - applies to every widget / custom hit-test */
#define UI_HIT_MIN 24.0f
typedef struct {
    Gfx *gfx;
    Input input;
    Theme *th;
    uint32_t id_stack[UI_MAX_ID_DEPTH]; int id_depth;
    uint32_t hot, active, focused;
    uint32_t anim_id[UI_MAX_ANIM]; float anim_v[UI_MAX_ANIM]; int anim_count;
    float cursor_x, cursor_y;   /* layout cursor (content coords) */
    float area_x, area_y, area_w; /* current layout area */
    float row_h;
    int frame;
    double time;
    double prev_time;   /* for frame-rate-independent animation */
    float dt;           /* seconds since previous frame, clamped */
    double key_time;    /* last keyboard-repeat nudge (sliders) */
    bool key_held;      /* an arrow key was down last frame */
    double anim_stamp[UI_MAX_ANIM]; /* last frame each anim slot was used (LRU) */
    UiCursor cursor_kind; /* preferred system cursor this frame */
    char tooltip[192];    /* deferred floating tooltip drawn last on top */
    float tooltip_x, tooltip_y;
} Ui;

void ui_init(Ui *ui, Gfx *gfx);
void ui_begin_frame(Ui *ui, const Input *in, double t);
void ui_end_frame(Ui *ui);
/* Set a floating tooltip for this frame (drawn on top via ui_draw_tooltip). */
void ui_tooltip(Ui *ui, const char *text);
void ui_tooltip_at(Ui *ui, float x, float y, const char *text);
void ui_draw_tooltip(Ui *ui, int win_w, int win_h);
void ui_set_cursor(Ui *ui, UiCursor cur);

void ui_push_id(Ui *ui, const char *label);
void ui_pop_id(Ui *ui);
uint32_t ui_get_id(Ui *ui, const char *label);

/* layout */
void ui_set_area(Ui *ui, Rect area);
/* Rect inflated to at least UI_HIT_MIN in both axes, centred on `r`.
   Use for hit-testing only - never draw with it. */
Rect ui_hit_rect(Rect r);
void ui_cursor_to(Ui *ui, float x, float y);
void ui_newline(Ui *ui, float h);
void ui_advance(Ui *ui, float h); /* cursor to next row, exactly h px */
void ui_spacer(Ui *ui, float h);
void ui_same_line(Ui *ui, float w); /* reserve w, stay on row */
Rect ui_alloc(Ui *ui, float w, float h); /* advance cursor, return rect */

/* widgets - all return true on activation/change this frame */
void ui_heading(Ui *ui, const char *s);
void ui_section(Ui *ui, const char *s); /* small muted group label */
void ui_label(Ui *ui, const char *s);
void ui_label_color(Ui *ui, const char *s, Color c);
void ui_separator(Ui *ui);
bool ui_button(Ui *ui, const char *label);            /* subtle */
bool ui_button_primary(Ui *ui, const char *label);    /* white fill */
bool ui_button_ghost(Ui *ui, const char *label);      /* border only */
bool ui_checkbox(Ui *ui, const char *label, bool *v);
bool ui_toggle(Ui *ui, const char *label, bool *v);
bool ui_slider_float(Ui *ui, const char *label, float *v, float lo, float hi);
bool ui_slider_int(Ui *ui, const char *label, int *v, int lo, int hi);
void ui_progress(Ui *ui, float fraction, const char *label); /* 0..1 */
bool ui_text_input(Ui *ui, const char *id, char *buf, size_t cap);
bool ui_text_input_w(Ui *ui, const char *id, char *buf, size_t cap, float w); /* explicit width px */
bool ui_text_input_ph(Ui *ui, const char *id, char *buf, size_t cap, float w, const char *placeholder); /* with hint text */
/* Path edits are accepted in full. Block submission after rejected input
   until the user corrects it. Pasting replaces the entire path. */
bool ui_path_input(Ui *ui, const char *id, char *buf, size_t cap, float w,
                   const char *placeholder, bool *invalid);
bool ui_radio(Ui *ui, const char *label, bool selected); /* click selects */
bool ui_segmented(Ui *ui, const char *id, const char **options, int count, int *index);
void ui_badge(Ui *ui, const char *text);
float ui_anim(Ui *ui, uint32_t id, float target); /* eased 0..1 state */
bool ui_nav_item(Ui *ui, const char *label, bool selected);
bool ui_nav_tab(Ui *ui, const char *label, bool selected); /* horizontal top-bar pill */
void ui_panel_begin(Ui *ui, Rect r, const char *title);
void ui_panel_end(Ui *ui);
void ui_draw_swatch(Ui *ui, Color c, const char *name, const char *hex);

#endif
