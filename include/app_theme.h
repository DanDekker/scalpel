/* app_theme.h - theme. THE file to restyle every app.
   Proprietary first-party C99. Edit values here; all UI follows.
   Base palette is a strict grayscale ramp (R==G==B). Color is used
   sparingly and semantically only: accent = primary/active/focus,
   ok = recovered/resolved/success, warn = junk/suspicious,
   danger = modified/anti-debug/error. Never decoration. */
#ifndef APP_THEME_H
#define APP_THEME_H

#include "app_types.h"

typedef struct {
    /* surfaces, darkest -> lightest */
    Color bg_canvas;     /* window background */
    Color bg_panel;      /* cards, sidebar */
    Color bg_raised;     /* raised controls, inputs */
    Color bg_hover;
    Color bg_active;
    Color bg_inverse;    /* white fills (primary button, logo) */
    /* lines */
    Color border;
    Color border_strong;
    /* text */
    Color text_primary;
    Color text_secondary;
    Color text_muted;
    Color text_inverse;  /* text on bg_inverse */
    Color text_disabled;
    /* control fills */
    Color fill_primary;
    Color fill_primary_hover;
    Color fill_primary_active;
    /* semantic accents: color carries meaning, never decoration */
    Color accent;        /* primary / active / focus */
    Color accent_hover;
    Color accent_soft;   /* translucent accent wash (selection, tabs) */
    Color on_accent;     /* text/icons on accent fills */
    Color danger;        /* modified bytes, anti-debug, errors */
    Color warn;          /* junk, opaque, high entropy */
    Color ok;            /* recovered strings, resolved hashes, saved */
    Color track;         /* slider/progress track */
    Color thumb;
    Color selection;
    /* metrics */
    int radius;          /* corner radius, px (0 = sharp) */
    int radius_sm;
    int border_width;
    int pad_sm;          /* 8  */
    int pad_md;          /* 16 */
    int pad_lg;          /* 24 */
    int gap;             /* vertical gap between widgets */
    int control_h;       /* default button/input height */
    int font_scale;      /* bitmap font scale: 1 or 2 */
    int title_scale;
} Theme;

/* Default monochrome ramp. Grays chosen for contrast on black:
   canvas #0B0B0B, panel #131313, raised #1C1C1C, border #2A2A2A,
   text #F2F2F2 / #A8A8A8 / #6E6E6E. */
static inline Theme theme_default(void) {
    Theme t;
    /* ONE ramp, even steps: canvas 11 -> panel 18 -> raised 25 ->
       border/track 29 -> hover 33 -> active 44. Nothing else invents
       a gray; every surface is one of these named steps. */
    t.bg_canvas   = color_gray(11);
    t.bg_panel    = color_gray(18);
    t.bg_raised   = color_gray(25);
    t.bg_hover    = color_gray(33);
    t.bg_active   = color_gray(44);
    t.bg_inverse  = color_gray(245);
    t.border      = color_gray(29);
    t.border_strong = color_gray(62);
    t.text_primary   = color_gray(242);
    t.text_secondary = color_gray(168);
    t.text_muted     = color_gray(110);
    t.text_inverse   = color_gray(10);
    t.text_disabled  = color_gray(82);
    t.fill_primary       = color_rgb(84, 150, 255);   /* == accent */
    t.fill_primary_hover = color_rgb(110, 170, 255);
    t.fill_primary_active = color_rgb(64, 130, 240);
    t.accent       = color_rgb(84, 150, 255);
    t.accent_hover = color_rgb(110, 170, 255);
    t.accent_soft  = color_rgba(84, 150, 255, 52);
    t.on_accent    = color_rgb(255, 255, 255);
    t.danger = color_rgb(242, 109, 109);
    t.warn   = color_rgb(245, 178, 66);
    t.ok     = color_rgb(74, 205, 140);
    t.track  = color_gray(29); /* == border: one tone for lines and tracks */
    t.thumb  = color_gray(242);
    t.selection = color_rgba(84, 150, 255, 64); /* accent wash */
    /* metrics on a 4px grid only - every pad/gap/height is a
       multiple of 4, so rows and columns always land aligned */
    t.radius = 10; t.radius_sm = 8; t.border_width = 1;
    t.pad_sm = 8; t.pad_md = 12; t.pad_lg = 24;
    t.gap = 8; t.control_h = 32;
    t.font_scale = 2; t.title_scale = 3;
    return t;
}

/* Light mode: the same ramp, mirrored. Structure is identical -
   panel lighter than canvas, raised is the lightest surface, and
   primary fills go near-black. Whites carry a slight warm tint
   (R >= G >= B by a few counts); darks and text stay neutral.
   Metrics match the dark theme; the caller preserves live slider
   tweaks on top. */
static inline Theme theme_light(void) {
    Theme t = theme_default();
    t.bg_canvas   = color_rgb(239, 234, 226);
    t.bg_panel    = color_rgb(250, 247, 240);
    t.bg_raised   = color_rgb(255, 253, 248);
    t.bg_hover    = color_rgb(237, 232, 222);
    t.bg_active   = color_rgb(222, 216, 203);
    t.bg_inverse  = color_gray(17);
    t.border      = color_rgb(218, 212, 199);
    t.border_strong = color_gray(160);
    t.text_primary   = color_gray(18);
    t.text_secondary = color_gray(92);
    t.text_muted     = color_gray(138);
    t.text_inverse   = color_rgb(255, 253, 248);
    t.text_disabled  = color_gray(170);
    t.fill_primary       = color_rgb(37, 99, 235);   /* == accent */
    t.fill_primary_hover = color_rgb(59, 130, 246);
    t.fill_primary_active = color_rgb(29, 78, 216);
    t.accent       = color_rgb(37, 99, 235);
    t.accent_hover = color_rgb(59, 130, 246);
    t.accent_soft  = color_rgba(37, 99, 235, 36);
    t.on_accent    = color_rgb(255, 255, 255);
    t.danger = color_rgb(200, 45, 40);
    t.warn   = color_rgb(176, 116, 8);
    t.ok     = color_rgb(18, 130, 74);
    t.track  = color_rgb(218, 212, 199); /* == border */
    t.thumb  = color_gray(17);
    t.selection = color_rgba(37, 99, 235, 44); /* accent wash */
    return t;
}

/* Named grays for the Palette page and ad-hoc use. */
static inline Color gray_step(int step) { /* 0..10 -> 0,26,51,...255 */
    if (step < 0) step = 0; if (step > 10) step = 10;
    return color_gray((uint8_t)(step * 255 / 10));
}

#endif
