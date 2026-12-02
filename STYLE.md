# Style — Monochrome System

One rule: **every color is a near-neutral gray**. The dark ramp is
strict (`R == G == B`); light-mode whites carry a slight warm tint
(`R >= G >= B` by a few counts). Accent is white on black. To change
the look of every future app, edit only
[include/app_theme.h](include/app_theme.h) and reload the
**Palette** page to judge it.

## Ramp (defaults)

| Token | Hex | Use |
|---|---|---|
| `bg_canvas` | `#0B0B0B` | Window background (bottom of gradient) |
| `bg_panel` | `#121212` | Menu bar, title bar, cards (top of gradient) |
| `bg_raised` | `#191919` | Inputs, subtle buttons |
| `bg_hover` | `#212121` | Hover |
| `bg_active` | `#2C2C2C` | Pressed / selected nav |
| `border` | `#1D1D1D` | Hairlines, slider tracks (one tone) |
| `border_strong` | `#3E3E3E` | Focus, ghost buttons |
| `text_primary` | `#F2F2F2` | Headings, values |
| `text_secondary` | `#A8A8A8` | Body |
| `text_muted` | `#6E6E6E` | Captions, placeholders |
| `fill_primary` | `#F2F2F2` | Primary button, toggle-on, progress |
| `text_inverse` | `#0A0A0A` | Text on white fills |

`gray_step(0..10)` gives an even 0→255 ramp for data-viz style fills.

Light mode (`theme_light()`, toggled in Settings → Appearance)
mirrors the ramp: canvas `#EFEAE2`, panel `#FAF7F0`, raised
`#FFFDF8`, text near-black. Same structure, warmer whites.

## Metrics

| Token | Default | Notes |
|---|---|---|
| `radius` / `radius_sm` | 10 / 8 | Set 0 for a sharp, technical look |
| `pad_sm/md/lg` | 8 / 12 / 24 | Spacing scale — use only these |
| `gap` | 8 | Vertical rhythm between widgets |
| `control_h` | 32 | Buttons and inputs share one height |
| `font_scale` | 2 | UI text (em 19px) |
| `title_scale` | 3 | Headings (em 30px) |

All metrics sit on a 4px grid. Corner segments scale with radius,
strokes are true 1px ring meshes, glyphs snap to device pixels, and
animation runs on real frame time — alignment holds at any DPI and
any refresh rate.

## Type

The compiled-in face ([app_font_blob.h](include/app_font_blob.h)),
converted from `fonts/JetBrainsMono-Regular.ttf` via
`tools/ttf_to_fnt1.py`: vector outlines rasterized with analytic
anti-aliased coverage, real advances and pair kerning.
Text scales are em 13 / 19 / 30 px for body / UI / headings, rendered
at full device density into a GPU glyph atlas (SDL_GPU, one draw batch).

## Logo mark

Nested squares drawn in code (`gfx_logo_mark`) — outer ring, inner
ring, solid core. Works at splash size (72px) and sidebar size (28px)
with no asset pipeline. Replace the geometry in one place to rebrand.

## Tuning loop (how we'll iterate)

1. `make run`, open **Palette** and **Settings**.
2. Drag radius / font scale live; note what feels right.
3. Tell me the direction (darker? sharper? airier?) — I change
   `theme_default()` and the demo re-skins everywhere at once.
4. Once locked, the values are the house style for every new app.
