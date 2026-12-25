/* scalpel_ui.h - SDL-facing workspace drawing + keyboard routing.
   Included by app_app.c after app_app.h; implemented in scalpel_ui.c. */
#ifndef SCALPEL_UI_H
#define SCALPEL_UI_H

#include "app_app.h"

/* Draw the full RE workspace inside `area` (below toolbar, above status bar). */
void scalpel_draw_workspace(App *app, Rect area);
void scalpel_sync_title(App *app); /* window title from loaded file; call every frame */
/* Draw the control-flow graph page inside `area`. */
void scalpel_draw_graph(App *app, Rect area);
/* Draw the deobfuscation page inside `area`. */
void scalpel_draw_deobf(App *app, Rect area);
/* Draw the intelligence & structured pseudocode page inside `area`. */
void scalpel_draw_intel(App *app, Rect area);
/* Draw the multi-agent swarm & Chronicle spacetime VCS page inside `area`. */
void scalpel_draw_agents(App *app, Rect area);
/* Discrete key events from poll_input (SDL scancode + SDL_Keymod bits).
   Returns true when the key was consumed by the workspace. */
bool scalpel_on_key(App *app, int scancode, int mods_bits, bool repeat);
/* Per-frame held-key handling (arrow repeat for the focused pane).
   Call once per frame while PAGE_WORKSPACE is shown. */
void scalpel_on_held_keys(App *app);
/* Let text fields claim this frame's input before editing any bytes. */
void scalpel_on_hex_input(App *app);
/* Toolbar helpers shared with app_app.c (focus flags + open/save). */
void scalpel_toolbar_open(App *app);
void scalpel_toolbar_save(App *app);

#endif
