/* app_platform.h - native window shaping. First-party.
   Rounds the OUTER window corners (SDL_GPU cannot claim transparent
   windows, so the shape must come from the OS window itself).
   radius_px > 0 rounds, 0 restores the square shape.
   macOS: NSWindow layer. Windows: window region. Others: no-op
   (most Linux compositors round bordered windows themselves). */
#ifndef APP_PLATFORM_H
#define APP_PLATFORM_H

#include <SDL3/SDL.h>
#include <stdint.h>

void platform_round_corners(SDL_Window *win, int radius_px);
/* Tint the native title bar to the shell's top surface color so it
   blends exactly. rgb is packed 0xRRGGBB (packed so this header
   needs no app types - AppKit defines its own Rect).
   macOS: window background + transparent titlebar.
   Windows: DWM caption color. Others: no-op. */
void platform_titlebar_blend(SDL_Window *win, uint32_t rgb);

#endif
