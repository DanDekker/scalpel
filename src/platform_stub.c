/* platform_stub.c - window rounding no-op (Linux/other).
   Bordered windows are rounded by most compositors; the borderless
   splash stays square there. */
#include "app_platform.h"

void platform_round_corners(SDL_Window *win, int radius_px) {
    (void)win; (void)radius_px;
}
void platform_titlebar_blend(SDL_Window *win, uint32_t rgb) {
    (void)win; (void)rgb;
}
