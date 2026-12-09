/* platform_win.c - Windows window rounding via window region. */
#include "app_platform.h"
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dwmapi.h>

void platform_round_corners(SDL_Window *win, int radius_px) {
    HWND hwnd = (HWND)SDL_GetPointerProperty(
        SDL_GetWindowProperties(win), SDL_PROP_WINDOW_WIN32_HWND_POINTER, NULL);
    int w = 0, h = 0;
    if (!hwnd) return;
    if (radius_px <= 0) { SetWindowRgn(hwnd, NULL, TRUE); return; }
    SDL_GetWindowSizeInPixels(win, &w, &h);
    if (w <= 0 || h <= 0) return;
    {
        HRGN rgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, radius_px * 2, radius_px * 2);
        if (rgn) SetWindowRgn(hwnd, rgn, TRUE);
    }
}
void platform_titlebar_blend(SDL_Window *win, uint32_t rgb) {
    HWND hwnd = (HWND)SDL_GetPointerProperty(
        SDL_GetWindowProperties(win), SDL_PROP_WINDOW_WIN32_HWND_POINTER, NULL);
    COLORREF cref, tref;
    const int DWMWA_CAPTION_COLOR_ID = 35; /* DWMWA_CAPTION_COLOR */
    const int DWMWA_TEXT_COLOR_ID = 36;    /* DWMWA_TEXT_COLOR */
    int lum;
    if (!hwnd) return;
    lum = (int)(((rgb >> 16) & 0xFF) + ((rgb >> 8) & 0xFF) + (rgb & 0xFF)) / 3;
    cref = RGB((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
    /* caption text flips with the shell tone, same rule as macOS */
    tref = lum > 128 ? RGB(18, 18, 18) : RGB(242, 242, 242);
    /* dwmapi is delay-linked by the OS loader path used by SDL apps;
       callers link -ldwmapi on Windows (see Makefile PLAT_LIBS). */
    DwmSetWindowAttribute(hwnd, (DWORD)DWMWA_CAPTION_COLOR_ID, &cref, sizeof cref);
    DwmSetWindowAttribute(hwnd, (DWORD)DWMWA_TEXT_COLOR_ID, &tref, sizeof tref);
}
#else
void platform_round_corners(SDL_Window *win, int radius_px) { (void)win; (void)radius_px; }
void platform_titlebar_blend(SDL_Window *win, uint32_t rgb) { (void)win; (void)rgb; }
#endif
