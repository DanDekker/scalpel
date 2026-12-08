/* platform_cocoa.m - macOS window rounding via NSWindow layer.
   The Metal layer is clipped by its own cornerRadius, so the GPU
   swapchain needs no alpha. Also gives the splash a real shadow. */
#import <AppKit/AppKit.h>
#include "app_platform.h"

void platform_round_corners(SDL_Window *win, int radius_px) {
    SDL_PropertiesID props = SDL_GetWindowProperties(win);
    NSWindow *nswin = (__bridge NSWindow *)SDL_GetPointerProperty(
        props, SDL_PROP_WINDOW_COCOA_WINDOW_POINTER, NULL);
    if (!nswin) return;
    if (radius_px > 0) {
        nswin.opaque = NO;
        nswin.backgroundColor = [NSColor clearColor];
        nswin.hasShadow = YES;
        nswin.contentView.wantsLayer = YES;
        nswin.contentView.layer.cornerRadius = (CGFloat)radius_px;
        nswin.contentView.layer.masksToBounds = YES;
    } else {
        nswin.contentView.layer.cornerRadius = 0;
        nswin.contentView.layer.masksToBounds = NO;
        nswin.opaque = YES;
        nswin.hasShadow = NO;
        /* undo splash transparency (blend is applied separately) */
        nswin.backgroundColor = [NSColor windowBackgroundColor];
        nswin.titlebarAppearsTransparent = NO;
    }
}

void platform_titlebar_blend(SDL_Window *win, uint32_t rgb) {
    SDL_PropertiesID props = SDL_GetWindowProperties(win);
    NSWindow *nswin = (__bridge NSWindow *)SDL_GetPointerProperty(
        props, SDL_PROP_WINDOW_COCOA_WINDOW_POINTER, NULL);
    int r = (int)((rgb >> 16) & 0xFF), g = (int)((rgb >> 8) & 0xFF), b = (int)(rgb & 0xFF);
    int lum;
    if (!nswin) return;
    lum = (r + g + b) / 3;
    /* transparent titlebar lets the window background show through it,
       so title bar and shell surface become one continuous tone */
    nswin.titlebarAppearsTransparent = YES;
    nswin.backgroundColor = [NSColor colorWithSRGBRed:(CGFloat)r / 255.0
                                                green:(CGFloat)g / 255.0
                                                 blue:(CGFloat)b / 255.0 alpha:1.0];
    nswin.opaque = YES;
    /* window appearance drives title text + traffic-light rendering:
       a light shell needs Aqua or the title stays white-on-white */
    nswin.appearance = [NSAppearance appearanceNamed:
        lum > 128 ? NSAppearanceNameAqua : NSAppearanceNameDarkAqua];
}
