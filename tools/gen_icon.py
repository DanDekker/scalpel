#!/usr/bin/env python3
"""Generate the macOS iconset from the shell's nested-squares mark.
Run: python3 tools/gen_icon.py  (then `make app` assembles the .icns)
Design: dark rounded tile (gray 18), white nested squares + solid core,
matching gfx_logo_mark. Monochrome only."""
from PIL import Image, ImageDraw
import pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "tools" / "AppIcon.iconset"
SIZES = [(16, "icon_16x16.png"), (32, "icon_16x16@2x.png"),
         (32, "icon_32x32.png"), (64, "icon_32x32@2x.png"),
         (128, "icon_128x128.png"), (256, "icon_128x128@2x.png"),
         (256, "icon_256x256.png"), (512, "icon_256x256@2x.png"),
         (512, "icon_512x512.png"), (1024, "icon_512x512@2x.png")]

def render(px: int) -> Image.Image:
    # draw at 4x then downscale for clean edges
    S = px * 4
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # macOS icon grid: tile inset ~10% with big corner radius
    m = int(S * 0.098)
    d.rounded_rectangle([m, m, S - m, S - m], radius=int(S * 0.225),
                        fill=(18, 18, 18, 255), outline=(62, 62, 62, 255), width=max(2, S // 256))
    # nested squares: outer ring, inner ring, solid core (as gfx_logo_mark)
    c = S / 2
    size = S * 0.52
    w = max(3, int(S * 0.018))
    for frac in (0.5, 0.30):
        h = size * frac
        d.rectangle([c - h, c - h, c + h, c + h], outline=(245, 245, 245, 255), width=w)
    h = size * 0.13
    d.rectangle([c - h, c - h, c + h, c + h], fill=(245, 245, 245, 255))
    return img.resize((px, px), Image.LANCZOS)

def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for px, name in SIZES:
        render(px).save(OUT / name)
    print(f"wrote {len(SIZES)} icon PNGs to {OUT}")

if __name__ == "__main__":
    main()
