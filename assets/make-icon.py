#!/usr/bin/env python3
"""Draws the Cipher Watch Windows icon (same mark as the Mac edition) and writes,
next to this script: icon-64.rgba, app.ico, store-logo.png, icon-preview.png,
icon-preview-32.png.

Mark: a white eye whose pupil is a keyhole. Three shapes on a flat ink-violet
tile. Needs Pillow.   python3 assets/make-icon.py
"""
import os
import struct
from io import BytesIO

from PIL import Image, ImageChops, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
TILE = (0x4A, 0x3B, 0xA6, 255)
MARK = (255, 255, 255, 255)
SS = 2
N = 1024


def draw(rounded=True, span=1.0):
    """The tile at 1024 px. `span` scales the mark (the full-bleed logo uses less)."""
    size = N * SS
    s = lambda v: int(round(v * SS))
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    if rounded:
        d.rounded_rectangle([0, 0, size - 1, size - 1], radius=s(225), fill=TILE)
    else:
        d.rectangle([0, 0, size, size], fill=TILE)
    cx = cy = 512
    k = span
    half_w, half_h = 310 * k, 196 * k
    r = (half_w ** 2 + half_h ** 2) / (2 * half_h)
    top = Image.new("L", (size, size), 0)
    ImageDraw.Draw(top).ellipse([s(cx - r), s(cy - half_h), s(cx + r), s(cy - half_h + 2 * r)], fill=255)
    bot = Image.new("L", (size, size), 0)
    ImageDraw.Draw(bot).ellipse([s(cx - r), s(cy + half_h - 2 * r), s(cx + r), s(cy + half_h)], fill=255)
    img.paste(Image.new("RGBA", (size, size), MARK), (0, 0), ImageChops.multiply(top, bot))
    # Keyhole in the tile colour: round head, tapered stem; centred on the eye.
    hr, hy = 74 * k, cy - 34 * k
    d.ellipse([s(cx - hr), s(hy - hr), s(cx + hr), s(hy + hr)], fill=TILE)
    d.polygon([(s(cx - 33 * k), s(hy + 22 * k)), (s(cx + 33 * k), s(hy + 22 * k)),
               (s(cx + 58 * k), s(cy + 112 * k)), (s(cx - 58 * k), s(cy + 112 * k))], fill=TILE)
    return img.resize((N, N), Image.LANCZOS)


def main():
    master = draw()
    at = lambda px: master.resize((px, px), Image.LANCZOS)
    at(256).save(os.path.join(HERE, "icon-preview.png"))
    at(32).save(os.path.join(HERE, "icon-preview-32.png"))
    with open(os.path.join(HERE, "icon-64.rgba"), "wb") as f:
        f.write(at(64).tobytes())
    draw(rounded=False, span=0.85).resize((1080, 1080), Image.LANCZOS).save(os.path.join(HERE, "store-logo.png"))
    sizes = [16, 24, 32, 48, 64, 128, 256]
    pngs = []
    for px in sizes:
        b = BytesIO()
        at(px).save(b, "PNG")
        pngs.append(b.getvalue())
    out = struct.pack("<HHH", 0, 1, len(sizes))
    off = 6 + 16 * len(sizes)
    for px, p in zip(sizes, pngs):
        dim = 0 if px >= 256 else px
        out += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(p), off)
        off += len(p)
    with open(os.path.join(HERE, "app.ico"), "wb") as f:
        f.write(out + b"".join(pngs))


if __name__ == "__main__":
    main()
