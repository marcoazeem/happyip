# Builds HappyIP's rounded icons from assets/icon-source.png:
#   assets/icon-macos.png       1024 px, macOS shape: the art on an Apple-style
#                               squircle (superellipse) in the 824 px grid, with
#                               a soft shadow, as macOS icons have.
#   assets/icon-macos-256.png   the same at 256 px (the Dock icon while running).
#   assets/icon-rounded-128.png the squircle without the margin (the sidebar logo).
# Run: python3 -I scripts/make_icons.py
import os
from PIL import Image, ImageChops, ImageDraw, ImageFilter

root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "assets")
src = Image.open(os.path.join(root, "icon-source.png")).convert("RGBA")
# Trim the source's own edge (a faint darker rim) before cutting the shape.
trim = round(src.width * 0.02)
src = src.crop((trim, trim, src.width - trim, src.height - trim))

def squircle(size, n=5.0, scale=4):
    """A superellipse mask |x|^n + |y|^n <= 1, drawn large and scaled down for smooth edges."""
    big = size * scale
    m = Image.new("L", (big, big), 0)
    px = m.load()
    r = big / 2
    for y in range(big):
        dy = abs((y + 0.5 - r) / r) ** n
        if dy > 1:
            continue
        dx = (1 - dy) ** (1 / n) * r
        x0, x1 = int(round(r - dx)), int(round(r + dx))
        for x in range(max(0, x0), min(big, x1)):
            px[x, y] = 255
    return m.resize((size, size), Image.LANCZOS)

def shaped(size):
    # The source has its own small rounded corners: fill them in with its
    # yellow first, so the squircle cuts clean edges.
    art = src.resize((size, size), Image.LANCZOS)
    fill = Image.new("RGBA", (size, size), src.getpixel((src.width // 2, 20))[:3] + (255,))
    fill.alpha_composite(art)
    out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    out.paste(fill, (0, 0), squircle(size))
    return out

# macOS: 824 px shape centred on 1024, shadow under it.
canvas = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
shape = shaped(824)
shadow = Image.new("RGBA", (1024, 1024), (0, 0, 0, 0))
sh = Image.new("RGBA", (824, 824), (0, 0, 0, 90))
shadow.paste(sh, (100, 112), shape.getchannel("A"))
shadow = shadow.filter(ImageFilter.GaussianBlur(14))
canvas.alpha_composite(shadow)
canvas.alpha_composite(shape, (100, 100))
canvas.save(os.path.join(root, "icon-macos.png"), optimize=True)
canvas.resize((256, 256), Image.LANCZOS).save(os.path.join(root, "icon-macos-256.png"), optimize=True)
shaped(512).resize((128, 128), Image.LANCZOS).save(os.path.join(root, "icon-rounded-128.png"), optimize=True)
print("ok")
