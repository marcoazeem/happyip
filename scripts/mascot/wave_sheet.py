# Builds assets/post-bot-wave.png: the post-bot's Wave clip, on a transparent
# background, as a 6-column grid of frames (one strip would pass egui's
# 2048 px texture limit).
#
# 1. Render the frames from the portfolio's character-refs/3d/post-bot-rigged.blend:
#    Blender -b post-bot-rigged.blend --python scripts/mascot/wave_render.py -- <frames dir>
# 2. python3 -I scripts/mascot/wave_sheet.py <frames dir> assets/post-bot-wave.png 240
import glob, sys
from PIL import Image
src, out, h = sys.argv[1], sys.argv[2], int(sys.argv[3])
ims = [Image.open(f).convert("RGBA") for f in sorted(glob.glob(src + "/Wave-[0-9][0-9][0-9].png"))]
box = None
for im in ims:
    d = im.getchannel("A").point(lambda v: 255 if v > 4 else 0).getbbox()
    box = d if box is None else (min(box[0], d[0]), min(box[1], d[1]), max(box[2], d[2]), max(box[3], d[3]))
pad = 6
W, H = ims[0].size
box = (max(0, box[0] - pad), max(0, box[1] - pad), min(W, box[2] + pad), min(H, box[3] + pad))
w = round((box[2] - box[0]) * h / (box[3] - box[1]))
cols = 6
rows = -(-len(ims) // cols)
sheet = Image.new("RGBA", (w * cols, h * rows), (0, 0, 0, 0))
for i, im in enumerate(ims):
    sheet.paste(im.crop(box).resize((w, h), Image.LANCZOS), ((i % cols) * w, (i // cols) * h))
sheet = sheet.quantize(colors=192, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
sheet.save(out, optimize=True)
print(len(ims), "frames", w, "x", h, "box", box)
