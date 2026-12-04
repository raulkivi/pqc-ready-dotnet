"""Render a scripted terminal session to GIF frames with Pillow, then assemble with ffmpeg.

Usage: python render.py script.json out.gif
script.json: {"cols": 100, "rows": 30, "steps": [ {"type": "$ cmd", "out": ["line", ...], "pause": 1.5}, ... ]}
Typing is rendered character by character; output lines appear at once; "pause" holds the frame.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SIZE = 15
PAD = 14
BG = (24, 26, 33)
FG = (220, 223, 228)
PROMPT = (98, 200, 120)
DIM = (140, 145, 155)
WARN = (235, 180, 70)
RULE = (120, 190, 255)
FPS = 12
TYPE_DELAY = 0.045


def colour_for(line):
    if line.startswith("$ "):
        return FG
    if "warning PQC" in line:
        return WARN
    if line.startswith("  PQC") or line.startswith("PQC"):
        return RULE
    if line.startswith("Wrote ") or line.endswith("Error(s)") or line.endswith("Warning(s)"):
        return DIM
    return FG


class Screen:
    def __init__(self, cols, rows):
        self.cols, self.rows = cols, rows
        self.lines = []
        self.font = ImageFont.truetype(FONT, SIZE)
        self.bold = ImageFont.truetype(BOLD, SIZE)
        box = self.font.getbbox("M")
        self.cw = box[2] - box[0]
        self.lh = SIZE + 6
        self.w = PAD * 2 + self.cw * cols
        self.h = PAD * 2 + self.lh * rows

    def visible(self):
        return self.lines[-self.rows:]

    def render(self, cursor):
        img = Image.new("RGB", (self.w, self.h), BG)
        d = ImageDraw.Draw(img)
        y = PAD
        for line in self.visible():
            x = PAD
            if line.startswith("$ "):
                d.text((x, y), "$ ", font=self.bold, fill=PROMPT)
                x += 2 * self.cw
                d.text((x, y), line[2:][: self.cols - 2], font=self.font, fill=FG)
            else:
                d.text((x, y), line[: self.cols], font=self.font, fill=colour_for(line))
            y += self.lh
        if cursor and self.lines:
            last = self.visible()[-1]
            cx = PAD + self.cw * min(len(last), self.cols)
            cy = PAD + self.lh * (len(self.visible()) - 1)
            d.rectangle([cx, cy + 2, cx + self.cw - 1, cy + self.lh - 2], fill=FG)
        return img


def main(script_path, out_path):
    spec = json.load(open(script_path))
    screen = Screen(spec.get("cols", 100), spec.get("rows", 30))
    frames = []  # (image, seconds)

    def hold(seconds, cursor=True):
        frames.append((screen.render(cursor), seconds))

    hold(0.6)
    for step in spec["steps"]:
        cmd = step["type"]
        screen.lines.append("$ ")
        for ch in cmd:
            screen.lines[-1] += ch
            hold(TYPE_DELAY)
        hold(0.5)
        if cmd == "clear":
            screen.lines = []
            continue
        for line in step.get("out", []):
            screen.lines.append(line)
        hold(step.get("pause", 1.5), cursor=False)
    screen.lines.append("$ ")
    hold(2.0)

    tmp = tempfile.mkdtemp(prefix="frames-")
    try:
        concat = os.path.join(tmp, "list.txt")
        with open(concat, "w") as f:
            for i, (img, secs) in enumerate(frames):
                name = os.path.join(tmp, f"f{i:05d}.png")
                img.save(name)
                f.write(f"file '{name}'\nduration {secs:.3f}\n")
            f.write(f"file '{name}'\n")
        palette = os.path.join(tmp, "palette.png")
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", concat,
                        "-vf", "palettegen=max_colors=64:stats_mode=diff", palette], check=True)
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", concat, "-i", palette,
                        "-lavfi", "paletteuse=dither=none", "-loop", "0", out_path], check=True)
    finally:
        shutil.rmtree(tmp)
    total = sum(s for _, s in frames)
    print(f"{out_path}: {len(frames)} frames, {total:.1f}s, {os.path.getsize(out_path) // 1024} KiB")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
