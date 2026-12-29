#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# Copyright (c) 2026 Dyber, Inc. All rights reserved.
#
# Regenerates the theme's images and fonts from the Dyber duck logo (a PNG with
# a transparent background). Needs python3-pil, fonts-dejavu-core, grub-mkfont.
#
# Usage: ./make-assets.py dyber-duck.png

import os
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFilter, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
FONTS = "/usr/share/fonts/truetype/dejavu/"
W, H = 1600, 900
DARK = (11, 9, 20)  # desktop-color in theme.txt
VIOLET = (91, 33, 182)
YELLOW = (251, 191, 36)
DUCK_X, DUCK_H = 490, 470  # on a 4:3 screen only x = 200..1400 is visible


def main():
    duck = Image.open(sys.argv[1]).convert("RGBA")
    duck = duck.resize((duck.width * DUCK_H // duck.height, DUCK_H), Image.LANCZOS)

    glow = Image.new("L", (W, H), 0)
    ImageDraw.Draw(glow).ellipse((DUCK_X - 270, 180, DUCK_X + 270, 720), fill=120)
    glow = glow.filter(ImageFilter.GaussianBlur(110))
    image = Image.composite(Image.new("RGB", (W, H), VIOLET), Image.new("RGB", (W, H), DARK), glow)
    image.paste(duck, (DUCK_X - duck.width // 2, (H - DUCK_H) // 2), duck)

    draw = ImageDraw.Draw(image)
    draw.text((780, 262), "QuantaVirt", font=ImageFont.truetype(FONTS + "DejaVuSans-Bold.ttf", 72), fill="white")
    draw.text((784, 352), "Post-Quantum Hypervisor", font=ImageFont.truetype(FONTS + "DejaVuSans.ttf", 28), fill=YELLOW)
    image.save(os.path.join(HERE, "background.png"), optimize=True)

    # The bar behind the selected entry: a yellow left edge, violet for the rest.
    edge = Image.new("RGB", (14, 1), VIOLET)
    edge.paste(YELLOW, (0, 0, 4, 1))
    edge.save(os.path.join(HERE, "select_w.png"))
    Image.new("RGB", (1, 1), VIOLET).save(os.path.join(HERE, "select_c.png"))

    for size in (14, 18):
        subprocess.run(
            ["grub-mkfont", "-s", str(size), "-r", "0x20-0x7e,0xa0-0xff,0x2010-0x2027,0x2190-0x2193",
             "-n", "DejaVu Sans", "-o", os.path.join(HERE, f"dejavu-{size}.pf2"), FONTS + "DejaVuSans.ttf"],
            check=True)


main()
