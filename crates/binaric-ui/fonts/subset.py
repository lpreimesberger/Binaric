"""Regenerates the embedded fonts from DejaVu (needs fontTools):

    python3 subset.py <output-dir> [<dejavu-ttf-dir>]
"""

import sys

from fontTools import subset
from fontTools.ttLib import TTFont

RANGES = "U+0020-007E,U+00A0-017F,U+0192,U+02C6-02DD,U+0370-03FF,U+0400-045F,U+2000-206F,U+20A0-20BF,U+2100-214F,U+2190-21FF,U+2200-22FF,U+2500-25FF,U+2600-266F,U+2700-27BF,U+FFFD"

def build(src, dst, family, sub):
    opts = subset.Options()
    opts.layout_features = ["kern", "mark", "mkmk", "ccmp", "locl"]
    opts.hinting = False
    opts.name_IDs = [0, 1, 2, 3, 4, 5, 6, 13, 14]
    opts.name_languages = [0x409]
    opts.notdef_outline = True
    opts.drop_tables += ["FFTM"]
    font = TTFont(src)
    s = subset.Subsetter(opts)
    s.populate(unicodes=subset.parse_unicodes(RANGES))
    s.subset(font)
    full = family if sub == "Book" else f"{family} {sub}"
    for rec in font["name"].names:
        new = {1: family, 2: sub, 3: full, 4: full, 6: full.replace(" ", "-")}.get(rec.nameID)
        if new is not None:
            rec.string = new
    font.save(dst)

base = (sys.argv[2] if len(sys.argv) > 2 else "/usr/share/fonts/truetype/dejavu") + "/"
out = sys.argv[1]
build(base + "DejaVuSans.ttf", out + "/sans.ttf", "Binaric UI Sans", "Book")
build(base + "DejaVuSans-Bold.ttf", out + "/sans-bold.ttf", "Binaric UI Sans", "Bold")
build(base + "DejaVuSansMono.ttf", out + "/mono.ttf", "Binaric UI Mono", "Book")
