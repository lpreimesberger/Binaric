#!/usr/bin/env python3
"""Render Microsoft Store screenshots (1920x1080) and poster art (720x1080).

Usage (from the repo root, after `cargo build -p binaric -p binaric-ui --bins`):

    python3 assets/store/make_store_art.py

Terminal contents come from running the real tools; the UI screenshot is a
headless `binaric-ui --screenshot`. SVG is written next to each PNG and
rendered with Inkscape (fonts: DejaVu Sans / DejaVu Sans Mono).
"""
import os
import re
import subprocess
import sys
import tempfile
import textwrap
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "assets", "store")
BIN = os.path.join(ROOT, "target", "debug")

NAVY0, NAVY1 = "#1d2b4d", "#0a1020"
GOLD, BLUE, CYAN, SLATE = "#f5b83d", "#6d8dff", "#4fd6dc", "#55678e"
FG, DIM, GREEN, RED = "#e6e9f0", "#8a93a8", "#7ee787", "#ff7b72"
TERM_BG = "#0b0f19"
MONO, SANS = "DejaVu Sans Mono", "DejaVu Sans"
PROMPT = r"PS C:\Users\you> "


def run(*args, cwd=None, env=None):
    p = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    return (p.stdout + p.stderr).rstrip("\n")


# ---------------------------------------------------------------- terminal text

KEYWORDS = r"program|prim|const|gamma|theta|branch|results|bedrock|call|if|then|else|match|arm|par|seq"
TOKEN = re.compile(
    rf'(?P<comment>;.*$)|(?P<str>"(?:[^"\\]|\\.)*")|(?P<var>%[\w]+)|(?P<kw>\b(?:{KEYWORDS})\b)'
    r"|(?P<type>\b(?:i64|bool|str|bytes|buf|cap|stdout)\b)|(?P<eff>\[[a-z, ]*\])"
)
TOKEN_COLORS = {"comment": DIM, "str": GREEN, "var": CYAN, "kw": GOLD, "type": BLUE, "eff": BLUE}


def sexpr_spans(line):
    """(text, color) runs for one line of S-expression source."""
    out, pos = [], 0
    for m in TOKEN.finditer(line):
        if m.start() > pos:
            out.append((line[pos : m.start()], FG))
        out.append((m.group(0), TOKEN_COLORS[m.lastgroup]))
        pos = m.end()
    if pos < len(line):
        out.append((line[pos:], FG))
    return out


def tspan_line(x, y, spans, size):
    parts = "".join(
        f'<tspan fill="{c}">{escape(t)}</tspan>' for t, c in spans if t
    )
    return (
        f'<text x="{x}" y="{y}" font-family="{MONO}" font-size="{size}" '
        f'xml:space="preserve">{parts}</text>'
    )


def wrap(text, width):
    lines = []
    for raw in text.split("\n"):
        lines.extend(textwrap.wrap(raw, width, subsequent_indent="  ") or [""])
    return lines


# ---------------------------------------------------------------- frames

def defs():
    return f"""<defs>
  <radialGradient id="bg" cx="30%" cy="0%" r="120%">
    <stop offset="0" stop-color="{NAVY0}"/><stop offset="1" stop-color="{NAVY1}"/>
  </radialGradient>
  <radialGradient id="glow" cx="50%" cy="50%" r="50%">
    <stop offset="0" stop-color="{GOLD}" stop-opacity="0.38"/>
    <stop offset="1" stop-color="{GOLD}" stop-opacity="0"/>
  </radialGradient>
  <filter id="shadow" x="-10%" y="-10%" width="120%" height="130%">
    <feGaussianBlur stdDeviation="20"/>
  </filter>
</defs>"""


def mark(x, y, scale):
    """The Binaric region-tree mark (256-unit icon geometry, no background)."""
    return f"""<g transform="translate({x} {y}) scale({scale})">
  <circle cx="128" cy="66" r="62" fill="url(#glow)"/>
  <g stroke="{SLATE}" stroke-width="7" stroke-linecap="round" fill="none">
    <path d="M110 86 L78 128 M146 86 L178 128"/>
    <path d="M66 146 L44 188 M78 146 L100 188 M178 146 L156 188 M190 146 L212 188"/>
  </g>
  <rect x="100" y="38" width="56" height="56" rx="15" fill="#121a2c" stroke="{GOLD}" stroke-width="8"/>
  <rect x="52" y="116" width="42" height="42" rx="10" fill="{BLUE}"/>
  <rect x="162" y="116" width="42" height="42" rx="10" fill="{BLUE}"/>
  <g fill="{CYAN}">
    <rect x="30" y="182" width="28" height="28" rx="7"/><rect x="86" y="182" width="28" height="28" rx="7"/>
    <rect x="142" y="182" width="28" height="28" rx="7"/><rect x="198" y="182" width="28" height="28" rx="7"/>
  </g>
</g>"""


def slide(title, subtitle, body):
    return f"""<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"
  width="1920" height="1080" viewBox="0 0 1920 1080">
{defs()}
<rect width="1920" height="1080" fill="url(#bg)"/>
{mark(80, 52, 0.42)}
<text x="210" y="104" font-family="{SANS}" font-weight="bold" font-size="46" fill="{FG}">{escape(title)}</text>
<text x="210" y="148" font-family="{SANS}" font-size="26" fill="{DIM}">{escape(subtitle)}</text>
{body}
</svg>"""


def window(x, y, w, h, title, inner, bg=TERM_BG):
    return f"""<rect x="{x}" y="{y + 18}" width="{w}" height="{h}" rx="14" fill="#000" opacity="0.5" filter="url(#shadow)"/>
<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{bg}" stroke="#34406a" stroke-width="1.5"/>
<rect x="{x}" y="{y}" width="{w}" height="44" rx="14" fill="#1a2135"/>
<rect x="{x}" y="{y + 30}" width="{w}" height="14" fill="#1a2135"/>
<text x="{x + 24}" y="{y + 29}" font-family="{SANS}" font-size="17" fill="{DIM}">{escape(title)}</text>
<g stroke="{DIM}" stroke-width="2" fill="none">
  <path d="M{x + w - 130} {y + 22} h14"/>
  <rect x="{x + w - 88}" y="{y + 15}" width="14" height="14"/>
  <path d="M{x + w - 44} {y + 15} l14 14 M{x + w - 30} {y + 15} l-14 14"/>
</g>
{inner}"""


def terminal(x, y, w, h, title, lines, size=21, lh=29):
    """lines: list of span lists. h=None sizes the window to its content."""
    if h is None:
        h = 84 + (len(lines) - 1) * lh + 36
    body = "\n".join(
        tspan_line(x + 28, y + 84 + i * lh, spans, size) for i, spans in enumerate(lines)
    )
    return window(x, y, w, h, title, body)


def cmd(text):
    return [(PROMPT, BLUE), (text, FG)]


def plain(text, color=FG):
    return [(text, color)]


# ---------------------------------------------------------------- screens

def shot_demo():
    demo = run(os.path.join(BIN, "binaric"), "demo").split("\n")
    src = [l for l in demo if l.startswith(("(", "  "))]
    head = [l for l in demo if l.startswith(("BLAKE3",))]
    runs = [l for l in demo if l.startswith("run(")]
    lines = [cmd("binaric demo"), plain(head[0], DIM), plain("")]
    lines += [sexpr_spans(l) for l in src[:20]]
    lines += [plain("        ...", DIM), plain("")]
    lines += [[(r.split("->")[0] + "->", DIM), (r.split("->", 1)[1], GREEN)] for r in runs]
    return slide(
        "Programs are graphs, checked as you build them",
        "Every program has a canonical form and a content hash. Same meaning, same hash.",
        terminal(160, 200, 1600, 830, "PowerShell", lines),
    )


def shot_ui(png):
    # 1280x800 headless frame shown 1:1 inside a window.
    x, y, w, h = 320, 196, 1280, 844
    inner = f'<image x="{x}" y="{y + 44}" width="1280" height="800" xlink:href="{png}"/>'
    return slide(
        "Apps get a window, and nothing else",
        "binaric-ui grants only the capabilities you choose: no files, network or processes by default.",
        window(x, y, w, h, "ui_demo.sexpr - binaric-ui", inner, bg="#0f1117"),
    )


def shot_check(leak_src, error, fixed_src, fixed_run):
    left = [plain("; leak.sexpr", DIM)] + [sexpr_spans(l) for l in leak_src]
    right = [cmd("binaric check leak.sexpr")]
    right += [plain(l, RED) for l in wrap(error, 74)]
    right += [plain(""), plain("; fixed: thread the updated capability", DIM)]
    right += [sexpr_spans(l) for l in fixed_src]
    right += [plain(""), cmd("binaric run fixed.sexpr")] + [plain(l, GREEN) for l in fixed_run]
    return slide(
        "Mistakes are caught before anything runs",
        "Capabilities are linear: a handle used twice is a compile error, with a fix hint.",
        terminal(120, 230, 640, None, "leak.sexpr", left, size=19, lh=27)
        + terminal(800, 230, 1000, None, "PowerShell", right, size=19, lh=27),
    )


def shot_agents(install_out, card):
    lines = [cmd("binaric skill install"), plain(install_out, GREEN), plain("")]
    lines += [cmd("binaric skill --compact --effects io")]
    for l in card:
        color = GOLD if l.startswith("#") else FG
        lines += [plain(w, color) for w in wrap(l, 112)]
    return slide(
        "Built for coding agents",
        "One command installs a guide generated by the compiler itself, always in sync with your version.",
        terminal(160, 200, 1600, 830, "PowerShell", lines[:27], size=20, lh=28),
    )


def poster():
    # 720x1080: tall region tree fading into the background, mark + wordmark.
    rows = []
    for depth, (y, n, color, size) in enumerate(
        [(560, 2, BLUE, 34), (680, 4, CYAN, 26), (790, 8, CYAN, 18), (880, 16, SLATE, 12)]
    ):
        xs = [720 * (i + 0.5) / n for i in range(n)]
        parent_n = n // 2
        pys = [440, 560, 680, 790][depth]
        pxs = [720 * (i + 0.5) / parent_n for i in range(parent_n)] if parent_n else [360]
        op = 0.9 - depth * 0.2
        for i, x in enumerate(xs):
            px = pxs[i // 2] if parent_n else 360
            rows.append(
                f'<path d="M{px:.1f} {pys + 16} L{x:.1f} {y - size / 2}" stroke="{SLATE}" '
                f'stroke-width="{max(2, size / 5):.1f}" stroke-linecap="round" opacity="{op:.2f}"/>'
            )
            rows.append(
                f'<rect x="{x - size / 2:.1f}" y="{y - size / 2:.1f}" width="{size}" height="{size}" '
                f'rx="{size / 4:.1f}" fill="{color}" opacity="{op:.2f}"/>'
            )
    tree = "\n".join(rows)
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="720" height="1080" viewBox="0 0 720 1080">
{defs()}
<rect width="720" height="1080" fill="url(#bg)"/>
<circle cx="360" cy="420" r="300" fill="url(#glow)" opacity="0.6"/>
{tree}
<rect x="318" y="398" width="84" height="84" rx="22" fill="#121a2c" stroke="{GOLD}" stroke-width="11"/>
<text x="360" y="200" text-anchor="middle" font-family="{SANS}" font-weight="bold" font-size="112" fill="{FG}">Binaric</text>
<text x="360" y="262" text-anchor="middle" font-family="{SANS}" font-size="31" fill="{DIM}">Code that checks itself.</text>
<text x="360" y="990" text-anchor="middle" font-family="{SANS}" font-size="24" fill="{DIM}">the AI-first programming language</text>
<text x="360" y="1030" text-anchor="middle" font-family="{MONO}" font-size="20" fill="{SLATE}">compiler · runtime · UI shell</text>
</svg>"""


# ---------------------------------------------------------------- main

def render(name, svg, width):
    path = os.path.join(OUT, f"{name}.svg")
    with open(path, "w", encoding="utf-8") as f:
        f.write(svg)
    png = os.path.join(OUT, f"{name}.png")
    subprocess.run(["inkscape", path, "-w", str(width), "-o", png], check=True, capture_output=True)
    print("wrote", os.path.relpath(png, ROOT))


def main():
    tmp = tempfile.mkdtemp()
    ui_png = os.path.join(OUT, "ui_demo_frame.png")
    clicks = ",".join(
        '{"kind":"pointer_down","x":640,"y":482},{"kind":"pointer_up","x":640,"y":482}'
        for _ in range(42)
    )
    ev = os.path.join(tmp, "events.json")
    with open(ev, "w") as f:
        f.write(f"[{clicks}]")
    run(os.path.join(BIN, "binaric-ui"), "run", os.path.join(ROOT, "tools/samples/ui_demo.sexpr"),
        "--width", "1280", "--height", "800", "--screenshot", ui_png, "--events", ev)

    leak = [
        "(program [io] ((%out (cap stdout))) -> ((cap stdout))",
        '  (%a (bedrock stdout_write %out "hello"))',
        '  (%b (bedrock stdout_write %out "again"))',
        "  (results %b))",
    ]
    fixed = [
        "(program [io] ((%out (cap stdout))) -> ((cap stdout))",
        '  (%a (bedrock stdout_write %out "hello"))',
        '  (%b (bedrock stdout_write %a "again"))',
        "  (results %b))",
    ]
    for name, src in (("leak", leak), ("fixed", fixed)):
        with open(os.path.join(tmp, f"{name}.sexpr"), "w") as f:
            f.write("\n".join(src) + "\n")
    error = run(os.path.join(BIN, "binaric"), "check", "leak.sexpr", cwd=tmp)
    fixed_run = run(os.path.join(BIN, "binaric"), "run", "fixed.sexpr", cwd=tmp).split("\n")

    env = dict(os.environ, HOME=tmp, USERPROFILE=tmp)
    install = run(os.path.join(BIN, "binaric"), "skill", "install", env=env)
    install = install.replace(tmp + "/.claude/skills/binaric", r"C:\Users\you\.claude\skills\binaric")
    card = run(os.path.join(BIN, "binaric"), "skill", "--compact", "--effects", "io").split("\n")

    render("screenshot-1-graphs", shot_demo(), 1920)
    render("screenshot-2-ui", shot_ui(os.path.basename(ui_png)), 1920)  # relative to the SVG
    render("screenshot-3-check", shot_check(leak, error, fixed, fixed_run), 1920)
    render("screenshot-4-agents", shot_agents(install, card), 1920)
    render("poster-720x1080", poster(), 720)


if __name__ == "__main__":
    sys.exit(main())
