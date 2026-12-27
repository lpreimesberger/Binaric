#!/usr/bin/env python3
"""Stage one MSIX package directory: AppxManifest.xml plus logo assets.

Usage: render.py --arch x64|arm64 --version 0.1.123 --stage DIR

The executables (binaric.exe, binaric-runtime.exe, binaric-ui.exe) are copied
into DIR by the caller. Identity comes from the environment, because the Store
assigns it when the app name is reserved in Partner Center:

  MSIX_IDENTITY_NAME        Package/Identity/Name     (default Binaric.Binaric)
  MSIX_PUBLISHER            Package/Identity/Publisher (default CN=Binaric)
  MSIX_PUBLISHER_DISPLAY_NAME                          (default Binaric)

Standard library only, so it runs on any CI runner and is tested on Linux.
"""
import argparse
import os
import re
import struct
import sys
import zlib
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))

DESCRIPTION = (
    "Binaric is a graph-native, capability-safe programming language. "
    "Installs the binaric compiler and tools, the binaric-runtime portable "
    "runtime, and the binaric-ui window shell as terminal commands."
)

# (Application Id, executable stem, short description)
TOOLS = [
    ("Binaric", "binaric", "Binaric compiler and tools"),
    ("BinaricRuntime", "binaric-runtime", "Binaric portable runtime"),
    ("BinaricUi", "binaric-ui", "Binaric display-list UI window shell"),
]

APP_TEMPLATE = """\
    <Application Id="{app_id}" Executable="{exe}" EntryPoint="Windows.FullTrustApplication" desktop4:Subsystem="console">
      <uap:VisualElements DisplayName="{stem}" Description="{desc}" BackgroundColor="transparent"
        Square150x150Logo="Assets\\Square150x150Logo.png" Square44x44Logo="Assets\\Square44x44Logo.png"
        AppListEntry="none" />
      <Extensions>
        <uap5:Extension Category="windows.appExecutionAlias" Executable="{exe}" EntryPoint="Windows.FullTrustApplication">
          <uap5:AppExecutionAlias desktop4:Subsystem="console">
            <uap5:ExecutionAlias Alias="{exe}" />
          </uap5:AppExecutionAlias>
        </uap5:Extension>
      </Extensions>
    </Application>"""

# 5x7 bitmap of the letter "B" for the generated logos.
GLYPH_B = ["11110", "10001", "10001", "11110", "10001", "10001", "11110"]
BG = (0x1E, 0x29, 0x3B)
FG = (0xF5, 0xF7, 0xFA)


def msix_version(v: str) -> str:
    """0.1.123 -> 0.1.123.0. The Store requires the 4th field to be 0."""
    parts = v.split(".")
    if not 1 <= len(parts) <= 3 or not all(re.fullmatch(r"\d+", p) for p in parts):
        raise ValueError(f"version must be 1-3 numeric fields, got {v!r}")
    parts += ["0"] * (3 - len(parts))
    if any(int(p) > 65535 for p in parts):
        raise ValueError(f"version field over 65535 in {v!r}")
    return ".".join(str(int(p)) for p in parts) + ".0"


def png(size: int) -> bytes:
    """Square logo: dark background with a centred white "B"."""
    cell = max(1, size // 11)
    gw, gh = 5 * cell, 7 * cell
    x0, y0 = (size - gw) // 2, (size - gh) // 2
    rows = []
    for y in range(size):
        row = bytearray(b"\x00")  # filter: none
        for x in range(size):
            gx, gy = (x - x0) // cell, (y - y0) // cell
            on = 0 <= x - x0 < gw and 0 <= y - y0 < gh and GLYPH_B[gy][gx] == "1"
            row += bytes(FG if on else BG)
        rows.append(bytes(row))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


def attr(s: str) -> str:
    return escape(s, {'"': "&quot;"})


def render_manifest(arch: str, version: str, env=os.environ) -> str:
    if arch not in ("x64", "arm64"):
        raise ValueError(f"arch must be x64 or arm64, got {arch!r}")
    apps = "\n".join(
        APP_TEMPLATE.format(app_id=a, exe=f"{s}.exe", stem=s, desc=attr(d)) for a, s, d in TOOLS
    )
    subs = {
        "IDENTITY_NAME": attr(env.get("MSIX_IDENTITY_NAME") or "Binaric.Binaric"),
        "PUBLISHER": attr(env.get("MSIX_PUBLISHER") or "CN=Binaric"),
        "PUBLISHER_DISPLAY_NAME": escape(env.get("MSIX_PUBLISHER_DISPLAY_NAME") or "Binaric"),
        "VERSION": msix_version(version),
        "ARCH": arch,
        "DESCRIPTION": escape(DESCRIPTION),
        "APPLICATIONS": apps,
    }
    with open(os.path.join(HERE, "AppxManifest.xml.in"), encoding="utf-8") as f:
        text = f.read()
    for k, v in subs.items():
        text = text.replace(f"@{k}@", v)
    left = re.findall(r"@[A-Z_]+@", text)
    if left:
        raise ValueError(f"unsubstituted placeholders: {left}")
    return text


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--arch", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--stage", required=True)
    a = ap.parse_args()
    os.makedirs(os.path.join(a.stage, "Assets"), exist_ok=True)
    with open(os.path.join(a.stage, "AppxManifest.xml"), "w", encoding="utf-8", newline="\r\n") as f:
        f.write(render_manifest(a.arch, a.version))
    for name, size in (("StoreLogo", 50), ("Square44x44Logo", 44), ("Square150x150Logo", 150)):
        with open(os.path.join(a.stage, "Assets", f"{name}.png"), "wb") as f:
            f.write(png(size))
    print(f"staged {a.arch} {msix_version(a.version)} in {a.stage}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
