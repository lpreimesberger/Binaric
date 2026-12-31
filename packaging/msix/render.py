#!/usr/bin/env python3
"""Stage one MSIX package directory: AppxManifest.xml plus logo assets.

Usage: render.py --arch x64|arm64 --version 0.1.123 --stage DIR

The executables (binaric.exe, binaric-runtime.exe, binaric-ui.exe and, from
releases that have it, binaric-launcher.exe) are copied into DIR by the caller;
the launcher and its .bnr association are declared only if its exe is there.
Identity comes from the environment, because the Store
assigns it when the app name is reserved in Partner Center:

  MSIX_IDENTITY_NAME        Package/Identity/Name     (default Binaric.Binaric)
  MSIX_PUBLISHER            Package/Identity/Publisher (default CN=Binaric)
  MSIX_PUBLISHER_DISPLAY_NAME     (default Creative Artistic Technology Camp)
  MSIX_DISPLAY_NAME               app name exactly as reserved in Partner Center
                                  (default Binaric); also the main Start-menu name

Standard library only, so it runs on any CI runner and is tested on Linux.
"""
import argparse
import os
import re
import shutil
import sys
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))

DESCRIPTION = (
    "Binaric is a graph-native, capability-safe programming language. "
    "Installs the binaric compiler and tools, the binaric-runtime portable "
    "runtime, and the binaric-ui window shell as terminal commands."
)
LAUNCHER_DESCRIPTION = " Opening a .bnr file runs it with Binaric Launcher."
LAUNCHER_EXE = "binaric-launcher.exe"

# (Application Id, executable stem, Start-menu name, description). Every tool
# is its own visible Application: makeappx allows one appExecutionAlias
# extension per Application, and Partner Center rejects Applications with
# AppListEntry="none" as "headless" (HeadlessAppBypass waiver). Launched from
# Start, each tool prints its help and waits for Enter (binaric::console).
TOOLS = [
    ("Binaric", "binaric", "Binaric", "Binaric compiler and tools"),
    ("BinaricRuntime", "binaric-runtime", "Binaric Runtime", "Binaric portable runtime"),
    ("BinaricUi", "binaric-ui", "Binaric UI", "Binaric display-list UI window shell"),
]

APP_TEMPLATE = """\
    <Application Id="{app_id}" Executable="{exe}" EntryPoint="Windows.FullTrustApplication" desktop4:Subsystem="console" desktop4:SupportsMultipleInstances="true">
      <uap:VisualElements DisplayName="{display}" Description="{desc}" BackgroundColor="transparent"
        Square150x150Logo="Assets\\Square150x150Logo.png" Square44x44Logo="Assets\\Square44x44Logo.png" />
      <Extensions>
        <uap5:Extension Category="windows.appExecutionAlias" Executable="{exe}" EntryPoint="Windows.FullTrustApplication">
          <uap5:AppExecutionAlias desktop4:Subsystem="console">
            <uap5:ExecutionAlias Alias="{exe}" />
          </uap5:AppExecutionAlias>
        </uap5:Extension>
      </Extensions>
    </Application>"""

# The double-click target for .bnr: a windows-subsystem exe (no console flash)
# with no alias. Parameters makes Explorer pass the clicked file as argv[1].
LAUNCHER_APPLICATION = """\
    <Application Id="BinaricLauncher" Executable="binaric-launcher.exe" EntryPoint="Windows.FullTrustApplication" desktop4:Subsystem="windows" desktop4:SupportsMultipleInstances="true">
      <uap:VisualElements DisplayName="Binaric Launcher" Description="Open and run Binaric bundles" BackgroundColor="transparent"
        Square150x150Logo="Assets\\Square150x150Logo.png" Square44x44Logo="Assets\\Square44x44Logo.png" />
      <Extensions>
        <uap3:Extension Category="windows.fileTypeAssociation">
          <uap3:FileTypeAssociation Name="bnr" Parameters="&quot;%1&quot;">
            <uap:DisplayName>Binaric bundle</uap:DisplayName>
            <uap:Logo>Assets\\BnrFile.png</uap:Logo>
            <uap:SupportedFileTypes>
              <uap:FileType>.bnr</uap:FileType>
            </uap:SupportedFileTypes>
          </uap3:FileTypeAssociation>
        </uap3:Extension>
      </Extensions>
    </Application>"""


def msix_version(v: str) -> str:
    """0.1.123 -> 1.1.123.0. The Store requires the 4th field to be 0 and the 1st not to be,
    so the major version is always one higher than the release's."""
    parts = v.split(".")
    if not 1 <= len(parts) <= 3 or not all(re.fullmatch(r"\d+", p) for p in parts):
        raise ValueError(f"version must be 1-3 numeric fields, got {v!r}")
    parts += ["0"] * (3 - len(parts))
    parts[0] = str(int(parts[0]) + 1)
    if any(int(p) > 65535 for p in parts):
        raise ValueError(f"version field over 65535 in {v!r}")
    return ".".join(str(int(p)) for p in parts) + ".0"


def attr(s: str) -> str:
    return escape(s, {'"': "&quot;"})


def render_manifest(arch: str, version: str, env=os.environ, launcher: bool = False) -> str:
    if arch not in ("x64", "arm64"):
        raise ValueError(f"arch must be x64 or arm64, got {arch!r}")
    display_name = env.get("MSIX_DISPLAY_NAME") or "Binaric"
    apps = "\n".join(
        APP_TEMPLATE.format(
            app_id=a,
            exe=f"{t}.exe",
            # The main entry uses the reserved name too, in case the Store
            # checks VisualElements/DisplayName against reservations as well.
            display=attr(display_name if t == "binaric" else n),
            desc=attr(d),
        )
        for a, t, n, d in TOOLS
    )
    if launcher:
        apps += "\n" + LAUNCHER_APPLICATION
    subs = {
        "IDENTITY_NAME": attr(env.get("MSIX_IDENTITY_NAME") or "Binaric.Binaric"),
        "PUBLISHER": attr(env.get("MSIX_PUBLISHER") or "CN=Binaric"),
        "PUBLISHER_DISPLAY_NAME": escape(
            env.get("MSIX_PUBLISHER_DISPLAY_NAME") or "Creative Artistic Technology Camp"
        ),
        "DISPLAY_NAME": escape(display_name),
        "VERSION": msix_version(version),
        "ARCH": arch,
        "DESCRIPTION": escape(DESCRIPTION + (LAUNCHER_DESCRIPTION if launcher else "")),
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
    # msix.yml can rebuild older tags, whose binaric-ui zip has no launcher.
    launcher = os.path.isfile(os.path.join(a.stage, LAUNCHER_EXE))
    if launcher:
        print(f"{LAUNCHER_EXE} found: declaring Binaric Launcher and the .bnr association")
    else:
        print(f"{LAUNCHER_EXE} not in stage: no Binaric Launcher, no .bnr association")
    with open(os.path.join(a.stage, "AppxManifest.xml"), "w", encoding="utf-8", newline="\r\n") as f:
        f.write(render_manifest(a.arch, a.version, launcher=launcher))
    # Logos are rendered from assets/logo/binaric-icon.svg (see README).
    shutil.copytree(os.path.join(HERE, "Assets"), os.path.join(a.stage, "Assets"), dirs_exist_ok=True)
    print(f"staged {a.arch} {msix_version(a.version)} in {a.stage}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
