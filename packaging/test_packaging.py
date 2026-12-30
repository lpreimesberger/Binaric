#!/usr/bin/env python3
"""Checks the packaging files that otherwise only run at release time.

Standard library only: python3 packaging/test_packaging.py
"""
import glob
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = {
    "m": "http://schemas.microsoft.com/appx/manifest/foundation/windows10",
    "uap": "http://schemas.microsoft.com/appx/manifest/uap/windows10",
    "uap3": "http://schemas.microsoft.com/appx/manifest/uap/windows10/3",
    "uap5": "http://schemas.microsoft.com/appx/manifest/uap/windows10/5",
}
DESKTOP4 = "{http://schemas.microsoft.com/appx/manifest/desktop/windows10/4}"
MIME_NS = {"x": "http://www.freedesktop.org/standards/shared-mime-info"}
MIME_TYPE = "application/x-binaric-bundle"


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


class Msix(unittest.TestCase):
    def render(self, with_launcher):
        """Run render.py as msix.yml does; return (manifest root, stage files)."""
        with tempfile.TemporaryDirectory() as stage:
            if with_launcher:
                open(os.path.join(stage, "binaric-launcher.exe"), "wb").close()
            subprocess.run(
                [sys.executable, "-I", os.path.join(ROOT, "packaging/msix/render.py"),
                 "--arch", "x64", "--version", "0.1.1", "--stage", stage],
                check=True, stdout=subprocess.DEVNULL,
            )
            files = {
                os.path.relpath(os.path.join(d, n), stage).replace(os.sep, "\\")
                for d, _, names in os.walk(stage) for n in names
            }
            return ET.parse(os.path.join(stage, "AppxManifest.xml")).getroot(), files

    def apps(self, root):
        return {a.get("Id"): a for a in root.findall("m:Applications/m:Application", NS)}

    def test_one_alias_extension_per_application(self):
        for with_launcher in (False, True):
            for app_id, app in self.apps(self.render(with_launcher)[0]).items():
                aliases = [
                    e for e in app.findall("m:Extensions/uap5:Extension", NS)
                    if e.get("Category") == "windows.appExecutionAlias"
                ]
                self.assertLessEqual(len(aliases), 1, app_id)

    def test_without_launcher_exe(self):
        root, _ = self.render(False)
        self.assertNotIn("BinaricLauncher", self.apps(root))
        self.assertNotIn("fileTypeAssociation", ET.tostring(root, encoding="unicode"))

    def test_with_launcher_exe(self):
        root, files = self.render(True)
        app = self.apps(root)["BinaricLauncher"]
        self.assertEqual(app.get("Executable"), "binaric-launcher.exe")
        self.assertEqual(app.get(DESKTOP4 + "Subsystem"), "windows")
        self.assertEqual(app.get(DESKTOP4 + "SupportsMultipleInstances"), "true")
        self.assertIsNone(app.find(".//uap5:AppExecutionAlias", NS))
        visual = app.find("uap:VisualElements", NS)
        self.assertNotEqual(visual.get("AppListEntry"), "none")

        ext = app.find("m:Extensions/uap3:Extension", NS)
        self.assertEqual(ext.get("Category"), "windows.fileTypeAssociation")
        assoc = ext.find("uap3:FileTypeAssociation", NS)
        self.assertEqual(assoc.get("Name"), "bnr")
        self.assertEqual(assoc.get("Parameters"), '"%1"')
        # The schema fixes the child order.
        self.assertEqual(
            [c.tag.split("}")[1] for c in assoc],
            ["DisplayName", "Logo", "SupportedFileTypes"],
        )
        types = assoc.findall("uap:SupportedFileTypes/uap:FileType", NS)
        self.assertEqual([t.text for t in types], [".bnr"])

        logos = [
            visual.get("Square150x150Logo"),
            visual.get("Square44x44Logo"),
            assoc.find("uap:Logo", NS).text,
        ]
        for logo in logos:
            self.assertIn(logo, files)


class Linux(unittest.TestCase):
    def test_mime_magic_is_bundle_magic(self):
        src = re.search(r'BUNDLE_MAGIC: \[u8; 8\] = \*b"([^"]*)"', read("src/bundle.rs")).group(1)
        root = ET.fromstring(read("packaging/linux/binaric-ui.xml").encode("utf-8"))
        mime = root.find("x:mime-type", MIME_NS)
        self.assertEqual(mime.get("type"), MIME_TYPE)
        self.assertEqual(mime.find("x:glob", MIME_NS).get("pattern"), "*.bnr")
        match = mime.find("x:magic/x:match", MIME_NS)
        self.assertEqual((match.get("type"), match.get("offset")), ("string", "0"))

        def unescape(s):
            return s.encode("ascii").decode("unicode_escape").encode("latin-1")

        self.assertEqual(unescape(match.get("value")), unescape(src))

    def test_desktop_entry(self):
        lines = read("packaging/linux/binaric-ui.desktop").splitlines()
        self.assertIn(f"MimeType={MIME_TYPE};", lines)
        self.assertIn("Exec=binaric-ui open %f", lines)
        self.assertIn("Terminal=false", lines)

    def test_nfpm_sources_exist(self):
        configs = glob.glob(os.path.join(ROOT, "packaging/nfpm/*.yaml"))
        self.assertTrue(configs)
        for config in configs:
            sources = re.findall(r'^\s*-?\s*src:\s*"?([^"\n]+?)"?\s*$', read(config), re.M)
            self.assertTrue(sources, config)
            for src in sources:
                if not src.startswith("${STAGE_DIR}"):
                    self.assertTrue(os.path.isfile(os.path.join(ROOT, src)), f"{config}: {src}")


if __name__ == "__main__":
    unittest.main()
