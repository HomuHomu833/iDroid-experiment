# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that the tools say what is wrong instead of printing a traceback."""
import json
import pathlib
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def run(*args):
    return subprocess.run([sys.executable, *map(str, args)], cwd=ROOT, capture_output=True,
                          text=True, timeout=60)


class Generators(unittest.TestCase):
    def test_a_generator_without_its_directory_prints_its_usage(self):
        for name in ("tools/gen_mig_names.py", "tools/gen_trap_names.py"):
            with self.subTest(name=name):
                done = run(ROOT / name)
                self.assertNotEqual(done.returncode, 0)
                self.assertNotIn("Traceback", done.stderr)
                self.assertIn("usage:", done.stderr + done.stdout)


class Releases(unittest.TestCase):
    def test_a_releases_file_that_is_not_there_is_named(self):
        with tempfile.TemporaryDirectory() as d:
            missing = pathlib.Path(d) / "releases.json"
            done = run(ROOT / "scripts/build-site.py", "--releases", missing, "--out", pathlib.Path(d) / "out")
            self.assertNotEqual(done.returncode, 0)
            self.assertNotIn("Traceback", done.stderr)
            self.assertIn("releases.json", done.stderr)

    def test_a_releases_file_that_is_not_json_is_named(self):
        with tempfile.TemporaryDirectory() as d:
            broken = pathlib.Path(d) / "releases.json"
            broken.write_text("this is not json", encoding="utf-8")
            done = run(ROOT / "scripts/build-site.py", "--releases", broken, "--out", pathlib.Path(d) / "out")
            self.assertNotEqual(done.returncode, 0)
            self.assertNotIn("Traceback", done.stderr)
            self.assertIn("not JSON", done.stderr)


class Preflight(unittest.TestCase):
    def ipa(self, path):
        executable = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
        info = plistlib.dumps({"CFBundleExecutable": "App", "CFBundleIdentifier": "dev.idroid.test",
                               "CFBundleShortVersionString": "1.0"})
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("Payload/App.app/Info.plist", info)
            archive.writestr("Payload/App.app/App", executable)

    def test_an_output_directory_that_already_holds_payload_says_so(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            ipa = d / "app.ipa"
            self.ipa(ipa)
            out = d / "out"
            (out / "Payload").mkdir(parents=True)
            done = run(ROOT / "scripts/ipa-preflight.py", ipa, "--extract", out)
            self.assertNotEqual(done.returncode, 0)
            self.assertNotIn("cannot read IPA", done.stderr)
            self.assertIn("already holds Payload", done.stderr)

    def test_a_fresh_output_directory_still_takes_the_app(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            ipa = d / "app.ipa"
            self.ipa(ipa)
            out = d / "out"
            out.mkdir()
            done = run(ROOT / "scripts/ipa-preflight.py", ipa, "--extract", out)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.strip(), "App.app")
            self.assertTrue((out / "Payload/App.app/App").exists())


if __name__ == "__main__":
    unittest.main()
