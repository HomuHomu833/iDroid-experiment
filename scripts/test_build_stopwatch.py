# SPDX-License-Identifier: GPL-3.0-or-later
"""Only a pair of signed stopwatch adapters should reach the APK build."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class StopwatchBuild(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        tools = self.root / "scripts"
        tools.mkdir()
        shutil.copy(Path(__file__).with_name("build-stopwatch.sh"), tools)
        self.out = self.root / "build/guest-stopwatch"
        self.phone = self.out / "native-clock-phone/idroid-stopwatch.dylib"
        self.watch = self.out / "native-clock-watch/idroid-stopwatch.dylib"
        self.env = dict(os.environ, NO_WATCH_SDK="0", PATH=f"{tools}:{os.environ['PATH']}")
        (tools / "xcrun").write_text("""#!/bin/sh
if [ "$3" = --show-sdk-path ]; then exit "${NO_WATCH_SDK:-0}"; fi
if [ "$1" = vtool ]; then
    while [ "$1" != -output ]; do shift; done
    echo retargeted > "$2"
    exit 0
fi
while [ "$#" -gt 1 ]; do shift; done
echo compiled > "$1"
""")
        (tools / "codesign").write_text("""#!/bin/sh
case "$4" in
    */native-clock-watch/*) [ "$FAIL_WATCH" != 1 ] || exit 42 ;;
esac
echo signed >> "$4"
""")
        for name in ("xcrun", "codesign"):
            (tools / name).chmod(0o755)

    def build(self, fail):
        result = subprocess.run(["sh", "scripts/build-stopwatch.sh"], cwd=self.root,
                                env={**self.env, "FAIL_WATCH": str(int(fail))},
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 42 if fail else 0, result.stderr)

    def test_watch_sdk_fallback_signs_retargeted_library(self):
        self.env["NO_WATCH_SDK"] = "1"
        self.build(fail=False)
        self.assertEqual(self.watch.read_text(), "retargeted\nsigned\n")

    def test_failed_first_build_leaves_no_packageable_libraries(self):
        self.build(fail=True)
        self.assertFalse(self.phone.exists())
        self.assertFalse(self.watch.exists())

    def test_failed_rebuild_keeps_both_previous_libraries(self):
        self.build(fail=False)
        for lib in (self.phone, self.watch):
            self.assertEqual(lib.read_text(), "compiled\nsigned\n")
            lib.write_text("previous")
        self.build(fail=True)
        for lib in (self.phone, self.watch):
            self.assertEqual(lib.read_text(), "previous")


if __name__ == "__main__":
    unittest.main()
