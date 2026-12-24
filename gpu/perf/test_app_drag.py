# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("app-drag.sh")


class AppDragTest(unittest.TestCase):
    def measure(self, after, before="", layer="iDroid panel#42"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Run the device heredoc locally. The first swipe changes the snapshot.
            for name, body in {
                "adb": 'shift 2; exec "$@"',
                "wm": 'echo "Physical size: 1080x1920"',
                "input": "touch dragged",
                "dumpsys": """
case "$1 $2" in
    "window ") echo 'mCurrentFocus=dev.idroid.panel/.MainActivity';;
    "SurfaceFlinger --list") echo "$LAYER";;
    "SurfaceFlinger --latency")
        echo 10000000
        if test -f dragged; then cat after; else cat before; fi;;
esac""",
                "run-as": """
if test "$2" = stat; then
    echo 0
else
    for frames in 1 50 60; do
        echo "gpu-host: the display: $frames frames to the app in 1 s"
    done
fi""",
            }.items():
                command = root / name
                command.write_text("#!/bin/sh\n" + body + "\n")
                command.chmod(0o755)
            (root / "before").write_text(before)
            (root / "after").write_text(after)
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], LAYER=layer, LC_ALL="C")
            result = subprocess.run(["bash", str(SCRIPT.resolve())], cwd=tmp, env=env,
                                    capture_output=True, text=True, timeout=10, check=True)
            self.assertIn("110 frames in 2.00 s, 55.0 FPS delivered to the app", result.stdout)
            return result.stdout

    def test_repeated_buffer(self):
        output = self.measure("""1 20000000 19000000
1 30000000 19000000
1 40000000 39000000
1 50000000 49000000
""")
        self.assertIn("SurfaceFlinger last 2 gaps: 66.7 FPS, median 15.0 ms, p95 20.0 ms", output)

    def test_fresh_buffers(self):
        output = self.measure("""1 20000000 19000000
1 30000000 29000000
1 40000000 39000000
1 50000000 49000000
""")
        self.assertIn("SurfaceFlinger last 3 gaps: 100.0 FPS, median 10.0 ms, p95 10.0 ms", output)

    def test_cutoff_and_shared_refresh(self):
        # The old buffer has rolled out of the history except for its repeat.
        # Both buffers at 40 ms count as seen, even if a repeat comes first in the dump.
        output = self.measure("""1 20000000 18000000
1 30000000 9000000
1 50000000 38000000
1 40000000 39000000
1 40000000 38000000
1 60000000 59000000
1 70000000 69000000
""", before="1 10000000 9000000\n1 20000000 19000000\n")
        self.assertIn("SurfaceFlinger last 2 gaps: 66.7 FPS, median 15.0 ms, p95 20.0 ms", output)

    def test_empty_and_pending_slots_leave_too_few_gaps(self):
        output = self.measure("""1 10000000 9000000
0 20000000 19000000
1 30000000 0
9223372036854775807 40000000 39000000
1 50000000 9223372036854775807
1 9223372036854775807 59000000
1 70000000 69000000
""")
        self.assertNotIn("SurfaceFlinger", output)

    def test_missing_layer(self):
        self.assertNotIn("SurfaceFlinger", self.measure("", layer=""))


if __name__ == "__main__":
    unittest.main()
