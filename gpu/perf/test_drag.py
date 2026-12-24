# SPDX-License-Identifier: GPL-3.0-or-later

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class DragTest(unittest.TestCase):
    def drag(self, failure="", baseline="frames: 61 swaps/s\n", sample="frames: 55 swaps/s\n"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            perf = root / "gpu/perf"
            perf.mkdir(parents=True)
            for name in ("drag.sh", "present.py"):
                shutil.copy(HERE / name, perf)
            (root / "scripts").mkdir()
            (root / "scripts/panel.sh").write_text('echo "$*" >> panel.calls\n')
            (root / "boot.log").write_text(baseline)
            (root / "sample").write_text(sample)
            # Run the actual device log commands locally. Only the mock swipe
            # changes the log, between the two dsh calls.
            (root / "gpu/env.sh").write_text("""
REPO=$PWD
GPU_OUT=$PWD/out
gpu_target() { IOS_LOG=boot.log; }
dsh() {
    phase=before
    [ -f dragged ] && phase=after
    case "$FAILURE" in
        "$phase-transport-1") return 1 ;;
        "$phase-transport-33") return 33 ;;
        "$phase-missing") rm boot.log ;;
    esac
    sh -c "$1"
}
adb() {
    case "$2" in
        *topResumedActivity*) echo dev.idroid.panel/ ;;
        *--list*) echo 'iDroid panel#1' ;;
        *--latency-clear*|*gpuclk*) ;;
        *--latency*) printf '%s\\n' 16666667 '1 20000000 2' '3 36666667 4' ;;
        *'input swipe'*) cat sample >> boot.log; touch dragged ;;
        *) return 1 ;;
    esac
}
""")
            result = subprocess.run(["bash", str(perf / "drag.sh"), "settings"], cwd=root,
                                    env={"FAILURE": failure}, text=True, capture_output=True,
                                    timeout=10)
            self.assertEqual((root / "panel.calls").read_text().splitlines()[-1], "key home")
            if failure:
                self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual((root / "dragged").exists(), not failure.startswith("before"))
            return result

    def test_log_failures(self):
        for phase in ("before", "after"):
            for cause in ("transport-1", "transport-33", "missing"):
                with self.subTest(phase=phase, cause=cause):
                    result = self.drag(f"{phase}-{cause}")
                    self.assertNotIn("61 swaps/s", result.stdout)

    def test_only_new_records(self):
        for baseline in ("starting\n", "frames: 61 swaps/s\n"):
            with self.subTest(baseline=baseline):
                result = self.drag(baseline=baseline)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("55 swaps/s", result.stdout)
                self.assertNotIn("61 swaps/s", result.stdout)
                self.assertIn("glass: 2 frames", result.stdout)

    def test_no_matching_records(self):
        result = self.drag(baseline="", sample="other log message\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("glass: 2 frames", result.stdout)


if __name__ == "__main__":
    unittest.main()
