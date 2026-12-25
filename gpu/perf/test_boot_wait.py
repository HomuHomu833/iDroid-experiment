# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("boot-wait.sh")


class BootWaitTest(unittest.TestCase):
    def boot(self, target, frames, ready_at=1, failure=0, boot_failure=0):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "gpu/perf").mkdir(parents=True)
            (root / "scripts").mkdir()
            shutil.copy(SCRIPT, root / "gpu/perf")
            (root / "scripts/panel.sh").write_text("echo panel >> events\n")
            (root / "ikernel.args").write_text("original\n")
            (root / "events").touch()
            # Run the device commands in a subshell. Each two-second sleep advances
            # the synthetic boot by one poll without waiting for a real device.
            (root / "gpu/env.sh").write_text("""
gpu_target() { D=.; IOS_LOG=ikernel.log; }
adb() {
    case "$*" in *"am start"*) echo start >> events;; *) echo launcher;; esac
}
dkill() { :; }
timeout() {
    echo "boot status $BOOT_FAILURE"
    return "$BOOT_FAILURE"
}
dsh() (
    case "$1" in *frames:*) [ "$FAILURE" = 0 ] || exit "$FAILURE";; esac
    poll=0
    sleep() {
        echo "$1" >> events
        if [ "$1" = 2 ]; then
            poll=$((poll + 1))
            if [ "$poll" = "$READY_AT" ]; then
                cp records ikernel.log
            fi
        fi
    }
    eval "$1"
)
""")
            (root / "records").write_text("other log line\n" + "frames: drawn\n" * frames)
            env = dict(os.environ, IDROID_TARGET=target, READY_AT=str(ready_at),
                       FAILURE=str(failure), BOOT_FAILURE=str(boot_failure))
            if boot_failure:
                shutil.copy(root / "records", root / "ikernel.log")
            result = subprocess.run(["bash", "gpu/perf/boot-wait.sh"], cwd=root, env=env,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual((root / "ikernel.args").read_text(), "original\n")
            self.assertFalse((root / "ikernel.args.kept").exists())
            return result, (root / "events").read_text().splitlines()

    def test_timeout_before_eight_frames(self):
        for target in ("shell", "app"):
            for frames in (0, 7):
                with self.subTest(target=target, frames=frames):
                    result, events = self.boot(target, frames)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("timed out", result.stderr)
                    self.assertEqual(events, ["start"] + ["2"] * 45)

    def test_eight_frames_on_first_or_last_poll(self):
        for target in ("shell", "app"):
            for poll in (1, 45):
                with self.subTest(target=target, poll=poll):
                    result, events = self.boot(target, 8, ready_at=poll)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(events, ["start"] + ["2"] * poll + ["16", "panel"])

    def test_poll_failure(self):
        for target in ("shell", "app"):
            with self.subTest(target=target):
                result, events = self.boot(target, 8, failure=37)
                self.assertEqual(result.returncode, 37)
                self.assertEqual(events, ["start"])

    def test_failed_shell_boot_does_not_use_old_frame_records(self):
        for status in (1, 124):
            with self.subTest(status=status):
                result, events = self.boot("shell", 8, boot_failure=status)
                self.assertEqual(result.returncode, status)
                self.assertIn(f"boot status {status}", result.stdout)
                self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
