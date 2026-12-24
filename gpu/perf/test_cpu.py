# SPDX-License-Identifier: GPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("cpu.sh")


class CpuTest(unittest.TestCase):
    def sample(self, before, after, failure=""):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Execute the sampler's actual device shell, substituting only the device
            # files and commands. The two snapshots run without an Android device.
            adb = root / "adb"
            adb.write_text("""#!/bin/sh
case "$2" in
    sh)
        input=$(cat)
        case "$input" in *'/root/sbin/launchd'*) exit 0;; esac
        case "$FAILURE" in
            missing) exit 0;;
            malformed) printf 'bad\\0====\\0bad\\0'; exit 0;;
        esac
        {
            echo 'pidof() { case "$1" in ikernel) echo 41 42 43;; esac; }'
            echo 'sleep() { mv "$FIXTURE/proc" "$FIXTURE/before" && mv "$FIXTURE/after" "$FIXTURE/proc"; }'
            printf '%s\\n' "$input" | sed "s@/proc/@$FIXTURE/proc/@g"
        } | sh || exit 1
        if [ "$FAILURE" = processes ]; then exit 37; fi;;
    *'/proc/stat'*)
        echo 'cpu 10 0 5 50 0 0 0'
        case "$FAILURE" in
            single) exit 0;;
            short) echo 'cpu 20 0 5 55 0'; exit 0;;
        esac
        echo 'cpu 20 0 5 55 0 0 0'
        if [ "$FAILURE" = phone ]; then exit 37; fi;;
    *) echo 'battery fixture';;
esac
""")
            adb.chmod(0o755)
            for snapshot, tasks in (("proc", before), ("after", after)):
                (root / snapshot).mkdir()
                for pid, name, user, system, start in tasks:
                    task = root / snapshot / str(pid)
                    task.mkdir()
                    fields = ["S"] + ["0"] * 49
                    fields[11:13] = [str(user), str(system)]  # stat fields 14 and 15
                    fields[19] = str(start)  # field 22
                    (task / "stat").write_text(f"{pid} ({name}) " + " ".join(fields) + "\n")
            scratch = root / "scratch"
            scratch.mkdir()
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"],
                       ANDROID_SERIAL="fixture", IDROID_TARGET="shell", FIXTURE=tmp,
                       TMPDIR=str(scratch), FAILURE=failure)
            result = subprocess.run(["bash", str(SCRIPT), "1"], env=env, capture_output=True,
                                    text=True, timeout=10)
            self.assertEqual(list(scratch.iterdir()), [])
            return result

    def test_counts_ticks_with_spaces_and_parentheses_in_comm(self):
        result = self.sample([(41, "Photo ) Editor", 100, 5, 1), (42, "Settings", 100, 5, 2)],
                             [(41, "Photo ) Editor", 150, 7, 1), (42, "Settings", 110, 7, 2)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("64% of one CPU over 1 s, 2 processes", result.stdout)
        self.assertIn("52%  Photo ) Editor", result.stdout)
        self.assertIn("12%  Settings", result.stdout)
        self.assertIn("the whole phone: 10%", result.stdout)
        self.assertIn("battery fixture", result.stdout)

    def test_reused_pid_counts_all_replacement_ticks(self):
        for old in (120, 3):
            with self.subTest(old=old):
                result = self.sample([(41, "Photo Editor", old, 0, 100)],
                                     [(41, "Photo Editor", 4, 1, 2000)])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("the system: 5% of one CPU over 1 s, 1 processes", result.stdout)
                self.assertIn("5%  Photo Editor (1 started)", result.stdout)
                self.assertIn("started: Photo Editor x1", result.stdout)

    def test_rename_and_exit_are_not_starts(self):
        result = self.sample([(41, "Old", 10, 0, 1), (42, "Exited", 20, 0, 2)],
                             [(41, "New Name", 12, 1, 1)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3%  New Name", result.stdout)
        self.assertNotIn("started", result.stdout)
        self.assertNotIn("Exited", result.stdout)

    def test_rejects_failed_or_incomplete_samples(self):
        tasks = [(41, "Settings", 10, 0, 1)]
        for failure in ("processes", "phone", "missing", "malformed", "single", "short", "empty"):
            with self.subTest(failure=failure):
                result = self.sample(tasks, [] if failure == "empty" else tasks, failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr)
                self.assertNotIn("the system:", result.stdout)
                self.assertNotIn("battery fixture", result.stdout)


if __name__ == "__main__":
    unittest.main()
