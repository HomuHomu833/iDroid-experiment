# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise test-abi.sh and its comparator with synthetic programs only."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class AbiRunnerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in ("test-abi.sh", "abi-compare.py"):
            shutil.copy(Path(__file__).with_name(name), scripts)
        (scripts / "device.sh").write_text("IK=scripts/run.sh\nD=.\n")
        self.stub("uname", "echo Darwin arm64")
        self.stub("scripts/run.sh", """
touch called
[ "$IDROID_PREPARE" = only ] && exit 0
for arg do t=${arg##*-}; done
printf 'noise\\n@ name: %s\\r\\n@ end: reached\\r\\n' "$t"
exit "${STATUS:-0}"
""")
        self.expected = self.root / "tests/abi/expected"
        self.expected.mkdir(parents=True)
        (self.expected.parent / "deviations.txt").touch()
        (self.root / "build/abi/xnu").mkdir(parents=True)
        for t in ("p", "q"):
            (self.expected.parent / f"{t}.c").touch()
            (self.expected / f"{t}.txt").write_text(f"name: {t}\nend: reached\n")
            self.stub(f"build/abi/xnu/{t}", f"exec scripts/run.sh abi-{t}")

    def stub(self, name, body):
        path = self.root / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)

    def invoke(self, mode, *names, jobs=2, status=0, noclobber=False):
        args = [mode] if mode in ("xnu", "record") else []
        env = dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}",
                   IDROID_TARGET=mode, IDROID_PREPARE="", IDROID_ABI_JOBS=str(jobs),
                   STATUS=str(status))
        shell = ["sh", "-C"] if noclobber else ["sh"]
        return subprocess.run([*shell, "scripts/test-abi.sh", *args, *names],
                              cwd=self.root, env=env, capture_output=True, text=True, timeout=10)

    def test_discovery_and_test_exit_status(self):
        for mode in ("shell", "local", "xnu"):
            with self.subTest(mode=mode):
                result = self.invoke(mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.split(), "ok abi p ok abi q".split())
                result = self.invoke(mode, "p", status=9)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("exit status: 9", result.stdout)

    def test_duplicate_rejected_before_preparation(self):
        for mode in ("shell", "local", "xnu", "record"):
            with self.subTest(mode=mode):
                result = self.invoke(mode, "p", "q", "p")
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, "duplicate.*p")
                self.assertFalse((self.root / "called").exists())

    def test_extraction_failure_even_with_matching_output(self):
        # Fail only the first worker, in both full and partial batches.
        self.stub("sed", f"""
lines=$({shutil.which('sed')} "$@") || exit 1
printf '%s\\n' "$lines"
case "$lines" in 'name: p'*) exit 1 ;; esac
""")
        for mode, jobs in (("shell", 1), ("local", 2), ("local", 3), ("xnu", 1), ("record", 1)):
            with self.subTest(mode=mode, jobs=jobs):
                result = self.invoke(mode, "p", "q", jobs=jobs)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("ok ", result.stdout)
                self.assertNotIn("recorded", result.stdout)

    def test_failed_redirection_rejects_stale_passing_record(self):
        out = self.root / "build/abi/ikernel-records"
        out.mkdir()
        stale = (self.expected / "p.txt").read_bytes()
        (out / "p.txt").write_bytes(stale)

        # sh -C permits creating p.out but prevents replacing p.txt, even as root.
        result = self.invoke("shell", "p", noclobber=True)
        self.assertEqual((out / "p.out").read_bytes(), b"noise\n@ name: p\r\n@ end: reached\r\n")
        self.assertEqual((out / "p.txt").read_bytes(), stale)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("ok ", result.stdout)

    def test_record_duplicate_key_leaves_baseline_unchanged(self):
        kept = self.expected / "p.txt"
        original = kept.read_bytes()
        for first, second, key in (("name", "name", "name"), (r"\376", r"\377", "\ufffd")):
            with self.subTest(key=key):
                self.stub("build/abi/xnu/p",
                          rf"printf '@ {first}: first\n@ other: value\n@ {second}: second\n@ end: reached\n'")
                result = self.invoke("record", "p")
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("recorded", result.stdout)
                self.assertIn(key, result.stderr)
                self.assertRegex(result.stderr, r"\bp\b")
                self.assertEqual(kept.read_bytes(), original)
                self.assertFalse((self.expected / "p.txt.records").exists())

    def test_record_replaces_only_on_success(self):
        kept = self.expected / "p.txt"
        kept.write_text("original\n")
        result = self.invoke("record", "p", status=9)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CUT SHORT", result.stdout)
        self.assertEqual(kept.read_text(), "original\n")
        self.stub("mv", "exit 1")
        result = self.invoke("record", "p")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("recorded", result.stdout)
        self.assertEqual(kept.read_text(), "original\n")
        (self.root / "mv").unlink()
        result = self.invoke("record", "p")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("recorded  p", result.stdout)
        self.assertEqual(kept.read_text(), "name: p\nend: reached\n")


if __name__ == "__main__":
    unittest.main()
