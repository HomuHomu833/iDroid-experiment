# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that build-apk.sh keeps a runtime jar whose name holds a space in one piece.

The script's javac classpath and d8 argument file are built from the jars in
app/libs/runtime. A name with a space in it is one path, and must reach both as one.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build-apk.sh"


def classpath_block():
    """The script's own lines that build the classpath and the d8 arguments."""
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    start = next((i for i, line in enumerate(lines)
                  if line.startswith('RUNTIME_JARS=') or line.startswith('JAVAC_CP="$JAR:')), None)
    if start is None:
        raise AssertionError("build-apk.sh: the javac classpath is not where this test expects it")
    seen_args = False
    for end in range(start, len(lines)):
        line = lines[end]
        if "dex-args.txt" in line and line.strip().endswith("done"):
            return "\n".join(lines[start:end + 1])
        seen_args = seen_args or "dex-args.txt" in line
        if seen_args and line.strip() == "done":
            return "\n".join(lines[start:end + 1])
    raise AssertionError("build-apk.sh: the d8 argument file is not where this test expects it")


class RuntimeJars(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "app/libs/runtime").mkdir(parents=True)
        (self.root / "app/src").mkdir()
        (self.root / "build/apk/gen").mkdir(parents=True)
        (self.root / "build/apk/classes").mkdir(parents=True)
        (self.root / "build/apk/classes/App.class").write_text("")
        (self.root / "android.jar").write_text("")
        self.jars = ["app/libs/runtime/Library copy.jar", "app/libs/runtime/plain.jar"]
        for jar in self.jars:
            (self.root / jar).write_text("")

    def build(self):
        # javac itself is not what this test is about: the classpath it would be given is.
        script = ("set -e\n"
                  f'JAR={self.root}/android.jar\n'
                  "O=build/apk\n"
                  "javac() { :; }\n"
                  f"{classpath_block()}\n"
                  'printf "%s\\n" "$JAVAC_CP"\n'
                  'cat "$O/dex-args.txt"\n')
        done = subprocess.run(["sh", "-c", script], cwd=self.root, capture_output=True, text=True,
                              timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()

    def test_a_jar_name_with_a_space_stays_one_path(self):
        out = self.build()
        classpath, arguments = out[0], out[1:]
        self.assertEqual(classpath.split(":")[-2:], self.jars)
        self.assertEqual([a for a in arguments if a.endswith(".jar")], self.jars)

    def test_no_runtime_jar_leaves_the_classpath_as_it_was(self):
        for jar in self.jars:
            (self.root / jar).unlink()
        out = self.build()
        self.assertEqual(out[0], f"{self.root}/android.jar:build/apk/hidden-classes")
        self.assertEqual([a for a in out[1:] if a.endswith(".jar")], [])


if __name__ == "__main__":
    unittest.main()
