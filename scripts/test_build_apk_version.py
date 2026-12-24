# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the versions build-apk.sh passes to aapt2 with and without Git history."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ApkVersion(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        (self.root / "scripts").mkdir()
        shutil.copy(Path(__file__).with_name("build-apk.sh"), self.root / "scripts")
        jar = self.root / "sdk/platforms/android-37/android.jar"
        jar.parent.mkdir(parents=True)
        jar.touch()
        tools = self.root / "sdk/build-tools/37"
        tools.mkdir(parents=True)
        for name in ("d8", "zipalign", "apksigner", "zip"):
            (tools / name).touch(mode=0o755)
        # Stop at link, before the Java and native build inputs are needed.
        aapt = tools / "aapt2"
        aapt.write_text('#!/bin/sh\n[ "$1" = link ] || exit 0\nprintf "%s\\n" "$@" > args\nexit 42\n')
        aapt.chmod(0o755)
        for name in ("dirname", "ls", "sort", "tail", "sed", "rm", "mkdir", "git"):
            (tools / name).symlink_to(shutil.which(name))
        self.env = dict(PATH=str(tools), HOME=str(self.root), ANDROID_HOME=str(self.root / "sdk"),
                        GIT_CEILING_DIRECTORIES=str(self.root.parent), GIT_CONFIG_NOSYSTEM="1")

    def check_version(self, name, code, **overrides):
        done = subprocess.run(["/bin/sh", "scripts/build-apk.sh"], cwd=self.root,
                              env={**self.env, **overrides}, capture_output=True, text=True,
                              timeout=30)
        self.assertEqual(done.returncode, 42, done.stdout + done.stderr)
        args = (self.root / "args").read_text().splitlines()
        self.assertEqual(args[args.index("--version-name") + 1], name)
        self.assertEqual(args[args.index("--version-code") + 1], code)

    def test_source_archive(self):
        self.check_version("0.0-unknown", "1")

    def test_missing_git(self):
        (Path(self.env["PATH"]) / "git").unlink()
        self.check_version("0.0-unknown", "1")

    def test_name_override(self):
        self.check_version("preview", "1", VERSION_NAME="preview")

    def test_code_override(self):
        self.check_version("0.0-unknown", "12", VERSION_CODE="12")

    def test_tagged_checkout(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
                            *args], cwd=self.root, env={**self.env, "PATH": os.environ["PATH"]},
                           check=True, capture_output=True, timeout=30)

        git("init")
        git("commit", "--allow-empty", "-m", "first")
        git("commit", "--allow-empty", "-m", "second")
        git("tag", "v0.3")
        self.check_version("0.3", "2")
        self.check_version("release", "23", VERSION_NAME="release", VERSION_CODE="23")


if __name__ == "__main__":
    unittest.main()
