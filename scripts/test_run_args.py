# SPDX-License-Identifier: GPL-3.0-or-later

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


# Only the final command runs through the receiving shell. All paths are
# relative to the temporary tree, including the mock ikernel.
DEVICE = """\
D=stage
DEV=$D
IK=$D/ikernel
AS=
if [ "$IDROID_TARGET" = app ]; then
  DEV=$D/dev
  AS='run-as dev.idroid.panel'
fi
dstop() { :; }
dkill() { :; }
dput() { cp "$1" "$2"; }
dsh() { sh -c "$1"; }
adb() {
  case "$1 $2" in
    "push "*|"shell sh stage/kill-guests.sh") return ;;
    "shell run-as dev.idroid.panel stage/dev/ikernel "*) sh -c "${2#run-as dev.idroid.panel }" ;;
    "exec-in run-as") command tar xf - -C stage/root/usr/local/bin ;;
    "shell stage/ikernel "*) sh -c "$2" ;;
    *) exit 2 ;;
  esac
}
resolve_island_fill() { :; }
"""


class RunArgsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for directory in ("scripts", "stage/dev", "stage/root/sbin", "build/android", "build/guest"):
            (self.root / directory).mkdir(parents=True)
        shutil.copy(Path(__file__).with_name("run.sh"), self.root / "scripts")
        (self.root / "scripts/device.sh").write_text(DEVICE)
        (self.root / "stage/root/sbin/launchd").touch()
        (self.root / "build/guest/hidmouse").touch()
        for path in ("stage/ikernel", "stage/dev/ikernel", "build/android/ikernel"):
            recorder = self.root / path
            recorder.write_text("""#!/bin/sh
printf '%s\\0' "$@"
""")
            recorder.chmod(0o755)

    def invoke(self, target, args, prepare="skip"):
        result = subprocess.run(
            ["sh", "scripts/run.sh", *args], cwd=self.root, capture_output=True,
            env={"PATH": "/usr/bin:/bin", "IDROID_TARGET": target, "IDROID_PREPARE": prepare},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.decode().split("\0")[:-1]

    def test_guest_arguments(self):
        for target in ("shell", "app", "local"):
            prefix = ["--root", "stage/root"]
            if target == "app":
                prefix += ["--scratch", "stage/dev/run"]
            if target != "shell":
                prefix += ["--panel-port", "0"]
            for tail in (["a b", "", "z"], ["O'Brien"], ["$HOME", "*", '"quoted"', "a\\b"]):
                with self.subTest(target=target, tail=tail):
                    args = ["--guest-env", "LABEL=two words", "/usr/local/bin/hello", *tail]
                    self.assertEqual(self.invoke(target, args), prefix + args)

    def test_isolated_hid_arguments(self):
        args = ["/usr/local/bin/hidmouse", "two words", "", "O'Brien", "$PATH", "*"]
        for target in ("shell", "app", "local"):
            with self.subTest(target=target):
                actual = self.invoke(target, args)
                scratch = "stage/dev/run-hidmouse" if target == "app" else "stage/run-hidmouse"
                port = actual[-1]
                self.assertIn(int(port), range(40000, 60000))
                self.assertEqual(actual, ["--root", "stage/root", "--scratch", scratch,
                                          "--panel-port", port, *args, port])

    def test_app_staging_requires_complete_archive(self):
        # Even if adb consumes the entire stream and succeeds, tar may have
        # encountered a read error and omitted a test binary.
        with (self.root / "scripts/device.sh").open("a") as script:
            script.write('tar() { command tar "$@" && return 17; }\n')
        result = subprocess.run(
            ["sh", "scripts/run.sh", "/usr/local/bin/hello"], cwd=self.root, capture_output=True,
            env={"PATH": "/usr/bin:/bin", "IDROID_TARGET": "app"},
        )
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertFalse((self.root / "stage/root/usr/local/bin/hidmouse").exists())

    def test_app_prepare_only(self):
        self.assertEqual(self.invoke("app", [], prepare="only"), [])
        self.assertTrue((self.root / "stage/root/usr/local/bin/hidmouse").is_file())

    def test_prepare_only(self):
        script = self.root / "scripts/prepare-data.sh"
        script.write_text("#!/bin/sh\ntouch prepared\n")
        script.chmod(0o755)
        self.assertEqual(self.invoke("shell", [], prepare="only"), [])
        self.assertTrue((self.root / "prepared").exists())


if __name__ == "__main__":
    unittest.main()
