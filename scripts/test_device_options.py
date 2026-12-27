# SPDX-License-Identifier: GPL-3.0-or-later

from pathlib import Path
import subprocess
import unittest


class DeviceOptionsTest(unittest.TestCase):
    def resolve(self, *args):
        result = subprocess.run(
            ["sh", "-ec", """
                IDROID_TARGET=shell
                . ./device.sh
                resolve_island_fill "$@"
                printf '%s,%s,%s' "$IDROID_ISLAND_FILL" "$IDROID_ISLAND_SCRATCH" "$IDROID_ISLAND_PACKAGES"
            """, "sh", *args],
            cwd=Path(__file__).resolve().parent, capture_output=True, text=True, check=True,
        )
        return result.stdout

    def test_flags_do_not_consume_following_options(self):
        for flag in ("--direct-lookup", "--carplay", "--carplay-bluetooth", "--home-cores"):
            with self.subTest(flag=flag):
                self.assertEqual(self.resolve(flag, "--scratch", "tmp"), ",1,")
                self.assertEqual(self.resolve(flag, "--dynamic-island", "always", "--packages"), "1,,1")

    def test_option_values_are_not_flags(self):
        self.assertEqual(self.resolve("--only", "--packages", "--keyboard", "0", "1", "2", "0",
                                      "uuid", "--scratch", "--dynamic-island", "always"), "1,,")

    def test_guest_arguments_are_ignored(self):
        self.assertEqual(self.resolve("--home-cores", "/bin/test", "--scratch", "tmp", "--packages"), ",,")


if __name__ == "__main__":
    unittest.main()
