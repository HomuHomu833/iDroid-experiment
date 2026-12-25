# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise fw/isa_census.py on missing and synthetic caches."""
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import numpy
except ImportError:
    numpy = None

CENSUS = Path(__file__).resolve().parents[2] / "fw" / "isa_census.py"


class IsaCensusTest(unittest.TestCase):
    def run_census(self, *args):
        return subprocess.run([sys.executable, str(CENSUS), *args],
                              capture_output=True, text=True)

    def test_usage_without_arguments(self):
        result = self.run_census()
        self.assertEqual(result.returncode, 1)
        self.assertIn("usage: fw/isa_census.py CACHE_DIR", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_refuses_a_directory_with_no_cache(self):
        with tempfile.TemporaryDirectory() as empty:
            result = self.run_census(empty)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no dyld_shared_cache_arm64e", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @unittest.skipIf(numpy is None, "numpy is not installed")
    def test_scans_a_cache(self):
        # fadd h0/h1/h2, fadd s0/s1/s2, fadd d0/d1/d2, then SDOT and UDOT
        # on v0/v1/v2 in both vector widths, and an unrelated vector MUL.
        code = struct.pack("<8I", 0x1EE22820, 0x1E222820, 0x1E622820,
                           0x0E829420, 0x2E829420, 0x4E829420, 0x6E829420, 0x4EA29C20)
        with tempfile.TemporaryDirectory() as cache:
            header = bytearray(0x200)
            header[0:8] = b"dyld_v1\x00"
            struct.pack_into("<II", header, 0x10, 0x200, 1)
            mapping = struct.pack("<QQQII", 0, len(code), 0x200 + 32, 5, 4)
            (Path(cache) / "dyld_shared_cache_arm64e").write_bytes(
                bytes(header) + mapping + code)
            result = self.run_census(cache)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("executable words scanned: 8 ", result.stdout)
        self.assertRegex(result.stdout, r"fp16 scalar \(approx\)\s+1\s")
        self.assertRegex(result.stdout, r"sdot/udot vector\s+4\s")


if __name__ == "__main__":
    unittest.main()
