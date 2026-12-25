# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for docker/fetch-firmware.py's retry handling."""

import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("fetch_firmware", ROOT / "docker/fetch-firmware.py")
fetch_firmware = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetch_firmware)


class ShortBodyResponse:
    status = 206

    def __init__(self, request):
        self.headers = {"Content-Range": "bytes 0-15/16"}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size):
        return b""


class FetchFirmwareTest(unittest.TestCase):
    @staticmethod
    def deflated_member():
        data = b"test member"
        compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw = compressor.compress(data) + compressor.flush()
        member = {"basename": "member.bin", "data": 10, "csize": len(raw), "usize": len(data),
                  "method": 8, "crc": zlib.crc32(data)}
        return member, raw, data

    def test_stored_member_is_published_directly(self):
        data = b"stored"
        member = {"basename": "member.bin", "data": 10, "csize": len(data), "usize": len(data),
                  "method": 0, "crc": zlib.crc32(data)}
        with tempfile.TemporaryDirectory() as out:
            part = Path(out) / "member.bin.part"
            part.write_bytes(data)
            fetch_firmware.fetch_member("https://example.invalid/archive.ipsw", out, member)
            self.assertEqual((Path(out) / "member.bin").read_bytes(), data)
            self.assertFalse(part.exists())

    def test_failed_publish_preserves_compressed_part_for_restart(self):
        member, raw, data = self.deflated_member()
        url = "https://example.invalid/archive.ipsw"
        with tempfile.TemporaryDirectory() as out, patch.object(fetch_firmware.urllib.request, "urlopen") as get:
            part = Path(out) / "member.bin.part"
            whole = Path(out) / "member.bin"
            part.write_bytes(raw)
            with patch.object(fetch_firmware.os, "replace", side_effect=OSError("publish failed")):
                with self.assertRaisesRegex(OSError, "publish failed"):
                    fetch_firmware.fetch_member(url, out, member)
            self.assertEqual(list(Path(out).iterdir()), [part])
            self.assertEqual(part.read_bytes(), raw)

            with patch.object(fetch_firmware.time, "sleep", side_effect=AssertionError("unexpected retry")):
                fetch_firmware.fetch_member(url, out, member)
            get.assert_not_called()
            self.assertEqual(whole.read_bytes(), data)
            self.assertEqual(list(Path(out).iterdir()), [whole])

    def test_failed_inflate_allows_a_fresh_download_on_restart(self):
        member, raw, data = self.deflated_member()
        url = "https://example.invalid/archive.ipsw"
        with tempfile.TemporaryDirectory() as out:
            whole = Path(out) / member["basename"]
            part = Path(out) / "member.bin.part"
            # A full-length part skips the download. The first block has a reserved type.
            part.write_bytes(b"\x07" * len(raw))
            response = io.BytesIO(raw)
            response.status = 206
            response.headers = {"Content-Range": f"bytes 10-{9 + len(raw)}/100"}
            with patch.object(fetch_firmware.urllib.request, "urlopen", return_value=response) as get:
                with self.assertRaisesRegex(RuntimeError, "member.bin"):
                    fetch_firmware.fetch_member(url, out, member)
                get.assert_not_called()
                self.assertFalse(whole.exists())
                self.assertFalse(part.exists())

                fetch_firmware.fetch_member(url, out, member)
                get.assert_called_once()
                self.assertEqual(get.call_args.args[0].get_header("Range"), f"bytes=10-{9 + len(raw)}")
                self.assertEqual(whole.read_bytes(), data)
                self.assertFalse(part.exists())

    def test_short_body_is_retried_then_fails(self):
        calls = []
        sleeps = []
        original_open = fetch_firmware.urllib.request.urlopen
        original_sleep = fetch_firmware.time.sleep

        def urlopen(request, **kwargs):
            calls.append(request)
            if len(calls) > 30:
                raise KeyboardInterrupt("short body looped without backoff")
            return ShortBodyResponse(request)

        fetch_firmware.urllib.request.urlopen = urlopen
        fetch_firmware.time.sleep = lambda seconds: sleeps.append(seconds)
        try:
            with tempfile.TemporaryDirectory() as out:
                member = {"basename": "member.bin", "data": 0, "csize": 16, "usize": 16, "method": 0, "crc": 0}
                with self.assertRaises(RuntimeError):
                    fetch_firmware.fetch_member("https://example.invalid/archive.ipsw", out, member)
                if len(calls) != 11 or not sleeps:
                    self.fail(f"calls={len(calls)} sleeps={sleeps}")
        finally:
            fetch_firmware.urllib.request.urlopen = original_open
            fetch_firmware.time.sleep = original_sleep


if __name__ == "__main__":
    unittest.main()
