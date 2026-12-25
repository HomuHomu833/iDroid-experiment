# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that the commands that write PNGs say so when the directory is not there."""
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import panel  # noqa: E402


class OutputDirectoryTest(unittest.TestCase):
    def run_command(self, argv, keep=()):
        with patch.object(panel.socket, "create_connection"), patch.object(panel, "Frames") as frames, \
             patch.object(panel.time, "sleep"), patch.object(panel, "write_png") as png:
            frames.return_value.cond = threading.Condition()
            frames.return_value.keep = list(keep)
            try:
                panel.main(list(argv))
                outcome = None
            except SystemExit as e:
                outcome = e
        return outcome, png

    def test_watch_refuses_a_directory_that_is_not_there(self):
        missing = "/nonexistent-idroid-dir"
        with patch.object(panel.time, "sleep") as sleep:
            exit_, png = self.run_command(["watch", missing])
        self.assertIsNotNone(exit_)
        self.assertIn(missing, str(exit_.code))
        png.assert_not_called()
        sleep.assert_not_called()

    def test_save_refuses_a_directory_that_is_not_there(self):
        missing = "/nonexistent-idroid-dir"
        exit_, png = self.run_command(["rec", "save", missing])
        self.assertIsNotNone(exit_)
        self.assertIn(missing, str(exit_.code))
        png.assert_not_called()

    def test_a_directory_that_is_there_still_takes_the_frames(self):
        with tempfile.TemporaryDirectory() as d:
            exit_, png = self.run_command(["save", d], keep=[(1, 1, 7, b"\x00" * 4)])
            self.assertIsNone(exit_)
            png.assert_called_once()
            self.assertTrue(str(png.call_args[0][0]).startswith(d))
            exit_, png = self.run_command(["watch", d])
            self.assertIsNone(exit_)


    def test_wake_says_when_the_panel_stays_off(self):
        with patch.object(panel.socket, "create_connection"), patch.object(panel, "Frames") as frames, \
             patch.object(panel.time, "sleep"):
            frames.return_value.cond = threading.Condition()
            frames.return_value.on = False
            frames.return_value.closed = False
            with self.assertRaises(SystemExit) as caught:
                panel.main(["wake"])
        self.assertIn("still off", str(caught.exception.code))

    def test_wake_stays_quiet_when_the_panel_comes_on(self):
        with patch.object(panel.socket, "create_connection"), patch.object(panel, "Frames") as frames, \
             patch.object(panel.time, "sleep"):
            frames.return_value.cond = threading.Condition()
            frames.return_value.on = True
            frames.return_value.closed = False
            panel.main(["wake"])

    def test_read_message_rejects_bad_magic_and_dimensions(self):
        import struct

        class FakeSock:
            def __init__(self, data):
                self.data = bytearray(data)

            def recv(self, n):
                out = bytes(self.data[:n])
                del self.data[:n]
                return out

        with self.assertRaises(ValueError):
            panel.read_message(FakeSock(struct.pack("<4I", 0x12345678, 1, 1, 0)))
        with self.assertRaises(ValueError):
            panel.read_message(FakeSock(struct.pack("<4I", panel.FRAME, 0, 10, 0)))
        with self.assertRaises(ValueError):
            panel.read_message(FakeSock(struct.pack("<4I", panel.FRAME, 10000, 10000, 0)))

    def test_frames_settled_reports_validation_error(self):
        import struct

        class FakeSock:
            def __init__(self, data):
                self.data = bytearray(data)

            def recv(self, n):
                out = bytes(self.data[:n])
                del self.data[:n]
                return out

        reader = panel.Frames(FakeSock(struct.pack("<4I", panel.FRAME, 0, 10, 0)))
        reader.start()
        reader.join(timeout=2)
        with self.assertRaises(EOFError) as caught:
            reader.settled(0.1)
        self.assertIn("invalid panel frame dimensions", str(caught.exception))

    def test_listen_rejects_zero_rate_or_channels(self):
        import struct

        class FakeSock:
            def __init__(self, data):
                self.data = bytearray(data)

            def recv(self, n):
                out = bytes(self.data[:n])
                del self.data[:n]
                return out

        for rate, channels in ((0, 2), (48000, 0)):
            with self.assertRaises(SystemExit):
                panel._listen(FakeSock(struct.pack("<4I", panel.AUDIO, rate, channels, 16)), "out.wav", 0.1)


if __name__ == "__main__":
    unittest.main()
