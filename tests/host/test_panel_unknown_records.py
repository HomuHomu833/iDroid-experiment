# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that panel.py passes over a record it does not know, and still refuses what is no record."""
import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import panel  # noqa: E402


def magic(tag):
    return int.from_bytes(tag.encode("ascii"), "little")


class UnknownRecords(unittest.TestCase):
    def read(self, data):
        client, server = socket.socketpair()
        with client, server:
            server.sendall(data)
            server.shutdown(socket.SHUT_WR)
            return panel.read_message(client)

    def test_what_is_a_link_magic(self):
        for tag in ("IDFB", "IDX0", "IXLO", "I999"):
            with self.subTest(tag=tag):
                self.assertTrue(panel.link_magic(magic(tag)))
        for value in (0, 0xFFFFFFFF, magic("IDdm"), magic("XDDM"), magic("IDD "), magic("idfb")):
            with self.subTest(value=hex(value)):
                self.assertFalse(panel.link_magic(value))

    def test_an_unknown_record_is_passed_over(self):
        newer = struct.pack("<4I", magic("IDZZ"), 1, 2, 3)
        private = struct.pack("<4I", magic("IXLO"), 4, 5, 6)
        power = struct.pack("<4I", panel.POWER, 1, 60, 0)
        self.assertEqual(self.read(newer + private + power), ("power", True))

    def test_a_frame_after_an_unknown_record_is_whole(self):
        pixels = bytes(range(16))
        frame = struct.pack("<4I", panel.FRAME, 2, 2, 7) + pixels
        newer = struct.pack("<4I", magic("IDZZ"), 0, 0, 0)
        self.assertEqual(self.read(newer + frame), ("frame", (2, 2, 7, pixels)))

    def test_known_peripheral_requests_are_still_passed_over(self):
        rate = struct.pack("<4I", panel.SENSOR_RATE, 1, 10000, 0)
        power = struct.pack("<4I", panel.POWER, 0, 60, 0)
        self.assertEqual(self.read(rate + power), ("power", False))

    def test_what_is_no_record_is_refused(self):
        with self.assertRaises(ValueError):
            self.read(struct.pack("<4I", 0x12345678, 0, 0, 0))
        with self.assertRaises(ValueError):
            self.read(struct.pack("<4I", magic("IDdm"), 0, 0, 0))

    def test_the_link_closing_among_unknown_records_ends_the_read(self):
        with self.assertRaises(EOFError):
            self.read(struct.pack("<4I", magic("IDZZ"), 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
