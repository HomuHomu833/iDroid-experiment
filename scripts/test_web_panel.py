# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests of docker/web-panel.py's control request length parsing."""

import importlib.util
from pathlib import Path
import sys
import types
import unittest

# The panel only uses Pillow when decoding frames; provide the module for the parse tests.
if "PIL" not in sys.modules:
    pil = types.ModuleType("PIL")
    image = types.ModuleType("PIL.Image")
    image.Image = object
    pil.Image = image
    sys.modules["PIL"] = pil
    sys.modules["PIL.Image"] = image

spec = importlib.util.spec_from_file_location(
    "web_panel", Path(__file__).resolve().parent.parent / "docker" / "web-panel.py")
web_panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web_panel)


class ContentLength(unittest.TestCase):
    def test_valid_lengths(self):
        self.assertEqual(web_panel.parse_content_length("0"), 0)
        self.assertEqual(web_panel.parse_content_length(" 42 "), 42)

    def test_invalid_and_oversized(self):
        for bad in (None, "", "  ", "-1", "abc", "1.5", "+1", "1_0", "١٢"):
            with self.assertRaises(web_panel.InvalidContentLength, msg=repr(bad)):
                web_panel.parse_content_length(bad)
        with self.assertRaises(web_panel.ContentTooLarge):
            web_panel.parse_content_length(str(web_panel.MAX_CONTROL_BODY + 1))

    def test_many_digits(self):
        # Python 3.11+ refuses int() on very long digit strings with a ValueError of its own;
        # parse_content_length must raise its own errors (and handle zero padding) instead.
        with self.assertRaises(web_panel.ContentTooLarge):
            web_panel.parse_content_length("9" * 10000)
        self.assertEqual(web_panel.parse_content_length("0" * 10000), 0)
        self.assertEqual(web_panel.parse_content_length("0" * 5000 + "7"), 7)



class ControlBody(unittest.TestCase):
    """A control request the panel cannot carry out is answered, with the reason."""

    class Bridge:
        def __init__(self):
            self.calls = []

        def touch(self, phase, x, y, finger=1):
            self.calls.append(("touch", phase, x, y))
            return True

        def key(self, name):
            self.calls.append(("key", name))
            return True

        def swipe(self, x0, y0, x1, y1, duration=0.25):
            self.calls.append(("swipe", x0, y0, x1, y1, duration))

        def pointer(self, buttons, x, y):
            self.calls.append(("pointer", buttons, x, y))

        def wheel(self, dx, dy):
            self.calls.append(("wheel", dx, dy))

        def hid(self, usage, down):
            self.calls.append(("hid", usage, down))

    def post(self, path, body):
        import email.message
        import io
        bridge = self.Bridge()
        handler_class = web_panel.make_handler(bridge)
        handler = object.__new__(handler_class)
        handler.path = path
        headers = email.message.Message()
        headers["Content-Length"] = str(len(body))
        handler.headers = headers
        handler.rfile = io.BytesIO(body)
        handler.wfile = io.BytesIO()
        handler._same_origin_ok = lambda: True
        seen = {}
        handler.send_error = lambda code, message=None: seen.update(error=(int(code), message))
        handler.send_response = lambda code: seen.update(response=int(code))
        handler.send_header = lambda *args: None
        handler.end_headers = lambda: None
        handler.do_POST()
        return seen, bridge.calls

    def test_a_body_that_is_not_an_object_is_refused(self):
        for body in (b"[]", b"null", b'"hi"', b"3"):
            with self.subTest(body=body):
                seen, calls = self.post("/api/touch", body)
                self.assertEqual(seen.get("error", (None,))[0], 400)
                self.assertEqual(calls, [])

    def test_values_the_panel_cannot_use_are_refused(self):
        for body in (b'{"x": "abc"}', b'{"x": null}', b'{"phase": -1}', b'{"phase": 9}',
                     b'{"x": 1e300}', b'{"x": NaN}', b'{"y": Infinity}'):
            with self.subTest(body=body):
                seen, calls = self.post("/api/touch", body)
                self.assertEqual(seen.get("error", (None,))[0], 400)
                self.assertEqual(calls, [])

    def test_an_unknown_key_is_refused_instead_of_answered(self):
        seen, calls = self.post("/api/key", b'{"name": "nope"}')
        self.assertEqual(seen.get("error", (None,))[0], 400)
        self.assertEqual(calls, [])

    def test_a_good_body_still_reaches_the_panel(self):
        seen, calls = self.post("/api/touch", b'{"phase": 0, "x": 0.25, "y": 0.5}')
        self.assertEqual(seen.get("response"), 204)
        self.assertEqual(calls, [("touch", 0, 0.25, 0.5)])
        seen, calls = self.post("/api/key", b'{"name": "power"}')
        self.assertEqual(seen.get("response"), 204)
        self.assertEqual(calls, [("key", "power")])

    def test_a_macs_mouse_and_keyboard(self):
        for path, body, call in (
                ("/api/pointer", b'{"buttons": 2, "x": 0.25, "y": 0.5}', ("pointer", 2, 0.25, 0.5)),
                ("/api/wheel", b'{"dx": 0, "dy": -3}', ("wheel", 0, -3)),
                ("/api/hid", b'{"usage": 4, "down": true}', ("hid", 4, True))):
            with self.subTest(path=path):
                seen, calls = self.post(path, body)
                self.assertEqual(seen.get("response"), 204)
                self.assertEqual(calls, [call])
        for path, body in (("/api/pointer", b'{"buttons": 32}'), ("/api/wheel", b'{"dy": 1e9}'),
                           ("/api/hid", b'{"usage": 4}'), ("/api/hid", b'{"down": true}')):
            with self.subTest(path=path, body=body):
                seen, calls = self.post(path, body)
                self.assertEqual(seen.get("error", (None,))[0], 400)
                self.assertEqual(calls, [])

    def test_the_packets_are_the_panel_links(self):
        # kernel/hostlink.h: 20 bytes, the four letters first.
        bridge, sent = web_panel.PanelBridge("", 0), []
        bridge.send_raw = lambda data: sent.append(data) or True
        bridge.pointer(1, 0.0, 1.0)
        bridge.wheel(0.0, 3.0)
        bridge.hid(0x04, True)
        self.assertEqual([p[:4] for p in sent], [b"IDPT", b"IDCR", b"IDKY"])
        self.assertEqual([len(p) for p in sent], [20, 20, 20])

if __name__ == "__main__":
    unittest.main()
