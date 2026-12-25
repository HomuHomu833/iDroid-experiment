#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Lightweight interactive web viewer for ikernel's panel link (port 27042)."""

import argparse
import io
import json
import math
import socket
import struct
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from PIL import Image

FRAME, POWER, TOUCH, KEY = 0x42464449, 0x57504449, 0x43544449, 0x594B4449
POINTER, WHEEL = 0x54504449, 0x52434449  # kernel/hostlink.h

HTML_PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>iDroid (Docker)</title>
<style>
  * { box-sizing: border-box; user-select: none; -webkit-user-select: none; }
  body {
    margin: 0; background: #111; color: #eee; font-family: system-ui, -apple-system, sans-serif;
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    min-height: 100vh; gap: 12px;
  }
  #stage {
    position: relative; background: #000; border-radius: 28px; overflow: hidden;
    box-shadow: 0 20px 60px rgba(0,0,0,0.7), 0 0 0 2px #333;
    max-height: 86vh; display: flex; align-items: center; justify-content: center;
  }
  #screen {
    display: block; max-height: 86vh; max-width: 92vw; width: auto; height: auto;
    touch-action: none; cursor: pointer;
  }
  #status {
    position: absolute; inset: 0; display: flex; align-items: center; justify-content: center;
    background: rgba(0,0,0,0.75); font-size: 15px; padding: 24px; text-align: center;
  }
  .bar { display: flex; gap: 8px; flex-wrap: wrap; justify-content: center; }
  button {
    background: #222; color: #eee; border: 1px solid #444; border-radius: 8px;
    padding: 8px 14px; font-size: 13px; cursor: pointer;
  }
  button:hover { background: #333; }
  .meta { font-size: 12px; color: #888; }
</style>
</head>
<body>
  <div id="stage">
    <img id="screen" src="/stream.mjpg" alt="iOS screen" draggable="false">
    <div id="status">Booting iOS... waiting for backboardd framebuffer</div>
  </div>
  <div class="bar" id="phone">
    <button onclick="homeSwipe()">Home Swipe</button>
    <button onclick="sendKey('power')">Wake / Power</button>
    <button onclick="sendKey('volup')">Vol +</button>
    <button onclick="sendKey('voldown')">Vol -</button>
    <button onclick="controlCenter()">Control Center</button>
  </div>
  <div class="meta" id="meta">Connecting...</div>
<script>
const img = document.getElementById('screen');
const statusEl = document.getElementById('status');
const metaEl = document.getElementById('meta');

const MAC = /*MAC*/false;
const SYSTEM = MAC ? 'macOS' : 'iOS';
let down = false;
const sendQueue = [];
let flushing = false;

function coords(e) {
  const r = img.getBoundingClientRect();
  return [
    Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)),
    Math.min(1, Math.max(0, (e.clientY - r.top) / r.height)),
  ];
}

async function flushQueue() {
  if (flushing) return;
  flushing = true;
  try {
    while (sendQueue.length > 0) {
      const item = sendQueue.shift();
      try {
        await fetch(item.path, {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(item.body),
        });
      } catch (_) {}
    }
  } finally {
    flushing = false;
  }
}

function post(path, body) {
  // Coalesce consecutive move events already queued while keeping down/up/cancel strictly ordered.
  const last = sendQueue[sendQueue.length - 1];
  if (last && last.path === path && (
    (path === '/api/touch' && body.phase === 1 && last.body.phase === 1) ||
    (path === '/api/pointer' && body.buttons === last.body.buttons)
  )) {
    last.body = body;
  } else {
    sendQueue.push({path, body});
  }
  flushQueue();
}

// A Mac: the browser's mouse and keyboard are its own.
const HID = {
  Enter: 0x28, Escape: 0x29, Backspace: 0x2A, Tab: 0x2B, Space: 0x2C, Minus: 0x2D, Equal: 0x2E,
  BracketLeft: 0x2F, BracketRight: 0x30, Backslash: 0x31, Semicolon: 0x33, Quote: 0x34, Backquote: 0x35,
  Comma: 0x36, Period: 0x37, Slash: 0x38, CapsLock: 0x39, Home: 0x4A, PageUp: 0x4B, Delete: 0x4C,
  End: 0x4D, PageDown: 0x4E, ArrowRight: 0x4F, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
  NumpadDivide: 0x54, NumpadMultiply: 0x55, NumpadSubtract: 0x56, NumpadAdd: 0x57, NumpadEnter: 0x58,
  NumpadDecimal: 0x63, IntlBackslash: 0x64,
  ControlLeft: 0xE0, ShiftLeft: 0xE1, AltLeft: 0xE2, MetaLeft: 0xE3,
  ControlRight: 0xE4, ShiftRight: 0xE5, AltRight: 0xE6, MetaRight: 0xE7,
};
function usageOf(code) {
  let m;
  if ((m = /^Key([A-Z])$/.exec(code))) return 0x04 + m[1].charCodeAt(0) - 65;
  if ((m = /^Digit([0-9])$/.exec(code))) return m[1] === '0' ? 0x27 : 0x1D + Number(m[1]);
  if ((m = /^Numpad([0-9])$/.exec(code))) return m[1] === '0' ? 0x62 : 0x58 + Number(m[1]);
  if ((m = /^F([1-9]|1[0-2])$/.exec(code))) return 0x39 + Number(m[1]);
  return HID[code];
}
if (MAC) {
  document.getElementById('phone').style.display = 'none';
  img.style.maxWidth = '98vw';
  document.getElementById('stage').style.borderRadius = '6px';
  const held = new Set();
  let buttons = 0, at = [0.5, 0.5];
  const pointer = (e) => {
    e.preventDefault();
    if (e.type === 'pointerdown') img.setPointerCapture(e.pointerId);
    at = coords(e);
    buttons = e.type === 'pointercancel' ? 0 : e.buttons & 31;
    post('/api/pointer', {buttons, x: at[0], y: at[1]});
  };
  for (const t of ['pointerdown', 'pointermove', 'pointerup', 'pointercancel']) img.addEventListener(t, pointer);
  img.addEventListener('contextmenu', (e) => e.preventDefault());
  img.addEventListener('wheel', (e) => {
    e.preventDefault();
    const unit = e.deltaMode === 0 ? 0.03 : 1;  // a notch is 100 pixels or 3 lines, and 3 on the link
    const turn = (d) => Math.max(-100, Math.min(100, d * unit));
    post('/api/wheel', {dx: turn(e.deltaX), dy: turn(e.deltaY)});
  }, {passive: false});
  const key = (usage, isDown) => {
    if (isDown) held.add(usage); else held.delete(usage);
    post('/api/hid', {usage, down: isDown});
  };
  window.addEventListener('keydown', (e) => {
    const usage = usageOf(e.code);
    if (usage === undefined) return;
    e.preventDefault();
    if (!e.repeat) key(usage, true);
  });
  window.addEventListener('keyup', (e) => {
    const usage = usageOf(e.code);
    if (usage === undefined) return;
    e.preventDefault();
    if (held.has(usage)) key(usage, false);
    // A browser on a Mac tells of no key let go while Command is held.
    if (usage === 0xE3 || usage === 0xE7) for (const u of [...held]) if (u < 0xE0) key(u, false);
  });
  window.addEventListener('blur', () => {  // what is let go elsewhere is not told here
    for (const u of [...held]) key(u, false);
    if (buttons) { buttons = 0; post('/api/pointer', {buttons, x: at[0], y: at[1]}); }
  });
}

if (!MAC) img.addEventListener('pointerdown', (e) => {
  e.preventDefault();
  img.setPointerCapture(e.pointerId);
  down = true;
  const [x, y] = coords(e);
  post('/api/touch', {phase: 0, x, y});
});
img.addEventListener('pointermove', (e) => {
  if (!down) return;
  const [x, y] = coords(e);
  post('/api/touch', {phase: 1, x, y});
});
function endPointer(e, phase) {
  if (!down) return;
  down = false;
  const [x, y] = coords(e);
  post('/api/touch', {phase, x, y});
}
img.addEventListener('pointerup', (e) => endPointer(e, 2));
img.addEventListener('pointercancel', (e) => endPointer(e, 3));

function sendKey(name) { post('/api/key', {name}); }
function homeSwipe() { post('/api/swipe', {x0: 0.5, y0: 0.995, x1: 0.5, y1: 0.4, duration: 0.25}); }
function controlCenter() { post('/api/swipe', {x0: 0.85, y0: 0.0, x1: 0.85, y1: 0.45, duration: 0.25}); }

async function pollStatus() {
  try {
    const r = await fetch('/api/status');
    const s = await r.json();
    if (s.connected && s.frames > 0) {
      statusEl.style.display = 'none';
      metaEl.textContent = `Connected | ${s.width}x${s.height} | frame #${s.frames} | panel ${s.power ? 'on' : 'off'}`;
    } else {
      statusEl.style.display = 'flex';
      statusEl.textContent = s.connected
        ? `Connected to panel link; waiting for first ${SYSTEM} frame...`
        : `Booting ${SYSTEM}... waiting for the panel link`;
      metaEl.textContent = s.connected ? 'Waiting for first frame...' : 'Waiting for the panel link...';
    }
  } catch (e) {
    // The stream does not start again by itself: a page opened anew has one.
    statusEl.style.display = 'flex';
    statusEl.textContent = 'The viewer does not answer. Reload this page once it runs again.';
    metaEl.textContent = 'Not connected';
  }
  setTimeout(pollStatus, 1000);
}
pollStatus();
</script>
</body>
</html>
"""

KEY_CODES = {
    "power": (0x0C, 0x30),
    "volup": (0x0C, 0xE9),
    "voldown": (0x0C, 0xEA),
    "home": (0x0C, 0x40),
}


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(1 << 20, n - len(buf)))
        if not chunk:
            raise EOFError("panel link closed")
        buf += chunk
    return bytes(buf)


class PanelBridge:
    def __init__(self, host: str, port: int, max_width: int = 720):
        self.max_width = max_width
        self.host = host
        self.port = port
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.sock: socket.socket | None = None
        self.send_lock = threading.Lock()
        self.input_lock = threading.Lock()
        self.connected = False
        self.power = True
        self.width = 0
        self.height = 0
        self.frames = 0
        self.jpeg: bytes | None = None

    def start(self) -> None:
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()

    def _loop(self) -> None:
        while True:
            s = None
            try:
                s = socket.create_connection((self.host, self.port), timeout=5.0)
                s.settimeout(None)
                with self.lock:
                    self.sock = s
                    self.connected = True
                while True:
                    magic, a, b, c = struct.unpack("<4I", recv_exact(s, 16))
                    if magic == FRAME:
                        rgba = recv_exact(s, a * b * 4)
                        img = Image.frombytes("RGBA", (a, b), rgba).convert("RGB")
                        # Scale down slightly if huge to keep MJPEG responsive
                        if a > self.max_width:
                            nh = int(b * self.max_width / a)
                            img = img.resize((self.max_width, nh), Image.Resampling.BILINEAR)
                        out = io.BytesIO()
                        img.save(out, format="JPEG", quality=82)
                        jpg = out.getvalue()
                        with self.cond:
                            self.width = a
                            self.height = b
                            self.frames += 1
                            self.jpeg = jpg
                            self.cond.notify_all()
                    elif magic == POWER:
                        with self.lock:
                            self.power = bool(a)
            except Exception:
                with self.lock:
                    self.connected = False
                    self.sock = None
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
                time.sleep(1.0)

    def send_raw(self, data: bytes) -> bool:
        with self.lock:
            s = self.sock
        if s is None:
            return False
        try:
            with self.send_lock:
                s.sendall(data)
            return True
        except Exception:
            return False

    def _send_touch(self, phase: int, x: float, y: float, finger: int = 1) -> bool:
        return self.send_raw(struct.pack("<IIIff", TOUCH, finger, phase, float(x), float(y)))

    def touch(self, phase: int, x: float, y: float, finger: int = 1) -> bool:
        with self.input_lock:
            return self._send_touch(phase, x, y, finger)

    def key(self, name: str) -> bool:
        if name not in KEY_CODES:
            return False
        page, usage = KEY_CODES[name]
        with self.input_lock:
            ok = self.send_raw(struct.pack("<IIIII", KEY, page, usage, 1, 0))
            if not ok:
                return False
            time.sleep(0.06)
            return self.send_raw(struct.pack("<IIIII", KEY, page, usage, 0, 0))

    def pointer(self, buttons: int, x: float, y: float) -> bool:
        with self.input_lock:
            return self.send_raw(struct.pack("<IIIff", POINTER, buttons, 1, x, y))  # 1: x, y across the panel

    def wheel(self, dx: float, dy: float) -> bool:
        with self.input_lock:
            return self.send_raw(struct.pack("<IffII", WHEEL, dy, dx, 0, 0))

    def hid(self, usage: int, down: bool) -> bool:
        with self.input_lock:
            return self.send_raw(struct.pack("<IIIII", KEY, 0x07, usage, int(down), 0))

    def swipe(self, x0: float, y0: float, x1: float, y1: float, duration: float = 0.25) -> None:
        duration = max(0.02, min(float(duration), 5.0))
        steps = max(2, int(duration * 60))
        with self.input_lock:
            if not self._send_touch(0, x0, y0):
                return
            for i in range(1, steps + 1):
                t = i / steps
                time.sleep(duration / steps)
                self._send_touch(1, x0 + (x1 - x0) * t, y0 + (y1 - y0) * t)
            self._send_touch(2, x1, y1)


MAX_CONTROL_BODY = 1 << 20


class InvalidContentLength(ValueError):
    pass


class ContentTooLarge(ValueError):
    pass


class InvalidControl(ValueError):
    """A control request whose body names something the panel cannot use."""


def control_number(data: dict, key: str, default, low: float, high: float):
    """The number `key` of a control body, or InvalidControl saying what is wrong with it."""
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidControl(f"{key} is not a number")
    if not math.isfinite(value) or not low <= value <= high:
        raise InvalidControl(f"{key} is outside {low:g}..{high:g}")
    return value


def parse_content_length(value: str | None) -> int:
    """Length of a JSON control request; reject missing, invalid, negative or huge values."""
    if value is None:
        raise InvalidContentLength("missing Content-Length")
    value = value.strip()
    if not value or not value.isascii() or not value.isdigit():
        raise InvalidContentLength("invalid Content-Length")
    # Bound the digits before int(): Python 3.11+ refuses very long digit strings itself
    # (ValueError, not our error type), and leading zeros count toward that limit. A body
    # over MAX_CONTROL_BODY is rejected whatever the remaining digits are.
    digits = value.lstrip("0") or "0"
    if len(digits) > len(str(MAX_CONTROL_BODY)):
        raise ContentTooLarge("control request body too large")
    length = int(digits)
    if length > MAX_CONTROL_BODY:
        raise ContentTooLarge("control request body too large")
    return length


def _host_matches(url_header: str, host_header: str) -> bool:
    parsed = urlparse(url_header)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return parsed.netloc.lower() == host_header.strip().lower()


def _reject_constant(name: str):
    raise InvalidControl(f"{name} is not a number the panel can use")


def make_handler(bridge: PanelBridge, mac: bool = False):
    page = HTML_PAGE.replace("/*MAC*/false", "true").replace("iOS", "macOS") if mac else HTML_PAGE

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _same_origin_ok(self) -> bool:
            host = self.headers.get("Host", "").strip()
            if not host:
                return False
            sec_fetch_site = self.headers.get("Sec-Fetch-Site")
            if sec_fetch_site is not None and sec_fetch_site.strip().lower() != "same-origin":
                return False
            origin = self.headers.get("Origin")
            if origin is not None:
                if origin.strip().lower() == "null" or not _host_matches(origin, host):
                    return False
            else:
                referer = self.headers.get("Referer")
                if referer is not None and not _host_matches(referer, host):
                    return False
            ctype = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                return False
            return True

        def do_GET(self):
            if self.path in ("/", "/index.html"):
                body = page.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/status":
                with bridge.lock:
                    payload = json.dumps(
                        {
                            "connected": bridge.connected,
                            "power": bridge.power,
                            "width": bridge.width,
                            "height": bridge.height,
                            "frames": bridge.frames,
                        }
                    ).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            elif self.path == "/frame.jpg":
                with bridge.lock:
                    jpg = bridge.jpeg
                if not jpg:
                    self.send_error(HTTPStatus.SERVICE_UNAVAILABLE, "no frame yet")
                    return
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(jpg)))
                self.end_headers()
                self.wfile.write(jpg)
            elif self.path == "/stream.mjpg":
                self.close_connection = True
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                last_seq = -1
                again = False  # Chrome shows a picture when the next one begins: a still one goes twice
                try:
                    while True:
                        with bridge.cond:
                            while bridge.frames == last_seq or bridge.jpeg is None:
                                if not bridge.cond.wait(timeout=0.1 if again else 2.0) and again:
                                    break
                            again = bridge.frames != last_seq
                            jpg = bridge.jpeg
                            last_seq = bridge.frames
                        self.wfile.write(
                            b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: "
                            + str(len(jpg)).encode()
                            + b"\r\n\r\n"
                            + jpg
                            + b"\r\n"
                        )
                        self.wfile.flush()
                except Exception:
                    pass
            else:
                self.send_error(HTTPStatus.NOT_FOUND)

        def do_POST(self):
            if not self._same_origin_ok():
                self.send_error(HTTPStatus.FORBIDDEN, "cross-origin or non-JSON control request rejected")
                return
            try:
                n = parse_content_length(self.headers.get("Content-Length"))
            except ContentTooLarge as e:
                self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, str(e))
                return
            except InvalidContentLength as e:
                self.send_error(HTTPStatus.BAD_REQUEST, str(e))
                return
            raw = self.rfile.read(n) if n > 0 else b""
            try:
                # NaN and Infinity are not JSON, and the panel cannot use them.
                data = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
            except InvalidControl as e:
                self.send_error(HTTPStatus.BAD_REQUEST, str(e))
                return
            except Exception:
                self.send_error(HTTPStatus.BAD_REQUEST, "control body is not JSON")
                return
            if not isinstance(data, dict):
                self.send_error(HTTPStatus.BAD_REQUEST, "control body is not a JSON object")
                return
            try:
                if self.path == "/api/touch":
                    phase = int(control_number(data, "phase", 0, 0, 3))
                    bridge.touch(phase, control_number(data, "x", 0.5, 0.0, 1.0),
                                 control_number(data, "y", 0.5, 0.0, 1.0))
                elif self.path == "/api/key":
                    name = data.get("name", "")
                    if not isinstance(name, str) or name not in KEY_CODES:
                        raise InvalidControl(f"unknown key: {name!r}")
                    bridge.key(name)
                elif self.path == "/api/pointer":
                    bridge.pointer(int(control_number(data, "buttons", 0, 0, 31)),
                                   control_number(data, "x", 0.5, 0.0, 1.0),
                                   control_number(data, "y", 0.5, 0.0, 1.0))
                elif self.path == "/api/wheel":
                    bridge.wheel(control_number(data, "dx", 0.0, -100.0, 100.0),
                                 control_number(data, "dy", 0.0, -100.0, 100.0))
                elif self.path == "/api/hid":
                    if not isinstance(data.get("down"), bool):
                        raise InvalidControl("down is not true or false")
                    bridge.hid(int(control_number(data, "usage", None, 0x04, 0xE7)), data["down"])
                elif self.path == "/api/swipe":
                    bridge.swipe(
                        control_number(data, "x0", 0.5, 0.0, 1.0),
                        control_number(data, "y0", 0.99, 0.0, 1.0),
                        control_number(data, "x1", 0.5, 0.0, 1.0),
                        control_number(data, "y1", 0.4, 0.0, 1.0),
                        control_number(data, "duration", 0.25, 0.0, 60.0),
                    )
                else:
                    self.send_error(HTTPStatus.NOT_FOUND)
                    return
            except InvalidControl as e:
                self.send_error(HTTPStatus.BAD_REQUEST, str(e))
                return
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--panel-host", default="127.0.0.1")
    ap.add_argument("--panel-port", type=int, default=27042)
    ap.add_argument("--listen-host", default="0.0.0.0")
    ap.add_argument("--listen-port", type=int, default=8080)
    ap.add_argument("--mac", action="store_true", help="the guest is macOS: send a mouse and a keyboard")
    args = ap.parse_args()

    bridge = PanelBridge(args.panel_host, args.panel_port, 1920 if args.mac else 720)
    bridge.start()
    srv = ThreadingHTTPServer((args.listen_host, args.listen_port), make_handler(bridge, args.mac))
    print(f"[web-panel] listening on http://{args.listen_host}:{args.listen_port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
