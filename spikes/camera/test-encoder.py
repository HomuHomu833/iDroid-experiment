#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the foreground app's video encoder bridge with synthetic NV12 frames: the camera's AVC and the
AirPlay screen's HEVC. Requires adb and ffmpeg."""
import argparse
import random
import struct
import subprocess
import threading
import time


def record(command, mode, width, height, frames, pause=False, sync=2, rates=None):
    """The Annex B stream and each frame's size. `rates` are new bit rates by frame number."""
    screen = mode == 9
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as link:
        def read(count):
            data = link.stdout.read(count)
            if len(data) != count:
                raise RuntimeError("Hardware encoder unavailable")
            return data

        try:
            link.stdin.write(bytes([mode]))
            link.stdin.flush()
            if screen and struct.unpack(">I", read(4)) != (1,):
                raise ValueError("Invalid readiness reply")
            link.stdin.write(struct.pack(">II", width, height) + (struct.pack(">II", 60, RATE) if screen else b""))
            link.stdin.flush()
            kinds = [32, 33, 34] if screen else [7, 8]
            stream = bytearray()
            for size, kind in zip(struct.unpack(f">{len(kinds)}I", read(4 * len(kinds))), kinds):
                param = read(size)
                if (param[0] >> 1 & 63 if screen else param[0] & 31) != kind:
                    raise ValueError("Invalid parameter set")
                stream.extend(b"\0\0\0\1" + param)
            sizes = []
            # Fill the guest encoder's six slots before reading the first reply.
            for start in range(0, len(frames), 6):
                if pause and start == 6:
                    # An established session must outlive the five-second handshake timeout.
                    time.sleep(5.6)
                batch = [bytes([i == sync]) + (struct.pack(">I", (rates or {}).get(i, 0)) if screen else b"") + pixels
                         for i, pixels in enumerate(frames[start:start + 6], start)]
                # Beside the replies, as the guest sends: a large one can wait for its reader.
                writer = threading.Thread(target=lambda: (link.stdin.writelines(batch), link.stdin.flush()))
                writer.start()
                for i in range(start, start + len(batch)):
                    size, = struct.unpack(">i", read(4))
                    if i in (0, sync) and size <= 0:
                        raise ValueError(f"Missing sync frame {i}")
                    if screen and i not in (0, sync) and size > 0:
                        raise ValueError(f"Sync frame {i} that nobody asked for")
                    stream.extend(read(abs(size)))
                    sizes.append(abs(size))
                writer.join()
            return stream, sizes
        finally:
            link.terminate()


def check_colors(stream, kind, width, height, hold):
    raw = subprocess.check_output(["ffmpeg", "-v", "error", "-xerror", "-f", kind, "-i", "pipe:0",
                                   "-pix_fmt", "yuv420p", "-f", "rawvideo", "pipe:1"], input=stream)
    frame = width * height * 3 // 2
    if len(raw) != frame * len(COLORS) * hold:
        raise ValueError("Wrong frame count or dimensions")
    for i, expected in enumerate(COLORS):
        actual = tuple(raw[((i + 1) * hold - 1) * frame + offset] for offset in (0, width * height, width * height * 5 // 4))
        if any(abs(a - b) > 8 for a, b in zip(actual, expected)):
            raise ValueError(f"Color {i} expected YUV {expected}, got {actual}")


def moving(width, height, count):
    """A noisy picture that scrolls, which no encoder gets below its bit rate for free."""
    noise = random.Random(1).randbytes(width * (height + 8 * count))
    luma = bytes(16 + (b >> 2) for b in noise)
    return [luma[8 * i * width:(8 * i + height) * width] + b"\x80" * (width * height // 2) for i in range(count)]


RATE = 8_000_000
COLORS = [(81, 90, 240), (145, 54, 34), (41, 240, 110), (235, 128, 128),
          (16, 128, 128), (170, 166, 16), (106, 202, 222)]

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--package", default="dev.idroid.panel")
args = parser.parse_args()
bridge = ["adb", "shell", "-T", "run-as", args.package, "toybox", "nc", "-W", "8", "-U", "files/camera.sock"]
w, h = 1280, 720
# The screen's encoder spends little on the first frame of a whole new picture and refines the next ones.
for mode, name, kind, hold in ((8, "AVC", "h264", 1), (9, "HEVC", "hevc", 6)):
    solid = [bytes([y]) * (w * h) + bytes([u, v]) * (w * h // 4) for y, u, v in COLORS for _ in range(hold)]
    for attempt in range(2):
        data, _ = record(bridge, mode, w, h, solid, pause=attempt == 0)
        check_colors(data, kind, w, h, hold)
        print(f"{name} session {attempt + 1}: sync frames and YUV colors OK")

# Half a second to settle, a second at the first rate, then at half of it.
_, sizes = record(bridge, 9, 640, 480, moving(640, 480, 180), sync=0, rates={90: RATE // 2})
for first, last, rate in ((30, 90, RATE), (120, 180, RATE // 2)):
    bits = sum(sizes[first:last]) * 8
    print(f"HEVC at {rate / 1e6:g} Mbps: {bits / 1e6:.1f}")
    if not rate * 0.5 < bits < rate * 1.5:
        raise ValueError("The encoder does not keep to its bit rate")
