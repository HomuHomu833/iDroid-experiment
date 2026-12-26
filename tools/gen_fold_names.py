# SPDX-License-Identifier: GPL-3.0-or-later

# /// script
# requires-python = ">=3.11"
# ///
"""Generate kernel/gen/fold_names.inc: what each character of a file's name becomes before APFS, as a Mac
formats its volumes, compares two names. From the Unicode data Python has: canonical decomposition and full
case folding.

usage: python3 tools/gen_fold_names.py
       python3 tools/gen_fold_names.py --check    on a Mac: hold the table against its own file system
"""
import os
import sys
import tempfile
import unicodedata as U


def nfd(s: str) -> str:
    return U.normalize("NFD", s)


def key(s: str) -> str:
    return nfd(nfd(s).casefold())


def assigned():
    for c in range(0x20, 0x30000):
        if 0xD800 <= c < 0xF900 and not 0xF900 <= c:
            continue
        if 0x3400 <= c < 0xA000 and c % 64 or 0xAC00 <= c < 0xD7A4 and c % 97 or 0x20000 <= c < 0x2F800 and c % 512:
            continue  # a sample of the ideographs and Hangul, which are regular
        if chr(c) != "/" and U.category(chr(c)) not in ("Cn", "Cs", "Co"):
            yield c


def ranges(cs):
    out = []
    for c in cs:
        if out and c - out[-1][1] <= 1:
            out[-1][1] = c
        else:
            out.append([c, c])
    return " ".join(f"{a:04X}" if a == b else f"{a:04X}-{b:04X}" for a, b in out) or "none"


def check() -> int:
    """Makes a file of each character's name and looks for it by the names the table says are the same."""
    refused, unlike, extra, n = [], {}, {}, 0
    with tempfile.TemporaryDirectory() as d:
        there = lambda s: os.path.exists(os.path.join(d, s))
        for c in assigned():
            name = "x" + chr(c)
            try:
                os.close(os.open(os.path.join(d, name), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            except OSError as e:
                refused.append((c, e.errno))
                continue
            n += 1
            ways = {"nfd": nfd(name), "nfc": U.normalize("NFC", name), "full": key(name), "lower": name.lower(),
                    "upper": name.upper(), "title": "x" + chr(c).title(), "nfkc": U.normalize("NFKC", name)}
            for way, other in ways.items():
                if other == name:
                    continue
                if there(other) != (key(other) == key(name)):
                    (unlike if key(other) == key(name) else extra).setdefault(way, []).append(c)
            os.unlink(os.path.join(d, name))
        listed = {}
        for s in ("CafE\u0301", "Caf\u00c9"):
            open(os.path.join(d, s), "w").close()
            listed[ascii(s)] = [ascii(x) for x in os.listdir(d)]
            os.unlink(os.path.join(d, s))
    print(f"Unicode {U.unidata_version}, {n} characters")
    for errno in sorted({e for _, e in refused}):
        print(f"refused with {errno}: {ranges([c for c, e in refused if e == errno])}")
    for way, cs in unlike.items():
        print(f"the table has them the same, the Mac does not ({way}, {len(cs)}): {ranges(cs)}")
    for way, cs in extra.items():
        print(f"the Mac has them the same, the table does not ({way}, {len(cs)}): {ranges(cs)}")
    print("as listed:", listed)
    return bool(unlike or extra)


if __name__ == "__main__":
    sys.exit(check() if "--check" in sys.argv else __doc__)
