#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""List the BSD syscalls and Mach traps in kernel/gen/trap_names.inc that no kernel/*.cpp
names (as B_<name> or M_<name>), i.e. ones that only reach the generic "missing" path.

usage: python3 tools/trap_coverage.py
"""
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
gen = (root / "kernel/gen/trap_names.inc").read_text()
code = "".join(p.read_text() for p in (root / "kernel").glob("*.cpp"))
for label, prefix, start, end in (("BSD", "B_", "kBsd[", "kMach["), ("Mach", "M_", "kMach[", None)):
    block = gen[gen.index(start):gen.index(end) if end else None]
    block = block[:block.index("};")]
    names = re.findall(r'\{"(\w+)",', block)
    handled = set(re.findall(rf"\b{prefix}(\w+)", code))
    missing = [n for n in names if n not in handled]
    print(f"{label}: {len(names)} named, {len(missing)} not handled")
    if missing:
        print("  " + " ".join(missing))
