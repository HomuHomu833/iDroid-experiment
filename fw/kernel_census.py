# SPDX-License-Identifier: GPL-3.0-or-later
"""What the firmware's shared cache can ask the kernel, against what ikernel answers.

iOS 27 has no published source, so this reads the cache itself:

  syscalls  every `mov x16, #N; svc #0x80` stub: BSD numbers (N >= 0) and Mach traps (N < 0),
            each against kernel/gen/trap_names.inc (XNU 26.5). A BSD number that is a hole
            in 26.5 is a syscall iOS 27 added (as pipe2 148 and dup3 149 were); one with a
            name is checked for a `case B_<name>` in kernel/.
  sysctls   every C string that looks like a sysctl name, against the names kernel/ knows.

usage: python3 fw/kernel_census.py CACHE_DIR [syscalls|sysctls]...
CACHE_DIR holds dyld_shared_cache_arm64e and its subcaches (work/fw/... or pulled from the
device: root/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld).
Prints a report on stdout; nothing of the firmware is written anywhere.
"""
import mmap
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SVC80 = struct.pack("<I", 0xD4001001)


def cache_files(cache_dir: Path):
    files = sorted(p for p in cache_dir.glob("dyld_shared_cache_arm64e*")
                   if p.suffix not in (".atlas", ".symbols", ".map"))
    if not files:
        sys.exit(f"error: no dyld_shared_cache_arm64e* files in {cache_dir}")
    return files


def exec_ranges(buf):
    """File ranges of the executable mappings (dyld_cache_mapping_info, initProt & X)."""
    if not buf[:7] == b"dyld_v1":
        return []
    off, count = struct.unpack_from("<II", buf, 0x10)
    out = []
    for i in range(count):
        _addr, size, foff, _maxp, initp = struct.unpack_from("<QQQII", buf, off + 32 * i)
        if initp & 4:
            out.append((foff, foff + size))
    return out


def x16_value(word):
    """The value a movz/movn of x16 or w16 (no shift) puts there, or None."""
    imm = (word >> 5) & 0xFFFF
    if word & 0xFFE0001F == 0xD2800010 or word & 0xFFE0001F == 0x52800010:  # movz x16/w16
        return imm
    if word & 0xFFE0001F == 0x92800010:  # movn x16
        return ~imm
    if word & 0xFFE0001F == 0x12800010:  # movn w16: a 32-bit negative, sign-extended by XNU
        return struct.unpack("<i", struct.pack("<I", ~imm & 0xFFFFFFFF))[0]
    return None


def stub_numbers(files):
    numbers = {}
    for path in files:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
            for lo, hi in exec_ranges(buf):
                at = buf.find(SVC80, lo, hi)
                while at != -1:
                    if at % 4 == 0:
                        for back in range(1, 5):  # the number is set just before the trap
                            if at - 4 * back < lo:
                                break
                            v = x16_value(struct.unpack_from("<I", buf, at - 4 * back)[0])
                            if v is not None:
                                numbers[v] = numbers.get(v, 0) + 1
                                break
                    at = buf.find(SVC80, at + 1, hi)
    return numbers


def trap_tables():
    text = (ROOT / "kernel/gen/trap_names.inc").read_text(encoding="utf-8")
    tables = {}
    for name, body in re.findall(r"inline constexpr TrapName (\w+)\[\d+\] = \{(.*?)\n\};", text, re.S):
        rows = re.findall(r'\{(nullptr|"(\w+)"), \d+\}', body)
        tables[name] = [n or None for _, n in rows]
    return tables


def kernel_text():
    return "\n".join(p.read_text(encoding="utf-8", errors="replace")
                     for p in (ROOT / "kernel").glob("*.cpp"))


def report_syscalls(files):
    numbers = stub_numbers(files)
    tables = trap_tables()
    bsd, mach = tables.get("kBsd", []), tables.get("kMach", [])
    src = kernel_text()
    holes, unhandled = [], []
    for n in sorted(k for k in numbers if k >= 0):
        name = bsd[n] if n < len(bsd) else None
        if not name:
            holes.append(n)
        elif f"B_{name}" not in src:
            unhandled.append(f"{n}:{name}")
    print(f"## BSD syscalls: {sum(1 for k in numbers if k >= 0)} numbers in svc stubs\n")
    print("Holes in XNU 26.5's table (syscalls iOS 27 added; ikernel answers ENOSYS):")
    print("  " + (" ".join(map(str, holes)) or "none"))
    print("Named in 26.5 but with no `case B_<name>` in kernel/:")
    print("  " + (" ".join(unhandled) or "none"))
    traps = sorted(-k for k in numbers if k < 0)
    mholes = [t for t in traps if t >= len(mach) or not mach[t]]
    munhandled = [f"{t}:{mach[t]}" for t in traps
                  if t < len(mach) and mach[t] and f"M_{mach[t]}" not in src]
    print(f"\n## Mach traps: {len(traps)} numbers in svc stubs\n")
    print("Holes in XNU 26.5's table:  " + (" ".join(map(str, mholes)) or "none"))
    print("Named but with no `case M_<name>` in kernel/:  " + (" ".join(munhandled) or "none"))
    print()


SYSCTL = re.compile(rb"\x00((?:kern|hw|vm|security|net|machdep|debug|sysctl|kperf|kpc|vfs|user|iogpu|ktrace)"
                    rb"\.[A-Za-z0-9_]+(?:\.[A-Za-z0-9_%]+)*)\x00")


def report_sysctls(files):
    seen = {}
    for path in files:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
            for m in SYSCTL.finditer(buf):
                name = m.group(1).decode()
                if "%" in name or name.endswith("."):
                    continue
                seen[name] = seen.get(name, 0) + 1
    src = kernel_text()
    known = set(re.findall(r'"([a-z]+\.[A-Za-z0-9_.]+)"', src))
    missing = sorted(n for n in seen if n not in known)
    print(f"## sysctl names: {len(seen)} in the cache's strings, {len(missing)} not in kernel/\n")
    print("(A string can be a sysctl name or not: bundle ids and keys look alike. Check each.)\n")
    for top in sorted({n.split(".")[0] for n in missing}):
        names = [n for n in missing if n.split(".")[0] == top]
        print(f"{top} ({len(names)}): " + " ".join(names))
    print()


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    files = cache_files(Path(argv[1]))
    what = argv[2:] or ["syscalls", "sysctls"]
    if "syscalls" in what:
        report_syscalls(files)
    if "sysctls" in what:
        report_sysctls(files)


if __name__ == "__main__":
    main(sys.argv)
