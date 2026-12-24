#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare an XNU source tree's kernel interfaces with what kernel/*.cpp handles, as markdown.

usage: python3 tools/xnu_coverage.py XNU_SRC_DIR [USER_SRC_DIR] > docs/xnu-coverage.md

With USER_SRC_DIR, a directory of Apple's open-source user-space projects (one per
subdirectory, as work/src holds them; xnu itself is skipped), the report ends with the
missing interfaces those projects use, and which projects: the ones to port first.

Sections: BSD syscalls, Mach traps, MIG routines, sysctl names, and the commands or flavors of
the multiplexed calls (fcntl, proc_info, kevent filters, csops, memorystatus_control, ulock,
task/thread/host info). Only names and numbers are read from XNU (AGENTS.md: clean-room).

How "handled" is decided:
  - syscalls and traps: the kernel names B_<name> or M_<name> (kernel/gen/trap_names.inc).
  - MIG: the kernel names MIG_<name>, has `case <id>`, or the id is in a range dispatched
    as a whole (IOKit, 2800-2899). Port and semaphore routines also count when their
    _kernelrpc_..._trap or ..._trap is handled: libsystem_kernel calls the trap.
    Subsystems the kernel only sends (notify, exc, mach_exc) or that a user-space server
    answers (task_access) are left out.
  - constants and sysctls: the name appears anywhere in kernel/ (comments count), or the
    value appears as `case <value>` in the files that serve that call. shortcut: a value
    match can be a different switch's case, so "handled" may be too generous; the
    "no mention" lists are the ones to read first.
"""
import functools
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_mig_names  # noqa: E402
import gen_trap_names  # noqa: E402

KERNEL = {p.name: p.read_text() for p in (ROOT / "kernel").glob("*.cpp")}
KERNEL.update({p.name: p.read_text() for p in (ROOT / "kernel").glob("*.h")})
ALL = "".join(KERNEL.values())


def code(*files):
    return "".join(KERNEL.get(f, "") for f in files) if files else ALL


WORDS = set(re.findall(r"\w+", ALL))


def mentioned(name):
    return name in WORDS


@functools.lru_cache
def cases(text):
    return set(re.findall(r"\bcase\s+\(?(-?\w+)\)?\s*:", text))


def has_case(value, text):
    return str(value) in cases(text)


MISSING = []  # (section title, display, key, how): key is an identifier, or a string literal


def section(title, total, missing, note="", keys=None, how="ident"):
    for i, m in enumerate(missing):
        MISSING.append((title, m, keys[i] if keys else m, how))
    print(f"\n## {title}\n")
    print(f"{total - len(missing)} of {total} handled, {len(missing)} with no mention.{note}\n")
    if missing:
        print("```\n" + wrap(missing) + "\n```")


def wrap(names, width=100):
    lines, line = [], ""
    for n in names:
        if line and len(line) + 1 + len(n) > width:
            lines.append(line)
            line = n
        else:
            line = f"{line} {n}".strip()
    return "\n".join(lines + [line] if line else lines)


def traps(xnu):
    handled_b = set(re.findall(r"\bB_(\w+)", ALL))
    handled_m = set(re.findall(r"\bM_(\w+)", ALL))
    bsd = gen_trap_names.bsd(xnu)
    mach = gen_trap_names.mach(xnu)
    gone = [(n, name) for n, (name, _) in sorted(bsd.items()) if name not in handled_b]
    section("BSD syscalls (bsd/kern/syscalls.master)", len(bsd), [f"{n}:{name}" for n, name in gone],
            keys=[name for _, name in gone], how="syscall")
    section("Mach traps (osfmk/kern/syscall_sw.c)", len(mach),
            [f"{n}:{name}" for n, (name, _) in sorted(mach.items()) if name not in handled_m])
    gen = (ROOT / "kernel/gen/trap_names.inc").read_text()
    ours = set(re.findall(r'\{"(\w+)",', gen))
    theirs = {name for name, _ in list(bsd.values()) + list(mach.values())}
    print("\nkernel/gen/trap_names.inc compared with this tree: only in ours (newer firmware, or "
          f"removed since): `{' '.join(sorted(ours - theirs)) or 'none'}`; only in this tree: "
          f"`{' '.join(sorted(theirs - ours)) or 'none'}`.")
    return handled_m


def mig(xnu, handled_m):
    outbound = {"notify", "exc", "mach_exc", "task_access"}
    names = set(re.findall(r"\bMIG_(\w+)", ALL))
    rows, per = [], {}
    for rel in gen_mig_names.DEFS + ["osfmk/device/device.defs"]:
        p = xnu / rel
        if not p.exists():
            continue
        sub, routines = gen_mig_names.parse(p)
        if not sub or sub[0] in outbound or (sub[0], sub[1]) in per:
            continue
        per[(sub[0], sub[1])] = True
        for i, n in enumerate(routines):
            if n and not n.isupper():
                rows.append((sub[1] + i, n, sub[0]))
    missing = []
    for msg_id, n, sub in sorted(set(rows)):
        base = re.sub(r"_(from|to)_user$", "", n)
        trap = {f"_kernelrpc_{base}_trap", f"{base}_trap", f"_kernelrpc_{base}"} & handled_m
        if n in names or base in names or trap or has_case(msg_id, ALL) or 2800 <= msg_id < 2900:
            continue
        missing.append((f"{msg_id}:{sub}.{n}", n))
    section("MIG routines (osfmk/mach/*.defs, device.defs)", len(set(rows)), [m for m, _ in missing],
            " Outbound or user-space-served subsystems (notify, exc, mach_exc, task_access) "
            "are left out.", keys=[k for _, k in missing])


def sysctls(xnu):
    decl = re.compile(r"^\s*SYSCTL_(?:INT|UINT|LONG|ULONG|QUAD|PROC|STRING|NODE|OPAQUE|STRUCT|"
                      r"COMPAT_INT|COMPAT_UINT)\(\s*_(\w+)\s*,\s*[^,]+,\s*(\w+)\s*,", re.M)
    names = set()
    for p in list(xnu.glob("bsd/**/*.c")) + list(xnu.glob("osfmk/**/*.c")) + \
            list(xnu.glob("security/**/*.c")) + list(xnu.glob("iokit/**/*.cpp")) + \
            list(xnu.glob("libkern/**/*.c*")):
        if re.search(r"/(i386|x86_64)/", str(p)):  # Intel-only sysctls
            continue
        for parent, leaf in decl.findall(p.read_text(errors="replace")):
            if parent.startswith(("debug", "kern_kdbg")):  # debug.* is not ABI
                continue
            names.add(parent.replace("_", ".") + "." + leaf)
    text = code()
    missing = sorted(n for n in names
                     if f'"{n}"' not in text and f'"{n.rsplit(".", 1)[1]}"' not in text)
    section("sysctl names (SYSCTL_* declarations, debug.* left out)", len(names), missing,
            " Parents are guessed from the C name (`_kern_proc` -> `kern.proc`), and many are "
            "DEVELOPMENT/DEBUG-only in XNU, so read each before adding it.", how="string")


CONSTANTS = [
    # title, header, name pattern, files that serve the call
    ("fcntl commands", "bsd/sys/fcntl.h", r"F_[A-Z0-9_]+",
     ("bsd.cpp", "bsd_fd.cpp", "bsd_fs.cpp", "bsd_lock.cpp")),
    ("private fcntl commands", "bsd/sys/fcntl_private.h", r"F_[A-Z0-9_]+",
     ("bsd.cpp", "bsd_fd.cpp", "bsd_fs.cpp", "bsd_lock.cpp")),
    ("proc_info flavors and calls", "bsd/sys/proc_info.h",
     r"PROC_(?:PID\w+|INFO_CALL_\w+|PIDFD\w+|PIDFILEPORT\w+)", ("bsd_proc.cpp", "proc.cpp")),
    ("proc_info private flavors", "bsd/sys/proc_info_private.h",
     r"PROC_(?:PID\w+|INFO_CALL_\w+|PIDFD\w+)", ("bsd_proc.cpp", "proc.cpp")),
    ("kevent filters", "bsd/sys/event.h", r"EVFILT_\w+", ("kevent.cpp",)),
    ("csops operations", "bsd/sys/codesign.h", r"CS_OPS_\w+", ("codesign.cpp",)),
    ("memorystatus_control commands", "bsd/sys/kern_memorystatus.h", r"MEMORYSTATUS_CMD_\w+",
     ("bsd_proc.cpp", "proc.cpp", "bsd_misc.cpp")),
    ("ulock operations", "bsd/sys/ulock.h", r"UL_\w+", ("bsd_lock.cpp", "bsd.cpp")),
    ("task_info flavors", "osfmk/mach/task_info.h", r"TASK_\w+_INFO\w*", ("mig.cpp", "proc.cpp")),
    ("thread_info flavors", "osfmk/mach/thread_info.h", r"THREAD_\w+_INFO\w*", ("mig.cpp", "threads.cpp")),
    ("host_info flavors", "osfmk/mach/host_info.h", r"HOST_\w+_INFO\w*", ("mig.cpp",)),
]


def constants(xnu):
    for title, header, pattern, files in CONSTANTS:
        p = xnu / header
        if not p.exists():
            continue
        text = gen_mig_names.strip(p.read_text(errors="replace"))
        found = {}
        for name, value in re.findall(rf"^\s*#\s*define\s+({pattern})\s+\(?\s*(-?(?:0x[0-9a-fA-F]+|\d+))\s*\)?\s*$",
                                      text, re.M):
            found.setdefault(name, value)
        if not found:
            continue
        serve = code(*files)
        missing = [f"{n}={v}" for n, v in found.items()
                   if not mentioned(n) and not has_case(v, serve) and not has_case(int(v, 0), serve)]
        section(f"{title} ({header})", len(found), missing, keys=[m.split("=")[0] for m in missing])


def ioctls(xnu):
    # Requests defined with _IO/_IOR/_IOW/_IOWR. The kernel names each one it serves in a
    # comment beside its number, so a mention is what counts.
    names = set()
    for pattern in ("bsd/sys/*.h", "bsd/net/*.h", "bsd/netinet/*.h", "bsd/netinet6/*.h",
                    "bsd/dev/*.h", "bsd/miscfs/*/*.h", "bsd/vfs/*.h"):
        for p in xnu.glob(pattern):
            names.update(re.findall(r"^\s*#\s*define\s+(\w+)\s+_IO[RW]*\(", p.read_text(errors="replace"), re.M))
    missing = sorted(n for n in names if not mentioned(n))
    section("ioctl requests (_IO* in bsd/sys, bsd/net, bsd/netinet*, bsd/dev)", len(names), missing)


# C words a syscall shares its name with: only SYS_<name> or __<name> counts as a use.
C_WORDS = {"delete", "audit", "access", "exit", "read", "write", "open", "close", "socket"}


def users(src):
    """For each missing interface, the user-space projects under src that use it."""
    exts = {".c", ".h", ".m", ".mm", ".cpp", ".cc", ".cxx", ".hpp", ".s", ".defs", ".swift"}
    idents, strings = {}, {}
    for proj in sorted(p for p in src.iterdir() if p.is_dir()):
        if proj.name == "xnu" or proj.name.startswith("distribution"):
            continue
        words, lits = set(), set()
        for f in proj.rglob("*"):
            if f.suffix not in exts or not f.is_file():
                continue
            t = f.read_text(errors="replace")
            words.update(re.findall(r"\b\w+\b", t))
            lits.update(re.findall(r'"([\w.]+)"', t))
        idents[proj.name], strings[proj.name] = words, lits
    print("\n## Missing and used by open-source user space\n")
    print(f"Projects scanned: {', '.join(idents)}. A use is the name in code (a syscall: "
          "its wrapper, `__name` or `SYS_name`; a sysctl: the quoted name). Tests and tools "
          "of those projects count, so read each use before porting.\n")
    by_title = {}
    for title, shown, key, how in MISSING:
        if how == "string":
            hit = [p for p, lits in strings.items() if key in lits]
        elif how == "syscall":
            forms = {f"SYS_{key}", f"__{key}"} | (set() if key in C_WORDS else {key})
            hit = [p for p, w in idents.items() if forms & w]
        else:
            hit = [p for p, w in idents.items() if key in w]
        if hit:
            by_title.setdefault(title, []).append(f"{shown}: {' '.join(hit)}")
    for title, rows in by_title.items():
        print(f"\n### {title}\n")
        print("```\n" + "\n".join(rows) + "\n```")


def main(xnu_dir, user_src=None):
    xnu = Path(xnu_dir)
    tag = (xnu / ".git").exists() and __import__("subprocess").run(
        ["git", "-C", str(xnu), "describe", "--tags", "--always"], capture_output=True,
        text=True).stdout.strip()
    print("# Kernel interfaces: XNU compared with ikernel\n")
    print(f"Generated by `tools/xnu_coverage.py` from `{tag or xnu}`. Regenerate it after "
          "changing kernel/, rather than editing it.")
    handled_m = traps(xnu)
    mig(xnu, handled_m)
    constants(xnu)
    ioctls(xnu)
    sysctls(xnu)
    if user_src:
        users(Path(user_src))


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else None)
