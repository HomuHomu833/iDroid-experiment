# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for tools/gen_mig_names.py and tools/gen_trap_names.py."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import gen_mig_names  # noqa: E402
import gen_trap_names  # noqa: E402


class GenMigNamesTest(unittest.TestCase):
    def test_strip_removes_block_and_line_comments(self):
        src = "/* header\ncomment */ routine foo(); // trailing\n"
        self.assertEqual(gen_mig_names.strip(src), " routine foo(); \n")

    def test_parse_handles_subsystem_skip_macros_and_conditionals(self):
        defs = """
        /* comment */
        subsystem KernelServer sample 3400;
        routine first_call(port : mach_port_t);
        skip;
        simpleroutine PREFIX(KERNEL_SERVER_SUFFIX(second_call))(port : mach_port_t);
        #if FOO
        routine kept_branch(port : mach_port_t);
        #else
        routine ignored_branch(port : mach_port_t);
        #endif
        routine final_call(port : mach_port_t);
        """
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "sample.defs"
            p.write_text(defs)
            sub, names = gen_mig_names.parse(p)
        self.assertEqual(sub, ("sample", 3400))
        self.assertEqual(names, ["first_call", None, "second_call", "kept_branch", "final_call"])

    def test_parse_returns_none_without_subsystem(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "empty.defs"
            p.write_text("// no subsystem here\n")
            self.assertEqual(gen_mig_names.parse(p), (None, []))


class GenTrapNamesTest(unittest.TestCase):
    def test_bsd_parses_syscalls_skips_nosys_and_strips_sys_prefix(self):
        master = "\n".join([
            "0\tAUE_NULL\tALL\t{ int nosys(void); }",
            "1\tAUE_EXIT\tALL\t{ void sys_exit(int rval); }",
            "2\tAUE_FORK\tALL\t{ int fork(void); }",
            "3\tAUE_READ\tALL\t{ user_ssize_t read(int fd, user_addr_t cbuf, user_size_t nbyte); }",
            "4\tAUE_NULL\tALL\t{ int enosys(void); }",
            "# comment line",
        ])
        with tempfile.TemporaryDirectory() as d:
            xnu = Path(d)
            (xnu / "bsd/kern").mkdir(parents=True)
            (xnu / "bsd/kern/syscalls.master").write_text(master)
            out = gen_trap_names.bsd(xnu)
        self.assertEqual(out, {
            1: ("exit", 1),
            2: ("fork", 0),
            3: ("read", 3),
        })

    def test_mach_parses_traps_and_skips_kern_invalid(self):
        sw = "\n".join([
            "/* 0 */ MACH_TRAP(kern_invalid, 0, 0, kern_invalid),",
            "/* 26 */ MACH_TRAP(mach_reply_port, 0, 0, mach_reply_port),",
            "/* 31 */ MACH_TRAP(mach_msg_trap, 7, 7, mach_msg_trap),",
        ])
        with tempfile.TemporaryDirectory() as d:
            xnu = Path(d)
            (xnu / "osfmk/kern").mkdir(parents=True)
            (xnu / "osfmk/kern/syscall_sw.c").write_text(sw)
            out = gen_trap_names.mach(xnu)
        self.assertEqual(out, {
            26: ("mach_reply_port", 0),
            31: ("mach_msg_trap", 7),
        })


if __name__ == "__main__":
    unittest.main()
