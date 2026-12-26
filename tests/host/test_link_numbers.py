# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the host links' numbers in the sources against docs/contracts/numbers.toml.

A magic, a GPU link operation or a panel sensor number is allocated in the registry before a
source file uses it. This fails when one is used that the registry lacks, when two things get
one number, or when the registry lists what no source declares.
"""

from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / "docs/contracts/numbers.toml"

# Where a link's ends are written.
SOURCE_DIRS = ("kernel", "gpu/host", "app/jni", "app/src", "guest", "tools")
SOURCE_SUFFIXES = {".c", ".cpp", ".h", ".hpp", ".m", ".mm", ".java", ".py"}
# The sources of ikernel's ends, where every registered magic must be declared.
KERNEL_DIR = "kernel"

# A magic's declaration: its value, then a comment that begins with its four characters in
# single quotes, as every declaration in the tree is written.
MAGIC = re.compile(r"\b0x([0-9a-fA-F]{8})\b[^\n]*?(?://|#)\s*'(I[A-Z][A-Z0-9]{2})'")


def magic_value(tag):
    return int.from_bytes(tag.encode("ascii"), "little")


def declared_magics():
    """Every (tag, value, file) a source declares."""
    found = []
    for top in SOURCE_DIRS:
        for path in sorted((ROOT / top).rglob("*")):
            if path.suffix not in SOURCE_SUFFIXES or not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in MAGIC.finditer(text):
                found.append((match.group(2), int(match.group(1), 16), path.relative_to(ROOT).as_posix()))
    return found


def enum_members(header, name):
    """The members of `enum NAME ... { kMember = N, ... }` in a header: {member: number}."""
    text = (ROOT / header).read_text(encoding="utf-8")
    body = re.search(r"\benum\s+(?:class\s+)?%s\b[^{]*\{(.*?)\n\};" % re.escape(name), text, re.S)
    if not body:
        raise AssertionError(f"{header}: no enum {name}")
    plain = re.sub(r"//[^\n]*", "", body.group(1))
    return {m.group(1): int(m.group(2), 0) for m in re.finditer(r"\b(k\w+)\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*,", plain)}


class LinkNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with REGISTRY.open("rb") as f:
            cls.registry = tomllib.load(f)
        cls.policy = cls.registry["policy"]
        cls.magics = cls.registry["magic"]
        cls.declared = declared_magics()

    def test_registry_magics_are_well_formed(self):
        prefix = self.policy["magic_prefix"]
        for entry in self.magics:
            tag = entry["tag"]
            self.assertRegex(tag, r"^[A-Z][A-Z][A-Z0-9]{2}$", tag)
            self.assertTrue(tag.startswith(prefix), f"{tag}: a shared magic begins with {prefix}")
            self.assertIn(entry["dir"], ("in", "out", "both"), tag)
            self.assertTrue(entry["link"] and entry["what"], tag)

    def test_a_magic_means_one_thing(self):
        legacy = set(self.policy["legacy_shared_magics"])
        links = {}
        for entry in self.magics:
            links.setdefault(entry["tag"], []).append(entry["link"])
        for tag, where in sorted(links.items()):
            self.assertEqual(len(where), len(set(where)), f"{tag}: listed twice on one link")
            if tag in legacy:
                continue
            self.assertEqual(len(where), 1, f"{tag}: on {', '.join(where)}; a new magic is unique across links")
        # The legacy list names only what is in fact shared, so that it cannot grow unnoticed.
        self.assertEqual(legacy, {tag for tag, where in links.items() if len(where) > 1})

    def test_sources_declare_only_registered_magics(self):
        self.assertTrue(self.declared, "no magic found in the sources: the scan is broken")
        registered = {entry["tag"] for entry in self.magics}
        private = self.policy["private_magic_prefix"]
        for tag, value, path in self.declared:
            self.assertEqual(value, magic_value(tag), f"{path}: {value:#010x} is not '{tag}'")
            if tag.startswith(private):
                continue
            self.assertIn(tag, registered, f"{path}: '{tag}' is not in docs/contracts/numbers.toml")

    def test_registered_magics_are_declared(self):
        in_kernel = {tag for tag, _, path in self.declared if path.startswith(KERNEL_DIR + "/")}
        for entry in self.magics:
            self.assertIn(entry["tag"], in_kernel, f"'{entry['tag']}' is registered but no file of ikernel's declares it")

    def check_numbers(self, header, enum, table, private):
        registered = self.registry[table]
        low, high = self.policy[private]
        self.assertLess(low, high)
        numbers = sorted(registered.values())
        self.assertEqual(len(numbers), len(set(numbers)), f"[{table}]: a number is given twice")
        for name, number in registered.items():
            self.assertFalse(low <= number <= high, f"[{table}] {name} = {number} is in the private range")
        declared = enum_members(header, enum)
        shared = {name: number for name, number in declared.items() if not low <= number <= high}
        self.assertEqual(shared, registered, f"{header} enum {enum} and [{table}] differ")

    def test_gpu_operations(self):
        self.check_numbers("kernel/gpu_link.h", "Op", "gpu_op", "gpu_op_private")

    def test_sensors(self):
        self.check_numbers("kernel/hostlink.h", "Sensor", "sensor", "sensor_private")
        text = (ROOT / "kernel/hostlink.h").read_text(encoding="utf-8")
        count = re.search(r"\bkSensors\s*=\s*(\d+)\s*;", text)
        self.assertIsNotNone(count, "kernel/hostlink.h: no kSensors")
        self.assertEqual(int(count.group(1)), max(self.registry["sensor"].values()))


if __name__ == "__main__":
    unittest.main()
