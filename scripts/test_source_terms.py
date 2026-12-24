# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests of scripts/source-terms.py's comment parsing."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "source_terms", Path(__file__).resolve().parent / "source-terms.py")
source_terms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source_terms)


class Terms(unittest.TestCase):
    def test_block_with_unstarred_blank_line(self):
        for opening in ("/* ", "/*\n * "):
            with self.subTest(opening=opening):
                text = (
                    opening + "Copyright 2024 Example\n"
                    "\n"
                    " * Permission is granted.\n"
                    " * Keep this notice.\n"
                    " */\n"
                    "#define EXTRA 1\n"
                    "int x;\n"
                )
                self.assertEqual(source_terms.terms(text), (
                    "Copyright 2024 Example\n\nPermission is granted.\nKeep this notice.",
                    "permission is granted. keep this notice."))

    def test_identical_blocks_before_different_macros_are_grouped(self):
        block = "/* Copyright 2024 Example\n * Permission is granted.\n */\n"
        with tempfile.TemporaryDirectory() as root:
            paths = []
            for name in ("AAA", "BBB"):
                path = Path(root) / (name + ".c")
                path.write_text(block + "#define %s 1\n" % name, encoding="utf-8")
                paths.append(str(path))
            output = subprocess.check_output(
                [sys.executable, source_terms.__file__, root],
                input="\n".join(paths), text=True)
        self.assertEqual(output, "--- AAA.c and 1 more\n"
                         "Copyright 2024 Example\nPermission is granted.\n\n")

    def test_notice_followed_by_terms_without_blank_line(self):
        text = (
            "/* Copyright (c) 2024 Example\n"
            " * Permission is hereby granted, free of charge, to any person\n"
            " * obtaining a copy of this software.\n"
            " */\n"
            "int x;\n"
        )
        found = source_terms.terms(text)
        self.assertIsNotNone(found)
        body, key = found
        self.assertIn("Copyright (c) 2024 Example", body)
        self.assertIn("permission is hereby granted", key)

    def test_wrapped_copyright_notice_still_skipped(self):
        text = (
            "// Copyright (c) 2024 Example Authors\n"
            "// and contributors\n"
            "//\n"
            "// Redistribution and use in source and binary forms are permitted.\n"
        )
        found = source_terms.terms(text)
        self.assertIsNotNone(found)
        self.assertNotIn("contributors", found[1])


if __name__ == "__main__":
    unittest.main()
