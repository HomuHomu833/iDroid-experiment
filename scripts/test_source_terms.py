# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests of scripts/source-terms.py's comment parsing."""

import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "source_terms", Path(__file__).resolve().parent / "source-terms.py")
source_terms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source_terms)


class Terms(unittest.TestCase):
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
