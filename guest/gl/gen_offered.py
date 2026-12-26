#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Writes offered.inc: the extensions of Mesa's that a program of Apple's system cannot use.

    gen_offered.py <OpenGL.framework or OpenGLES.framework in the SDK> <gl.xml of Khronos's registry> <gl|gles> <out>

A program takes the functions of an extension out of Apple's framework. Where the framework has them not, it
would call nothing. The .tbd files in it list what the framework and the libraries in it have, the registry what an extension needs.
"""
import re
import sys
from pathlib import Path

framework, registry, api, out = sys.argv[1:]
lists = [*Path(framework).rglob("*.tbd")]
there = {name for f in lists for name in re.findall(r"\b_(gl[A-Z]\w*)", f.read_text(encoding="utf-8"))}
assert "glClear" in there and "glDispatchCompute" not in there, f"not the framework's list: {[str(f) for f in lists]}"
hidden = []
text = open(registry, encoding="utf-8").read()
for name, body in re.findall(r'<extension name="(GL_\w+)"[^>]*[^/]>(.*?)</extension>', text, re.S):
    needs = set()
    for given, part in re.findall(r"<require([^>]*)>(.*?)</require>", body, re.S):
        of = re.search(r'api="(\w+)"', given)
        if not of or of.group(1).startswith("gles") == (api == "gles"):
            needs |= set(re.findall(r'<command name="(\w+)"', part))
    if needs - there:
        hidden.append(name)
assert "GL_KHR_debug" in hidden and "GL_EXT_texture_filter_anisotropic" not in hidden, "the registry has changed"
with open(out, "w", encoding="utf-8") as f:
    f.write("// Made by gen_offered.py.\nstatic const char* const kHidden[] = {\n")
    f.writelines(f'    "{name}",\n' for name in sorted(hidden))
    f.write("};\n")
print(f"gen_offered.py: {len(there)} functions in the framework, {len(hidden)} extensions need others")
