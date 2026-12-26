#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Writes moltenvk.c's exports: gen_exports.py <vulkan_core.h> <moltenvk.c> <out.s>

Each function of Vulkan is a jump through idroid_vk_table, which moltenvk.c fills by the names here.
vkCreateDevice is moltenvk.c's own, which calls the driver's as idroid_vkCreateDevice.
"""
import re
import sys

header, own, out = sys.argv[1:]
own = set(re.findall(r"^OUT \w+ (vk\w+)\(", open(own, encoding="utf-8").read(), re.M))
names = sorted(set(re.findall(r"VKAPI_CALL (vk\w+)\(", open(header, encoding="utf-8").read())) | {"vkCreateMetalSurfaceEXT"})
names = [n for n in names if n not in own or n == "vkCreateDevice"]
assert len(names) > 500, "the header changed"

with open(out, "w", encoding="utf-8") as f:
    f.write("// Made by gen_exports.py.\n.text\n")
    for i, n in enumerate(names):
        symbol = "_idroid_" + n if n in own else "_" + n
        f.write(f".globl {symbol}\n.p2align 2\n{symbol}:\n  adrp x16, _idroid_vk_table@PAGE\n"
                f"  add x16, x16, _idroid_vk_table@PAGEOFF\n  ldr x16, [x16, #{8 * i}]\n  br x16\n")
    f.write(".cstring\n" + "".join(f"L{i}: .asciz \"{n}\"\n" for i, n in enumerate(names)))
    f.write(".section __DATA,__const\n.globl _idroid_vk_names\n.p2align 3\n_idroid_vk_names:\n"
            + "".join(f"  .quad L{i}\n" for i in range(len(names))) + "  .quad 0\n")
    f.write(f".globl _idroid_vk_table\n.zerofill __DATA,__bss,_idroid_vk_table,{8 * len(names)},3\n")
print(f"gen_exports.py: {len(names)} functions, {len(own)} of moltenvk.c's own")
