<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Green YCbCr render targets on the Adreno 750: a 64-bit product with a negative factor

On the Adreno 750 (Galaxy S24, Qualcomm's driver), Screen Mirroring to a Mac showed a moving
but green picture. The frames iOS gave the video encoder had a correct luma plane and a chroma
plane of 16 throughout. The cause is a 64-bit multiply that Qualcomm's shader compiler gets
wrong when one factor is negative. The fix in `gpu/patches/metal2vulkan`
(`Own-kernels-work-the-YCbCr-store-in-32-bits-where-it.patch`) keeps every row whose values
fit in 32 bits out of 64-bit arithmetic, on every device.

## What the store computes

A render pass into a two-plane YCbCr texture (Metal's pixel formats 500, 503 and 505) over an
IOSurface ends with metal2vulkan's store kernel, `OwnKernel::YCbCrStore` in
`crates/metal2vulkan/src/pipeline/own/converted.rs`. For each texel it takes each channel's step
`RoundEven(2048 h)` and works Metal's store rule as one row per plane:
`(offset << shift) + weights . steps`, rounded and shifted down to a code. A 4:2:0 chroma code
is a 2 x 2 group's mean of those sums. The rows' constants come from
`crates/metal2vulkan/src/bind/ycbcr_store.rs`.

The luma row's weights are positive. Both chroma rows have negative weights: 8-bit video-range
BT.601's Cb row is `(-19380, -37964, 57344)`, with offset 128 and shift 20. The kernel worked
every row in `i64`.

iOS draws its AirPlay virtual display into a 500 texture over a 420v surface (Core Animation's
`[500, 115, 55]` attachments), so mirroring goes through this kernel. Screen recording does too;
`tests/guest/metalrecord.m` checks it.

## The driver's fault

A Vulkan probe ran the kernel's arithmetic in a compute shader (GLSL compiled with the NDK's
glslc, run by a small C program over 4096 groups of 2 x 2 texels: solid colours first, then
random ones). The phone was a Galaxy S24 (SM-S9210) with Qualcomm's driver 0x802fa001,
Android 17.

| Arithmetic | Groups with a wrong code |
| --- | --- |
| The store's rows in `int64_t`, as the kernel did | 4093 of 4096 (every Cb and Cr but black's) |
| The same rows in `int` | none |
| `int64_t`, subtracting a negative weight's magnitude instead of adding the product | none |
| Full-range 10-bit luma in `int64_t` (factors not negative, sums above 2^32) | none |

The fault is in the product itself: `int64_t(-19380) * n` for `n` = 2048 gives the right low
word but a high word of -2049 instead of -1. The sum is then far below zero, and the clamp
stores 0. Black's steps are 0, so its products are 0 and its codes are right. Before the frame
reaches the encoder a chroma code of 0 becomes 16, the lowest video-range code, and Cb = Cr = 16
shows as green.

## The fix

Every chroma row and every video-range luma row takes values that fit in an `i32`: its sum,
its rounding term, and a 4:2:0 group's total. The kernel now works those rows in `i32`
(`narrow` in `converted.rs`). A full-range luma row reaches `(2^b - 1) 2^26`, about 2^36 at
10 bits, and stays in `i64`; its weights and offset are not negative, so no 64-bit product
takes a negative factor. A unit test checks that only full-range luma rows are 64-bit and that
their factors are not negative. The same instructions run on every device.

The runtime makes the kernel from the translator's SPIR-V at its first use on each device
(`metal2vulkan-runtime`'s `own.rs`), so no translation cache holds the old one.

## Checking it

- `scripts/test-gpu.sh /usr/local/bin/metalrecord` clears a 500 texture over a 420v surface to
  three colours and reads both planes. Without the fix it fails on the Adreno 750 with
  `clear 0 plane 1 ... got 0, expected 90`.
- Rendering to 500 and 505 textures over 420v, 420f, x420 and xf20 surfaces, with clear and
  draw passes and Core Animation's attachments, stored every Y, Cb and Cr code right with the
  fix, and every chroma code as 0 without it.
- Through the installed app, Screen Mirroring to a Mac shows the right colours with the fix. A
  frame `avconferenced` handed the encoder had Cb from 84 to 197 and Cr from 42 to 180, both
  near 128 on average; without the fix both were 16 throughout.
