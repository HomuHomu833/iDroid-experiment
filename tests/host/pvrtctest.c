// SPDX-License-Identifier: GPL-3.0-or-later
// aarch64-linux-android29-clang -O2 -static tests/host/pvrtctest.c -o pvrtctest
// The PVRTC decoder of iOS's OpenGL ES (guest/gl/pvrtc.h).
#include "../../guest/gl/pvrtc.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  static uint8_t in[2048], out[64 * 64 * 4];
  // A level of no more than a texel still has four blocks of either kind.
  assert(pvrtc_size(1, 1, false) == 32 && pvrtc_size(1, 1, true) == 32 && pvrtc_size(64, 32, false) == 1024 &&
         pvrtc_size(64, 32, true) == 512);
  // Y first, then the longer side's bits.
  const uint32_t rows[] = {0, 2, 8, 10, 1, 3, 9, 11, 4, 6, 12, 14, 5, 7, 13, 15};
  for (uint32_t i = 0; i < 16; i++) assert(pvrtc_place(i % 4, i / 4, 4, 4) == rows[i]);
  assert(pvrtc_place(2, 1, 4, 2) == 5 && pvrtc_place(3, 1, 4, 2) == 7 && pvrtc_place(1, 3, 2, 4) == 7);
  // One colour in every block, opaque red.
  for (int i = 0; i < 4; i++) memcpy(in + 8 * i, "\0\0\0\0\0\xfc\0\xfc", 8);
  pvrtc_decode(in, 8, 8, false, true, out);
  for (int i = 0; i < 64; i++) assert(!memcmp(out + 4 * i, "\xff\0\0\xff", 4));
  // Any blocks at all, against FNV-1a of what the rules of iDroid's Metal give for them.
  const struct { bool two, alpha; uint32_t width, height; uint64_t hash; } cases[] = {
      {false, true, 32, 16, 0x0443429e9f2d0af9}, {false, false, 32, 16, 0xb66daa35690dc7dc},
      {true, true, 32, 64, 0x8cdb26237736c8e3}, {true, false, 64, 32, 0xe3648eed85b6b956}};
  uint32_t seed = 0x1742ac;
  for (int k = 0; k < 4; k++) {
    const size_t size = pvrtc_size(cases[k].width, cases[k].height, cases[k].two);
    for (size_t i = 0; i < size; i++) {
      if (i % 4 == 0) seed = seed * 1664525 + 1013904223;
      in[i] = (uint8_t)(seed >> i % 4 * 8);
    }
    pvrtc_decode(in, cases[k].width, cases[k].height, cases[k].two, cases[k].alpha, out);
    uint64_t hash = 0xcbf29ce484222325;
    for (size_t i = 0; i < cases[k].width * cases[k].height * 4; i++) hash = (hash ^ out[i]) * 0x100000001b3;
    if (hash != cases[k].hash) printf("case %d: %#llx\n", k, (unsigned long long)hash);
    assert(hash == cases[k].hash);
  }
  puts("done");
  return 0;
}
