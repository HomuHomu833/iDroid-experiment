// SPDX-License-Identifier: GPL-2.0-or-later OR LGPL-3.0-or-later

// PVRTC1 textures into RGBA8, for a GPU that has no such format. In C, the integer decoder iDroid's Metal
// has as a shader (gpu/patches/reims-vgpu/bundle-decode-sampled-PVRTC-textures-into-RGBA8-on-t.patch, by
// Lancy <i@lancy.me>), whose rules were compared there with an Apple GPU's results.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// The place of a block: PVRTC has them in Morton order, y first, then the longer side's remaining bits.
static uint32_t pvrtc_place(uint32_t x, uint32_t y, uint32_t across, uint32_t down) {
  uint32_t i = 0, bit = 1;
  for (uint32_t b = 1; b < across || b < down; b <<= 1) {
    if (b < down) i |= y & b ? bit : 0, bit <<= 1;
    if (b < across) i |= x & b ? bit : 0, bit <<= 1;
  }
  return i;
}

// An end colour in 5 bits a colour and 4 of alpha. The first's low bit is the block's mode.
static void pvrtc_colour(uint32_t v, bool first, uint32_t out[4]) {
  if (v & 0x8000) {
    const uint32_t b = v & 31;
    out[0] = v >> 10 & 31, out[1] = v >> 5 & 31, out[2] = first ? (b & 30) | b >> 4 : b, out[3] = 15;
    return;
  }
  const uint32_t r = v >> 8 & 15, g = v >> 4 & 15, b = v & 15;
  out[0] = r << 1 | r >> 3, out[1] = g << 1 | g >> 3;
  out[2] = first ? (b & 14) << 1 | b >> 2 : b << 1 | b >> 3;
  out[3] = v >> 11 & 14;
}

static uint32_t pvrtc_weight(uint32_t i) { return i == 0 ? 0 : i == 1 ? 3 : i == 2 ? 5 : 8; }

struct pvrtc {
  const uint8_t* blocks;
  uint32_t across, down, wide;  // blocks, and texels of one: 4, or 8 where a texel has 2 bits
};
static uint32_t pvrtc_word(const struct pvrtc* p, uint32_t x, uint32_t y, int word) {
  const uint8_t* b = p->blocks + pvrtc_place(x, y, p->across, p->down) * 8u + word * 4;
  return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

// What a block of 2 bits a texel says of one: a bit each, or two for every other as on a chessboard.
static uint32_t pvrtc_stored(const struct pvrtc* p, uint32_t x, uint32_t y) {
  const uint32_t bx = x / 8 % p->across, by = y / 4 % p->down, i = y % 4 * 8 + x % 8;
  uint32_t bits = pvrtc_word(p, bx, by, 0);
  if (!(pvrtc_word(p, bx, by, 1) & 1)) return (bits >> i & 1) * 8;
  if (bits & 1) bits = (bits & ~(1u << 20)) | (bits >> 1 & 1u << 20);
  bits = (bits & ~1u) | (bits >> 1 & 1);
  return pvrtc_weight(bits >> (i & ~1u) & 3);
}

// The bytes of a level: never fewer than two blocks either way.
static size_t pvrtc_size(uint32_t width, uint32_t height, bool two) {
  const uint32_t wide = two ? 8 : 4, across = (width + wide - 1) / wide, down = (height + 3) / 4;
  return (size_t)(across < 2 ? 2 : across) * (down < 2 ? 2 : down) * 8;
}

// A level into width * height * 4 bytes: `two` bits a texel or four, with alpha or without.
static void pvrtc_decode(const uint8_t* in, uint32_t width, uint32_t height, bool two, bool alpha, uint8_t* out) {
  struct pvrtc p = {in, 0, 0, two ? 8 : 4};
  p.across = (width + p.wide - 1) / p.wide, p.down = (height + 3) / 4;
  if (p.across < 2) p.across = 2;
  if (p.down < 2) p.down = 2;
  for (uint32_t y = 0; y < height; y++) {
    for (uint32_t x = 0; x < width; x++, out += 4) {
      // The four blocks whose middles are around the texel, over the edges to the other side.
      const uint32_t qx = x + p.wide / 2, qy = y + 2, fx = qx % p.wide, fy = qy % 4;
      const uint32_t x1 = qx / p.wide % p.across, x0 = (x1 + p.across - 1) % p.across;
      const uint32_t y1 = qy / 4 % p.down, y0 = (y1 + p.down - 1) % p.down;
      const uint32_t ends[4] = {pvrtc_word(&p, x0, y0, 1), pvrtc_word(&p, x1, y0, 1), pvrtc_word(&p, x0, y1, 1),
                                pvrtc_word(&p, x1, y1, 1)};
      uint32_t colour[2][4];
      for (int e = 0; e < 2; e++) {
        uint32_t c[4][4];
        for (int i = 0; i < 4; i++) pvrtc_colour(e ? ends[i] >> 16 : ends[i] & 65535, !e, c[i]);
        for (int k = 0; k < 4; k++) {
          uint32_t v = (c[0][k] * (p.wide - fx) + c[1][k] * fx) * (4 - fy) + (c[2][k] * (p.wide - fx) + c[3][k] * fx) * fy;
          if (two) v >>= 1;
          colour[e][k] = k == 3 ? v + (v >> 4) : (v >> 1) + (v >> 6);
        }
      }
      const uint32_t bits = pvrtc_word(&p, x / p.wide, y / 4, 0);
      const bool mode = pvrtc_word(&p, x / p.wide, y / 4, 1) & 1;
      bool clear = false;
      uint32_t m;
      if (!two) {
        const uint32_t i = bits >> 2 * (y % 4 * 4 + x % 4) & 3;
        clear = mode && i == 2;
        m = mode && (i == 1 || i == 2) ? 4 : pvrtc_weight(i);
      } else if (mode && ((x + y) & 1)) {
        const uint32_t h = pvrtc_stored(&p, x + p.across * 8 - 1, y) + pvrtc_stored(&p, x + 1, y);
        const uint32_t v = pvrtc_stored(&p, x, y + p.down * 4 - 1) + pvrtc_stored(&p, x, y + 1);
        m = bits & 1 ? ((bits & 1u << 20 ? v : h) + 1) / 2 : (h + v + 2) / 4;
      } else {
        m = pvrtc_stored(&p, x, y);
      }
      for (int k = 0; k < 4; k++) out[k] = (uint8_t)((colour[0][k] * (8 - m) + colour[1][k] * m) >> 3);
      if (!alpha) out[3] = 255;
      else if (clear) out[3] = 0;
    }
  }
}
