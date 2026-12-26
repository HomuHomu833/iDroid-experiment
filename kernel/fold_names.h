// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// When two names of files are one on a Mac's volume: APFS there holds a name as it was given and compares it
// decomposed and with its case folded, so "Café" is "CAFÉ", and with the accent a character of its own too.
// tools/gen_fold_names.py makes the table and holds it against a real Mac.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <string_view>

namespace idroid::fold {

struct FoldEntry { uint32_t from; uint16_t at, count; };
struct FoldClass { uint32_t lo, hi; uint8_t n; };
#include "gen/fold_names.inc"

inline constexpr size_t kMaxKey = 1024;  // a name is 255 characters, of which each becomes 4 at the most

inline uint8_t mark_class(uint32_t c) {
  if (c < 0x300) return 0;
  const auto* r = std::upper_bound(std::begin(kClasses), std::end(kClasses), c,
                                   [](uint32_t v, const FoldClass& e) { return v < e.lo; });
  return r != std::begin(kClasses) && c <= r[-1].hi ? r[-1].n : 0;
}

// One character of UTF-8 from s, or -1 where it is none.
inline int32_t next_character(std::string_view s, size_t* at) {
  const uint8_t b = static_cast<uint8_t>(s[*at]);
  if (b < 0x80) return ++*at, b;
  const int more = b >= 0xf0 && b < 0xf5 ? 3 : b >= 0xe0 && b < 0xf0 ? 2 : b >= 0xc2 && b < 0xe0 ? 1 : 0;
  if (!more || *at + static_cast<size_t>(more) >= s.size()) return -1;
  uint32_t c = b & (0x3f >> more);
  for (int i = 1; i <= more; ++i) {
    const uint8_t n = static_cast<uint8_t>(s[*at + static_cast<size_t>(i)]);
    if ((n & 0xc0) != 0x80) return -1;
    c = c << 6 | (n & 0x3f);
  }
  if ((more == 2 && c < 0x800) || (more == 3 && (c < 0x10000 || c > 0x10ffff)) || (c >= 0xd800 && c < 0xe000)) return -1;
  *at += static_cast<size_t>(more) + 1;
  return static_cast<int32_t>(c);
}

// What a name is compared by, its length in *n. False for one that is not UTF-8, which is like no other.
inline bool key(std::string_view name, uint32_t (&out)[kMaxKey], size_t* n) {
  size_t len = 0;
  auto put = [&](uint32_t c) {
    if (len == kMaxKey) return false;
    // Marks on one letter in the order of their classes.
    size_t i = len++;
    if (const uint8_t m = mark_class(c))
      for (; i > 0 && mark_class(out[i - 1]) > m; --i) out[i] = out[i - 1];
    out[i] = c;
    return true;
  };
  for (size_t at = 0; at < name.size();) {
    const int32_t got = next_character(name, &at);
    if (got < 0) return false;
    const uint32_t c = static_cast<uint32_t>(got);
    if (c < 0x80) {
      if (!put(c >= 'A' && c <= 'Z' ? c + 32 : c)) return false;
    } else if (c >= 0xac00 && c < 0xd7a4) {  // Hangul: its letters, by the rule in the Unicode standard (3.12)
      const uint32_t s = c - 0xac00;
      if (!put(0x1100 + s / 588) || !put(0x1161 + s % 588 / 28) || (s % 28 && !put(0x11a7 + s % 28))) return false;
    } else {
      const auto* e = std::lower_bound(std::begin(kFolds), std::end(kFolds), c,
                                       [](const FoldEntry& f, uint32_t v) { return f.from < v; });
      if (e == std::end(kFolds) || e->from != c) {
        if (!put(c)) return false;
      } else {
        for (uint32_t i = 0; i < e->count; ++i)
          if (!put(kFoldTo[e->at + i])) return false;
      }
    }
  }
  *n = len;
  return true;
}

inline uint64_t hash(const uint32_t* k, size_t n) {
  uint64_t h = 14695981039346656037ull;
  for (size_t i = 0; i < n; ++i) h = (h ^ k[i]) * 1099511628211ull;
  return h ^ h >> 29;
}

inline bool same(std::string_view a, std::string_view b) {
  uint32_t x[kMaxKey], y[kMaxKey];
  size_t n, m;
  return a == b || (key(a, x, &n) && key(b, y, &m) && n == m && !memcmp(x, y, n * sizeof *x));
}

}  // namespace idroid::fold
