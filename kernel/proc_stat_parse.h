// SPDX-License-Identifier: GPL-3.0-or-later

// Overflow-safe parsers and counters for Linux /proc/<pid>/stat fields.
#pragma once

#include <cstdint>

namespace idroid::proc_stat {

inline bool next_stat_tok(const char*& p, const char* e, const char** s_out, const char** e_out) {
  while (p < e && (*p == ' ' || *p == '\t')) ++p;
  if (p >= e || *p == '\n' || *p == '\r') return false;
  *s_out = p;
  while (p < e && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
  *e_out = p;
  return true;
}

inline bool parse_u64_tok(const char* s, const char* e, uint64_t* out) {
  if (!s || !e || s >= e || !out) return false;
  uint64_t v = 0;
  for (; s < e; ++s) {
    if (*s < '0' || *s > '9') return false;
    const uint64_t digit = static_cast<uint64_t>(*s - '0');
    if (v > (UINT64_MAX - digit) / 10) return false;
    v = v * 10 + digit;
  }
  *out = v;
  return true;
}

inline bool parse_i64_tok(const char* s, const char* e, int64_t* out) {
  if (!s || !e || s >= e || !out) return false;
  bool neg = false;
  if (*s == '-') {
    neg = true;
    ++s;
  }
  uint64_t v = 0;
  if (!parse_u64_tok(s, e, &v)) return false;
  constexpr uint64_t kMaxPos = static_cast<uint64_t>(INT64_MAX);
  if (neg) {
    if (v > kMaxPos + 1) return false;
    *out = (v == kMaxPos + 1) ? INT64_MIN : -static_cast<int64_t>(v);
  } else {
    if (v > kMaxPos) return false;
    *out = static_cast<int64_t>(v);
  }
  return true;
}

inline uint64_t pages_to_bytes(int64_t pages, uint64_t page_size) {
  if (pages <= 0 || page_size == 0) return 0;
  const uint64_t upages = static_cast<uint64_t>(pages);
  if (upages > UINT64_MAX / page_size) return UINT64_MAX;
  return upages * page_size;
}

inline uint64_t ticks_to_counter(uint64_t ticks, uint64_t freq, uint64_t hz) {
  if (hz == 0) return 0;
  __extension__ using u128 = unsigned __int128;
  const u128 scaled = (u128{ticks} * freq) / hz;
  return scaled > UINT64_MAX ? UINT64_MAX : static_cast<uint64_t>(scaled);
}

inline int clamp_thread_count(int64_t threads) {
  if (threads <= 0) return 0;
  if (threads > INT32_MAX) return INT32_MAX;
  return static_cast<int>(threads);
}

}  // namespace idroid::proc_stat
