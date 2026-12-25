// SPDX-License-Identifier: GPL-3.0-or-later

// Overflow and boundary checks for kernel/proc_stat_parse.h.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../../kernel/proc_stat_parse.h"

using namespace idroid::proc_stat;

namespace {

int g_fails;

void check(bool ok, const char* what) {
  printf("  %-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

bool parse_u64_str(const char* s, uint64_t* out) {
  return parse_u64_tok(s, s + strlen(s), out);
}

bool parse_i64_str(const char* s, int64_t* out) {
  return parse_i64_tok(s, s + strlen(s), out);
}

}  // namespace

int main() {
  uint64_t u = 0;
  int64_t i = 0;

  check(parse_u64_str("0", &u) && u == 0, "u64 zero");
  check(parse_u64_str("18446744073709551615", &u) && u == UINT64_MAX, "u64 max");
  check(!parse_u64_str("18446744073709551616", &u), "u64 max+1 rejected");
  check(!parse_u64_str("184467440737095516150", &u), "u64 mul overflow rejected");
  check(!parse_u64_str("", &u), "u64 empty rejected");
  check(!parse_u64_str("12a", &u), "u64 non-digit rejected");
  check(!parse_u64_str("-1", &u), "u64 negative rejected");

  check(parse_i64_str("9223372036854775807", &i) && i == INT64_MAX, "i64 max");
  check(!parse_i64_str("9223372036854775808", &i), "i64 max+1 rejected");
  check(parse_i64_str("-9223372036854775808", &i) && i == INT64_MIN, "i64 min without UB");
  check(!parse_i64_str("-9223372036854775809", &i), "i64 min-1 rejected");
  check(parse_i64_str("-0", &i) && i == 0, "i64 negative zero");
  check(!parse_i64_str("-", &i), "i64 bare minus rejected");
  check(!parse_i64_str("", &i), "i64 empty rejected");

  check(pages_to_bytes(-5, 4096) == 0, "pages negative clamps to 0");
  check(pages_to_bytes(4, 4096) == 16384, "pages normal multiply");
  check(pages_to_bytes(INT64_MAX, 4096) == UINT64_MAX, "pages overflow saturates");
  check(pages_to_bytes(10, 0) == 0, "pages zero page_size returns 0");

  check(ticks_to_counter(100, 24000000, 0) == 0, "ticks zero hz returns 0");
  check(ticks_to_counter(250, 24000000, 100) == 60000000, "ticks normal scaling");
  check(ticks_to_counter(UINT64_MAX / 100, 24000000, 24000000) == UINT64_MAX / 100,
        "ticks exact scaling avoids intermediate overflow");
  check(ticks_to_counter(UINT64_MAX, 24000000, 100) == UINT64_MAX,
        "ticks overflow saturates");

  check(clamp_thread_count(-3) == 0, "threads negative clamps to 0");
  check(clamp_thread_count(17) == 17, "threads normal kept");
  check(clamp_thread_count(static_cast<int64_t>(INT32_MAX) + 5) == INT32_MAX,
        "threads above INT32_MAX saturates");

  const char* line = "  S\t123  456\n";
  const char *p = line, *end = line + strlen(line), *s = nullptr, *e = nullptr;
  check(next_stat_tok(p, end, &s, &e) && (e - s) == 1 && *s == 'S', "tok 1");
  check(next_stat_tok(p, end, &s, &e) && parse_u64_tok(s, e, &u) && u == 123, "tok 2");
  check(next_stat_tok(p, end, &s, &e) && parse_u64_tok(s, e, &u) && u == 456, "tok 3");
  check(!next_stat_tok(p, end, &s, &e), "tok end at newline");

  printf("procstatparsetest: %s\n", g_fails ? "FAIL" : "PASS");
  return g_fails ? 1 : 0;
}
