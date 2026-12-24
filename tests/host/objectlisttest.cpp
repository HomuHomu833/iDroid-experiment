// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of ObjectList (kernel/object_list.h): verifies sequential indices across
// block-doubling boundaries (16, 48, 112, 240, 496...), stable object addresses as
// new blocks are allocated, null returns for out-of-range indices, concurrent multi-
// thread add() paired with lock-free at() reads, and reset_after_fork().
//   scripts/test-host.sh
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <thread>
#include <vector>

#include "../../kernel/object_list.h"

namespace idroid {
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}
}  // namespace idroid

using namespace idroid;

namespace {

struct Item {
  uint64_t id;
  uint64_t tag;
  uint64_t payload[2];
};

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++g_failures;
  } else {
    printf("ok %s\n", what);
  }
}

void test_empty_and_bounds() {
  ObjectList<Item> list;
  check(list.at(0) == nullptr, "empty list returns null for index 0");
  check(list.at(15) == nullptr, "empty list returns null for index 15");
  check(list.at(UINT64_MAX) == nullptr, "empty list returns null for UINT64_MAX");

  uint64_t first = list.add(Item{42, 0xaa, {1, 2}});
  check(first == 0, "first added item gets index 0");
  Item* p = list.at(0);
  check(p != nullptr && p->id == 42 && p->tag == 0xaa, "at(0) returns stored item");
  check(list.at(1) == nullptr, "at(1) returns null when size is 1");
}

void test_block_boundaries_and_pointer_stability() {
  ObjectList<Item> list;
  // Block sizes are 16, 32, 64, 128, 256 -> cumulative totals 16, 48, 112, 240, 496.
  constexpr uint64_t kCount = 520;
  std::vector<Item*> ptrs;
  ptrs.reserve(kCount);

  bool seq_ok = true;
  for (uint64_t i = 0; i < kCount; ++i) {
    uint64_t idx = list.add(Item{i, i * 3 + 7, {i ^ 0x55aaULL, ~i}});
    if (idx != i) seq_ok = false;
    Item* p = list.at(i);
    if (!p) seq_ok = false;
    ptrs.push_back(p);
  }
  check(seq_ok, "indices are contiguous 0..519 across block doublings");

  bool stable_ok = true;
  for (uint64_t i = 0; i < kCount; ++i) {
    Item* p = list.at(i);
    if (p != ptrs[i] || p->id != i || p->tag != i * 3 + 7 ||
        p->payload[0] != (i ^ 0x55aaULL) || p->payload[1] != ~i) {
      stable_ok = false;
      break;
    }
  }
  check(stable_ok, "all item addresses and payloads remain stable across growth");
  check(list.at(kCount) == nullptr, "at(size) returns null after growth");
}

void test_concurrent_add_and_lock_free_reads() {
  ObjectList<Item> list;
  constexpr int kWriters = 4;
  constexpr int kPerWriter = 1000;
  constexpr uint64_t kTotal = kWriters * kPerWriter;

  std::atomic<bool> done{false};
  std::atomic<bool> bad_read{false};
  std::atomic<uint64_t> reads_ok{0};
  std::atomic<uint64_t> max_seen{0};

  std::thread reader([&] {
    while (!done.load(std::memory_order_acquire)) {
      uint64_t hi = max_seen.load(std::memory_order_acquire);
      for (uint64_t i = 0; i <= hi; ++i) {
        Item* p = list.at(i);
        if (!p) continue;
        if (p->tag != (p->id ^ 0x12345678ULL) || p->payload[0] != p->id + 1) {
          bad_read.store(true, std::memory_order_relaxed);
          return;
        }
        reads_ok.fetch_add(1, std::memory_order_relaxed);
      }
    }
  });

  std::vector<std::thread> writers;
  writers.reserve(kWriters);
  for (int w = 0; w < kWriters; ++w) {
    writers.emplace_back([&, w] {
      for (int k = 0; k < kPerWriter; ++k) {
        uint64_t id = static_cast<uint64_t>(w) * kPerWriter + static_cast<uint64_t>(k);
        uint64_t idx = list.add(Item{id, id ^ 0x12345678ULL, {id + 1, id + 2}});
        uint64_t prev = max_seen.load(std::memory_order_relaxed);
        while (idx > prev && !max_seen.compare_exchange_weak(prev, idx, std::memory_order_release)) {
        }
      }
    });
  }
  for (auto& t : writers) t.join();
  done.store(true, std::memory_order_release);
  reader.join();

  check(!bad_read.load(), "concurrent lock-free reads never observe torn objects");
  std::vector<bool> seen(kTotal, false);
  bool all_valid = true;
  for (uint64_t i = 0; i < kTotal; ++i) {
    Item* p = list.at(i);
    if (!p || p->id >= kTotal || seen[p->id] || p->tag != (p->id ^ 0x12345678ULL)) {
      all_valid = false;
      break;
    }
    seen[p->id] = true;
  }
  check(all_valid, "all 4000 concurrently added items are present exactly once");
  check(list.at(kTotal) == nullptr, "at(4000) returns null");
}

void test_reset_after_fork() {
  ObjectList<Item> list;
  for (uint64_t i = 0; i < 20; ++i) list.add(Item{i, i + 100, {0, 0}});
  list.reset_after_fork();
  uint64_t idx = list.add(Item{999, 1099, {7, 8}});
  check(idx == 20, "add() works cleanly after reset_after_fork()");
  check(list.at(0)->id == 0 && list.at(20)->id == 999, "items before and after reset_after_fork() intact");
}

}  // namespace

int main() {
  test_empty_and_bounds();
  test_block_boundaries_and_pointer_stability();
  test_concurrent_add_and_lock_free_reads();
  test_reset_after_fork();
  if (g_failures) {
    fprintf(stderr, "%d failure(s)\n", g_failures);
    return 1;
  }
  puts("all objectlist tests passed");
  return 0;
}
