// SPDX-License-Identifier: GPL-3.0-or-later

#include "cellular.h"

#include <atomic>
#include <cstring>
#include <ctime>
#include <new>

#include "shm.h"

namespace idroid::cellular {
namespace {

struct Shared {
  shm::Lock lock;
  std::atomic<uint32_t> generation{0};  // of `latest`, and what the reader waits on
  Report latest{};
};
Shared* g_shared = nullptr;

bool valid(const Sim& s) {
  return (s.status == 0 || s.status == 2 || s.status == 5) && s.bars <= 4 && s.type <= 15 &&
         memchr(s.carrier, 0, sizeof s.carrier);
}

int64_t boottime_ns() {
  timespec ts{};
  clock_gettime(CLOCK_BOOTTIME, &ts);
  return int64_t{ts.tv_sec} * 1000000000 + ts.tv_nsec;
}

}  // namespace

void init() { g_shared = new (shm::alloc(sizeof(Shared))) Shared(); }

void report(const Report& r) {
  if (!g_shared || !valid(r.sims[0]) || !valid(r.sims[1])) return;
  {
    shm::Hold hold(g_shared->lock);
    g_shared->latest = r;
    g_shared->generation.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->generation);
}

bool wait(uint32_t seen, int timeout_ms, Report* out, uint32_t* generation) {
  if (!g_shared) return false;
  const int64_t deadline = boottime_ns() + int64_t{timeout_ms} * 1000000;
  for (;;) {
    const uint32_t now = g_shared->generation.load(std::memory_order_acquire);
    if (now != 0 && now != seen) break;
    const int64_t left = deadline - boottime_ns();
    bool interrupted = false;
    if (left <= 0 || !shm::wait(&g_shared->generation, now, left, &interrupted) || interrupted)
      return false;
  }
  shm::Hold hold(g_shared->lock);
  *out = g_shared->latest;
  *generation = g_shared->generation.load(std::memory_order_relaxed);
  return true;
}

}  // namespace idroid::cellular
