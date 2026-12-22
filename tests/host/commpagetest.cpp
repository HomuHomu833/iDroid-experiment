// SPDX-License-Identifier: GPL-3.0-or-later

// The commpage's CPU quiescent counter (kernel/commpage.cpp): it moves on traps, not faster
// than once in 4 ms however many threads and forked processes trap, a token as dispatch_once
// keeps it becomes "done for everybody", and the guest cannot write the page.
#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <thread>
#include <vector>

#include "../../kernel/commpage.h"
#include "../../kernel/cpu_topo.h"
#include "../../kernel/log.h"
#include "../../kernel/quiescent.h"
#include "../../kernel/shm.h"
#include "../../kernel/threads.h"
#include "../../kernel/vm.h"

extern "C" {
extern uint64_t g_fast_time_mul_int;
extern uint64_t g_fast_time_mul_frac;
extern uint32_t g_fast_time_mode;
}

// What commpage.cpp needs of the rest of ikernel.
namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char*, ...) {}
void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vprintf(fmt, ap);
  va_end(ap);
  printf("\n");
  exit(1);
}
bool probes_configured() { return false; }
namespace vm {
void mark(uint64_t, uint64_t, bool) {}
}  // namespace vm
}  // namespace idroid

using namespace idroid;

namespace {

int g_fails;

void check(bool ok, const char* what) {
  printf("  %-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

uint64_t counter() { return __atomic_load_n(reinterpret_cast<uint64_t*>(vm::kCommpage + 0x180), __ATOMIC_ACQUIRE); }

double ms() {
  timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

// A token whose work is done holds the counter and the mark 2 below it; it may become ~0 when
// the counter has moved by four.
uint64_t done_token() { return counter() << 2 | 2; }
bool for_everybody(uint64_t token) { return counter() - (token >> 2) >= 4; }

// Steps as two threads may take them, with the times given: 1000 ticks a second, an interval of 4.
void test_order() {
  constexpr uint64_t kHz = 1000;
  std::atomic<uint64_t> steps{0};
  quiescent::Pace pace{0};
  quiescent::Claim a, b;
  const bool first = quiescent::claim(steps, pace, 4, kHz, &a);
  // The first thread stops here, before its step can be seen, and goes on at 8.
  check(first && !quiescent::claim(steps, pace, 8, kHz, &b), "nobody steps while a step is being made");
  quiescent::publish(steps, pace, a, [] { return 8; });
  check(steps == 1 && !quiescent::claim(steps, pace, 10, kHz, &b), "a late step puts off the next one");
  check(quiescent::claim(steps, pace, 12, kHz, &b), "which is due 4 ms after it could be seen");
  // This one dies with its step: somebody takes it over after a second, and it is made once.
  check(!quiescent::claim(steps, pace, 500, kHz, &a) && quiescent::claim(steps, pace, 1014, kHz, &a),
        "a step left behind is taken over after a second");
  quiescent::publish(steps, pace, a, [] { return 1014; });
  quiescent::publish(steps, pace, b, [] { return 1016; });
  check(steps == 2 && !quiescent::claim(steps, pace, 1016, kHz, &a), "and made once, if its thread comes back");
}

void trap_for(double time) {
  for (const double end = ms() + time; ms() < end;) commpage::quiescent_tick();
}

void test_fast_time_scale() {
  const uint64_t rates[] = {24000000, 19200000, 25600000, 26000000, 13000000, 38400000, 62500000};
  bool exact_ok = true, mono_ok = true, long_ok = true;
  for (uint64_t rate : rates) {
    const commpage::Scale s = commpage::make_scale(rate);
    const bool exact_rate = (rate == 24000000 || rate == 19200000 || rate == 25600000);
    uint64_t prev = 0;
    for (uint64_t e = 0; e < 2048; ++e) {
      const uint64_t got = commpage::scale_ticks(e, s);
      const uint64_t want = static_cast<uint64_t>((static_cast<__uint128_t>(e) * commpage::kFrequency) / rate);
      if (got < prev) mono_ok = false;
      prev = got;
      const uint64_t diff = got > want ? got - want : want - got;
      if (exact_rate ? diff != 0 : diff > 1) exact_ok = false;
    }
    const uint64_t ten_years = rate * 86400ull * 3650ull;
    const uint64_t got10 = commpage::scale_ticks(ten_years, s);
    const uint64_t want10 =
        static_cast<uint64_t>((static_cast<__uint128_t>(ten_years) * commpage::kFrequency) / rate);
    const uint64_t diff10 = got10 > want10 ? got10 - want10 : want10 - got10;
    if (exact_rate ? diff10 != 0 : diff10 > 1) long_ok = false;
  }
  check(exact_ok && mono_ok && long_ok, "fast_time scale is monotonic and exact across SoC rates");
}

bool cluster_pages_match(const cpu_topo::Info& topo) {
  const uint8_t want_clusters = cpu_topo::cluster_count(topo);
  const int limit = topo.total < 256 ? topo.total : 256;
  for (uint64_t addr : {vm::kCommpage, vm::kCommpageRo}) {
    const auto* p = reinterpret_cast<const uint8_t*>(addr);
    if (p[0x02F] != want_clusters) return false;
    bool seen0 = false, seen1 = false;
    for (int c = 0; c < 256; ++c) {
      const uint8_t cid = p[0x200 + c];
      if (cid >= want_clusters) return false;
      const uint8_t want = (topo.heterogeneous && c < limit && CPU_ISSET(c, &topo.p_mask)) ? 1 : 0;
      if (cid != want) return false;
      if (c < limit) {
        if (cid == 0) seen0 = true;
        if (cid == 1) seen1 = true;
      }
    }
    if (topo.heterogeneous && topo.total <= 256 && (!seen0 || !seen1)) return false;
  }
  return true;
}

void on_wake(int) {}

// mach_wait_until: an absolute deadline in absolute_time() ticks. Bounds are wide on purpose.
void test_wait_until() {
  const uint64_t second = commpage::kFrequency;
  auto timed = [](uint64_t deadline, uint64_t* result) {
    const double t0 = ms();
    *result = commpage::wait_until(deadline);
    return (ms() - t0) / 1000;
  };
  uint64_t r = 99;
  double took = timed(commpage::absolute_time() - 1, &r);
  check(r == 0 && took < 2, "a deadline just past returns success at once");
  took = timed(1, &r);
  check(r == 0 && took < 2, "a deadline of 1 returns success at once");
  took = timed(0, &r);
  check(r == 0 && took < 2, "a deadline of 0 returns success at once");
  took = timed(commpage::absolute_time() + second / 10, &r);
  check(r == 0 && took >= 0.05 && took < 10, "a short wait returns success after the time");

  // A signal with a handler and no SA_RESTART ends the sleep, as it does a guest's.
  struct sigaction sa {};
  sa.sa_handler = on_wake;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGUSR1, &sa, nullptr);
  const uint64_t cases[] = {commpage::absolute_time() + 60 * second, UINT64_MAX};
  const char* names[] = {"a deadline a minute away", "a deadline of UINT64_MAX"};
  struct Wait {
    std::atomic<bool> done{false};
    std::atomic<bool> started{false};
    uint64_t result = 99;
    double took = 0;
  };
  for (int i = 0; i < 2; ++i) {
    // The waiter runs on its own thread and the main thread keeps sending SIGUSR1 until it
    // reports back (a signal handled before the sleep begins is lost), with a bound so that a
    // wait that is never ended (a restarted sleep) fails the test instead of hanging it.
    auto w = std::make_shared<Wait>();
    const uint64_t deadline = cases[i];
    std::thread waiter([w, deadline] {
      w->started.store(true, std::memory_order_release);
      const double t0 = ms();
      w->result = commpage::wait_until(deadline);
      w->took = (ms() - t0) / 1000;
      w->done.store(true, std::memory_order_release);
    });
    const pthread_t tid = waiter.native_handle();
    while (!w->started.load(std::memory_order_acquire)) usleep(1000);
    usleep(200000);
    const double t0 = ms();
    while (!w->done.load(std::memory_order_acquire) && ms() - t0 < 20000) {
      pthread_kill(tid, SIGUSR1);
      usleep(50000);
    }
    char what[96];
    if (!w->done.load(std::memory_order_acquire)) {
      snprintf(what, sizeof what, "%s is ended by a signal within the bound", names[i]);
      check(false, what);
      waiter.detach();  // still asleep; the process ends it at exit
      continue;
    }
    waiter.join();
    snprintf(what, sizeof what, "%s is ended early by a signal with 14", names[i]);
    check(w->result == 14 && w->took >= 0.1 && w->took < 30, what);
  }

  // A worker slot is given up only for a wait that sleeps, never for one that is already due.
  static int enters, leaves;
  threads::g_blocking_enter = [](bool* active) { ++enters; *active = true; };
  threads::g_blocking_leave = [](bool active) { if (active) ++leaves; };
  threads::t_constrained_worker = true;
  commpage::wait_until(0);
  commpage::wait_until(commpage::absolute_time() - 1);
  check(enters == 0 && leaves == 0, "a deadline already past does not give up the worker slot");
  enters = leaves = 0;
  commpage::wait_until(commpage::absolute_time() + second / 50);
  check(enters == 1 && leaves == 1, "a wait that sleeps gives up the worker slot and takes it back");
  threads::t_constrained_worker = false;
  threads::g_blocking_enter = nullptr;
  threads::g_blocking_leave = nullptr;
}

}  // namespace

int main() {
  test_fast_time_scale();
  test_order();
  shm::init();  // the calendar lives in the shared arena, as under main()
  commpage::install();
  check(g_fast_time_mode == 1, "fast_time is active on this host counter rate");
  // kern.boottime: a boot moments after the last one is not dated before it.
  const int64_t up_us = static_cast<int64_t>(commpage::ticks_to_ns_saturating(commpage::absolute_time()) / 1000);
  const int64_t off_us = commpage::calendar_us() - commpage::boot_us() - up_us;
  check(off_us > -50000 && off_us < 50000, "boot time plus guest uptime is the wall time");
  check(!memcmp(reinterpret_cast<void*>(vm::kCommpage), "commpage 64-bit", 16) &&
            !memcmp(reinterpret_cast<void*>(vm::kCommpageRo), "commpage 64-bit", 16),
        "both pages are there");
  check(cluster_pages_match(cpu_topo::info()),
        "commpage cluster count and CPU-to-cluster map agree");

  uint64_t token = done_token();
  for (int i = 0; i < 100; ++i) commpage::quiescent_tick();
  check(!for_everybody(token), "a token is not for everybody at once");
  for (int i = 0; i < 5; ++i) {
    usleep(5000);
    commpage::quiescent_tick();
  }
  check(for_everybody(token), "five traps, 5 ms apart: it is");

  token = counter();
  usleep(100000);
  commpage::quiescent_tick();
  check(counter() == token + 1, "one trap is one step, however late");

  double start = ms();
  uint64_t from = counter();
  std::vector<std::thread> threads;
  for (int i = 0; i < 8; ++i) threads.emplace_back([] { trap_for(400); });
  for (auto& t : threads) t.join();
  uint64_t steps = counter() - from;
  check(steps >= 20 && steps <= (ms() - start) / 4 + 1, "eight threads: no faster than every 4 ms");

  int status = -1;
  from = counter();
  pid_t child = fork();
  if (child == 0) {
    trap_for(100);
    _exit(counter() - from >= 5 ? 0 : 1);
  }
  const bool went = child > 0 && waitpid(child, &status, 0) == child && status == 0;
  check(went && counter() - from >= 5, "a forked process moves the counter for both");

  start = ms();
  from = counter();
  child = fork();
  if (child == 0) {
    trap_for(200);
    _exit(0);
  }
  trap_for(200);
  check(child > 0 && waitpid(child, &status, 0) == child && status == 0, "both at once: the other one ends well");
  steps = counter() - from;
  check(steps >= 10 && steps <= (ms() - start) / 4 + 1, "and the pace is one for the two");

  from = counter();
  child = fork();
  if (child == 0) {
    commpage::install();  // it runs a program
    const bool fresh = counter() == 0;
    trap_for(50);
    _exit(fresh && counter() >= 2 ? 0 : 1);
  }
  waitpid(child, &status, 0);
  check(status == 0 && counter() == from, "a program has a counter of its own");

  child = fork();
  if (child == 0) {
    auto make_pol = [](long khz, const char* list) {
      cpu_topo::Policy pol{};
      pol.max_khz = khz;
      CPU_ZERO(&pol.mask);
      cpu_topo::parse_cpu_list(list, &pol.mask, &pol.count);
      return pol;
    };
    const cpu_topo::Policy het_pols[] = {make_pol(1800000, "0-3"), make_pol(2800000, "4-7")};
    cpu_topo::g_initialized = true;
    cpu_topo::g_info = cpu_topo::classify(8, het_pols, 2);
    commpage::install();
    const bool het_ok = cluster_pages_match(cpu_topo::g_info);

    cpu_topo::g_info = cpu_topo::classify(8, nullptr, 0);
    commpage::install();
    const bool hom_ok = cluster_pages_match(cpu_topo::g_info);
    _exit(het_ok && hom_ok ? 0 : 1);
  }
  check(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "heterogeneous and homogeneous installs keep cluster map consistent");

  child = fork();
  if (child == 0) {
    signal(SIGSEGV, SIG_DFL);
    *reinterpret_cast<volatile uint64_t*>(vm::kCommpage + 0x180) = 1;
    _exit(0);
  }
  waitpid(child, &status, 0);
  check(WIFSIGNALED(status), "the guest cannot write it");

  // Ticks to nanoseconds (the wait trap's sleep length): exact where it fits, and held at the
  // maximum, never wrapped to something short, for a deadline too far away to count.
  check(commpage::ticks_to_ns_saturating(0) == 0, "0 ticks are 0 ns");
  check(commpage::ticks_to_ns_saturating(3) == 125, "3 ticks are 125 ns");
  check(commpage::ticks_to_ns_saturating(commpage::kFrequency) == 1000000000ull, "one second of ticks is a second");
  // The real boundary: the largest count whose nanoseconds fit is floor(UINT64_MAX * 3 / 125) (computed in
  // 128 bits; dividing first would stop two ticks short). One tick more must hold at the maximum.
  const uint64_t edge = static_cast<uint64_t>(static_cast<__uint128_t>(UINT64_MAX) * 3 / 125);
  check(commpage::ticks_to_ns_saturating(edge) == static_cast<uint64_t>(static_cast<__uint128_t>(edge) * 125 / 3),
        "the largest count that fits is exact");
  check(commpage::ticks_to_ns_saturating(edge) < UINT64_MAX, "the largest count that fits is below the maximum");
  check(commpage::ticks_to_ns_saturating(edge - 1) == static_cast<uint64_t>(static_cast<__uint128_t>(edge - 1) * 125 / 3),
        "the count below it is exact");
  check(commpage::ticks_to_ns_saturating(edge + 1) == UINT64_MAX, "one count past it holds at the maximum");
  const uint64_t far[] = {edge + 2, edge + 3, 1ull << 62, 0xF000000000000000ull, UINT64_MAX - 1, UINT64_MAX};
  for (uint64_t t : far)
    check(commpage::ticks_to_ns_saturating(t) == UINT64_MAX, "a far count holds at the maximum");
  // UINT64_MAX / 125 + 1 ticks times 125 wraps in 64 bits to 9, which divided by 3 is a 3 ns sleep.
  const uint64_t wrap = UINT64_MAX / 125 + 1;
  check(static_cast<uint64_t>(wrap * 125) / 3 == 3, "the wrapped product is the short sleep this guards against");
  check(commpage::ticks_to_ns_saturating(wrap) == static_cast<uint64_t>(static_cast<__uint128_t>(wrap) * 125 / 3),
        "a count that wrapped in 64 bits to a 3 ns sleep gets its real length");
  check(commpage::ticks_to_ns_saturating(wrap) > 1000000000ull * 3600 * 24 * 365 * 10,
        "and it is years, not nanoseconds");

  test_wait_until();

  printf(g_fails ? "%d failures\n" : "done\n", g_fails);
  return g_fails != 0;
}
