// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of kernel/counter.cpp:
// - reported_frequency() matches ARM64 CNTFRQ_EL0 and is stable across repeated calls
// - host_frequency() returns a plausible positive rate consistent with CNTVCT_EL0 elapsed
//   over CLOCK_MONOTONIC_RAW, caches its value across calls, and matches across fork()
//   scripts/test-host.sh
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include "../../kernel/commpage.h"

using namespace idroid;

static int checks = 0;
static int failures = 0;

static void check(bool ok, const char* what) {
  ++checks;
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static uint64_t read_cntfrq() {
  uint64_t f;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
  return f;
}

static uint64_t read_cntvct() {
  uint64_t v;
  asm volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
  return v;
}

static uint64_t raw_ns() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

static uint64_t suspend_offset_ns() {
  timespec mono{}, boot{};
  clock_gettime(CLOCK_MONOTONIC, &mono);
  clock_gettime(CLOCK_BOOTTIME, &boot);
  const uint64_t m = static_cast<uint64_t>(mono.tv_sec) * 1000000000ull + static_cast<uint64_t>(mono.tv_nsec);
  const uint64_t b = static_cast<uint64_t>(boot.tv_sec) * 1000000000ull + static_cast<uint64_t>(boot.tv_nsec);
  return b > m ? b - m : 0;
}

static uint64_t measure_reference_hz(bool* ok) {
  auto sample = [](uint64_t* ticks, uint64_t* ns) {
    for (int tries = 0;; ++tries) {
      const uint64_t before = raw_ns(), t = read_cntvct(), after = raw_ns();
      if (after - before < 20000 || tries == 20) {
        *ticks = t;
        *ns = before + (after - before) / 2;
        return;
      }
    }
  };
  for (int attempt = 0; attempt < 5; ++attempt) {
    const uint64_t s0 = suspend_offset_ns();
    uint64_t t0 = 0, n0 = 0, t1 = 0, n1 = 0;
    sample(&t0, &n0);
    timespec pause{0, 20 * 1000 * 1000};
    while (nanosleep(&pause, &pause) != 0) {}
    sample(&t1, &n1);
    const uint64_t s1 = suspend_offset_ns();
    if (s1 > s0 && s1 - s0 > 100000) continue;
    if (t1 > t0 && n1 > n0) {
      *ok = true;
      return static_cast<uint64_t>(static_cast<double>(t1 - t0) * 1e9 / static_cast<double>(n1 - n0));
    }
  }
  *ok = false;
  return 0;
}

int main() {
  // On SoCs like Exynos 2100 independent CNTFRQ_EL0 reads can disagree; verify exact
  // equality against CNTFRQ_EL0 when bracketing reads agree, and always check caching.
  const uint64_t hw1 = read_cntfrq();
  const uint64_t rep1 = commpage::reported_frequency();
  const uint64_t hw2 = read_cntfrq();
  const uint64_t rep2 = commpage::reported_frequency();
  if (hw1 == hw2) {
    check(rep1 == hw1, "reported_frequency matches stable CNTFRQ_EL0");
  }
  check(rep2 == rep1, "reported_frequency is cached and stable");

  const uint64_t host1 = commpage::host_frequency();
  const uint64_t host2 = commpage::host_frequency();
  check(host1 > 0, "host_frequency is positive");
  check(host2 == host1, "host_frequency is cached and stable");
  check((rep1 > 0 && host1 == rep1) || (host1 % 100000) == 0,
        "host_frequency matches reported CNTFRQ_EL0 or is rounded to 100 kHz");

  // Independently measure CNTVCT_EL0 against CLOCK_MONOTONIC_RAW over 20 ms, retrying on suspend.
  bool measured_ok = false;
  const uint64_t measured_hz = measure_reference_hz(&measured_ok);
  check(measured_ok, "CNTVCT_EL0 and CLOCK_MONOTONIC_RAW both advance without suspend");

  if (measured_ok) {
    const uint64_t err = measured_hz > host1 ? measured_hz - host1 : host1 - measured_hz;
    check(err <= host1 / 20, "host_frequency agrees within 5% of independent 20 ms measurement");
  }

  // Child process inherits the cached host_frequency and reported_frequency.
  pid_t child = fork();
  check(child >= 0, "fork succeeded for counter inheritance check");
  if (child == 0) {
    const bool ok = commpage::reported_frequency() == rep1 &&
                    commpage::host_frequency() == host1;
    _exit(ok ? 0 : 1);
  }
  if (child > 0) {
    int status = 0;
    const pid_t waited = waitpid(child, &status, 0);
    check(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "forked child preserves reported_frequency and host_frequency");
  }

  if (failures) {
    fprintf(stderr, "%d failure(s) out of %d checks\n", failures, checks);
    return 1;
  }
  printf("countertest: %d/%d checks passed\n", checks, checks);
  return 0;
}
