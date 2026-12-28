// SPDX-License-Identifier: GPL-3.0-or-later

// Host unit test of the POSIX thread cancellation state machine (kernel/pthread_cancel.h):
// verifies XNU UT_NOTCANCELPT / UT_CANCEL / UT_CANCELED / UT_CANCELDISABLE flag transitions,
// __pthread_canceled(action) edge cases (including default fallback matching XNU),
// CancelPointGuard scoping, and seq_cst Dekker ordering between CancelPointGuard and
// concurrent mark_cancel().
//   scripts/test-host.sh
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <pthread.h>
#include <thread>
#include <unistd.h>

#include "../../kernel/pthread_cancel.h"

namespace pc = idroid::pthread_cancel;

static int failures;
static std::atomic<int> g_sig_hits{0};
static std::atomic<int> g_drain_calls{0};
static std::atomic<int> g_notify_calls{0};

static void test_cancel_sig_handler(int) {
  g_sig_hits.fetch_add(1, std::memory_order_relaxed);
}

static void test_drain_sigusr1() {
  g_drain_calls.fetch_add(1, std::memory_order_relaxed);
#ifdef __linux__
  const int saved = errno;
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  const timespec zero{0, 0};
  for (;;) {
    const int r = sigtimedwait(&set, nullptr, &zero);
    if (r == SIGUSR1) continue;
    if (r < 0 && errno == EINTR) continue;
    break;
  }
  errno = saved;
#endif
}

static void test_notify_wake(uint32_t*) {
  g_notify_calls.fetch_add(1, std::memory_order_relaxed);
}

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

int main() {
  // Initial state: outside any cancellation point, cancel enabled, not canceled.
  uint32_t f = pc::kInitialFlags;
  check(f == pc::kNotCancelPt, "initial state has only UT_NOTCANCELPT");
  check(!pc::should_cancel(f), "initial state not cancelable");
  check(!pc::should_cancel_active(&f), "initial state not active cancel");
  check(!pc::canceled(&f, pc::kActionCheck), "canceled(0) fails when unmarked");
  check(!pc::canceled(&f, 3), "canceled(3) fails when unmarked");
  check(!pc::canceled(&f, -1), "canceled(-1) fails when unmarked");

  // Disable -> mark -> check -> enable -> check -> second check -> re-mark.
  check(pc::canceled(&f, pc::kActionDisable), "canceled(2) sets UT_CANCELDISABLE");
  check((f & pc::kCancelDisable) != 0, "UT_CANCELDISABLE bit set");
  check(!pc::mark_cancel(&f), "mark_cancel while disabled does not request wake");
  check((f & pc::kCancel) != 0, "UT_CANCEL recorded while disabled");
  check(!pc::should_cancel(f), "should_cancel false while disabled");
  check(!pc::canceled(&f, pc::kActionCheck), "canceled(0) returns EINVAL while disabled");
  check(pc::canceled(&f, pc::kActionEnable), "canceled(1) clears UT_CANCELDISABLE");
  check(pc::should_cancel(f), "should_cancel true after re-enable");
  check(!pc::should_cancel_active(&f), "should_cancel_active false outside cancel point");
  check(pc::canceled(&f, pc::kActionCheck), "first canceled(0) after enable succeeds");
  check((f & pc::kCanceled) != 0 && (f & pc::kCancel) == 0,
        "canceled(0) clears UT_CANCEL and sets UT_CANCELED");
  check(!pc::canceled(&f, pc::kActionCheck), "second canceled(0) returns EINVAL");
  check(!pc::mark_cancel(&f), "mark_cancel after UT_CANCELED does not wake");
  check((f & pc::kCancel) == 0, "mark_cancel after UT_CANCELED does not re-set UT_CANCEL");
  check(!pc::canceled(&f, pc::kActionCheck), "canceled(0) remains EINVAL after re-mark");
  check(pc::canceled(&f, pc::kActionDisable), "disable after UT_CANCELED succeeds");
  check(pc::canceled(&f, pc::kActionEnable), "enable after UT_CANCELED succeeds");

  // Default actions (3, -1) match XNU's `case 0: default:` when UT_CANCEL is pending.
  for (int32_t act : {3, -1, 999}) {
    uint32_t df = pc::kInitialFlags;
    check(!pc::mark_cancel(&df), "mark outside cancel point returns false");
    check(pc::canceled(&df, act), "default action consumes pending cancel");
    check(!pc::canceled(&df, pc::kActionCheck), "follow-up check returns EINVAL");
  }

  // CancelPointGuard: wakes when marked while inside; rejects at entry when already marked.
  {
    uint32_t cf = pc::kInitialFlags;
    check(pc::t_active_cancel_flags == nullptr, "t_active_cancel_flags null outside guard");
    {
      pc::CancelPointGuard g(&cf);
      check(pc::t_active_cancel_flags == &cf, "guard publishes t_active_cancel_flags");
      check(!g.should_cancel_now(), "guard entry clean when unmarked");
      check((cf & pc::kNotCancelPt) == 0, "guard clears UT_NOTCANCELPT");
      check(pc::mark_cancel(&cf), "mark_cancel inside cancel point requests wake");
      check((cf & pc::kWakeInFlightMask) == pc::kWakeInFlightUnit,
            "mark_cancel increments in-flight wake count");
      check((cf & pc::kWakeSent) != 0, "mark_cancel records kWakeSent");
      check(pc::should_cancel_active(&cf), "should_cancel_active true while inside guard");
      check(pc::mark_cancel(&cf), "repeated mark_cancel inside cancel point still wakes");
      check((cf & pc::kWakeInFlightMask) == 2 * pc::kWakeInFlightUnit,
            "repeated mark_cancel increments in-flight wake count again");
      pc::finish_cancel_wake(&cf);
      pc::finish_cancel_wake(&cf);
      check((cf & pc::kWakeInFlightMask) == 0, "finish_cancel_wake releases in-flight count");
    }
    check(pc::t_active_cancel_flags == nullptr, "guard restores t_active_cancel_flags on exit");
    check((cf & pc::kNotCancelPt) != 0, "guard restores UT_NOTCANCELPT on exit");
    check((cf & pc::kWakeSent) == 0, "guard clears kWakeSent after draining on exit");
    check(!pc::should_cancel_active(&cf), "should_cancel_active false after guard exit");
    {
      pc::CancelPointGuard g2(&cf);
      check(g2.should_cancel_now(), "guard entry immediately detects pending UT_CANCEL");
    }
    // Disable suppresses entry cancellation and wake inside guard.
    check(pc::canceled(&cf, pc::kActionDisable), "disable before guard");
    {
      pc::CancelPointGuard g3(&cf);
      check(!g3.should_cancel_now(), "disabled guard does not cancel at entry");
      check(!pc::mark_cancel(&cf), "mark_cancel while disabled inside guard does not wake");
      check(!pc::should_cancel_active(&cf), "disabled guard not active cancel");
    }
    check(pc::canceled(&cf, pc::kActionEnable), "re-enable after guard");
    check(pc::canceled(&cf, pc::kActionCheck), "acknowledge cancel");
    {
      pc::CancelPointGuard g4(&cf);
      check(!g4.should_cancel_now(), "guard after UT_CANCELED does not cancel");
    }
  }

  // Concurrent Dekker stress test: for every iteration where one thread enters a
  // cancellation point while another calls mark_cancel(), at least one MUST observe
  // the other (either guard.should_cancel_now() or mark_cancel() returning true).
  constexpr int kIters = 20000;
  uint32_t shared_flags = pc::kInitialFlags;
  std::atomic<int> round{0};
  std::atomic<int> peer_done{0};
  bool peer_woke = false;
  std::thread peer([&] {
    for (int i = 1; i <= kIters; ++i) {
      while (round.load(std::memory_order_acquire) < i) {}
      peer_woke = pc::mark_cancel(&shared_flags);
      if (peer_woke) pc::finish_cancel_wake(&shared_flags);
      peer_done.store(i, std::memory_order_release);
    }
  });
  int missed = 0;
  for (int i = 1; i <= kIters; ++i) {
    __atomic_store_n(&shared_flags, pc::kInitialFlags, __ATOMIC_RELEASE);
    peer_woke = false;
    round.store(i, std::memory_order_release);
    bool caught_at_entry = false;
    {
      pc::CancelPointGuard g(&shared_flags);
      caught_at_entry = g.should_cancel_now();
      if (!caught_at_entry) {
        while (peer_done.load(std::memory_order_acquire) < i) {}
      }
    }
    while (peer_done.load(std::memory_order_acquire) < i) {}
    if (!caught_at_entry && !peer_woke) ++missed;
  }
  peer.join();
  check(missed == 0, "concurrent Dekker ordering never loses cancel wake");

  // Delayed wake race test: sender observes active cancellation point, then deliberately
  // delays before issuing pthread_kill (without SA_RESTART) + finish_cancel_wake while the
  // target leaves CancelPointGuard and immediately enters a blocking non-cancelable read().
  // Guard teardown must wait for the in-flight send and drain any pending wake signal so
  // the subsequent blocking read() never returns EINTR.
  {
    struct sigaction sa{};
    sa.sa_handler = test_cancel_sig_handler;
    sa.sa_flags = 0;  // intentionally no SA_RESTART, matching kCancelSignal
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, nullptr);
    pc::g_drain_cancel_signal = test_drain_sigusr1;
    pc::g_notify_cancel_wake = test_notify_wake;
    g_drain_calls.store(0, std::memory_order_relaxed);
    g_notify_calls.store(0, std::memory_order_relaxed);

    constexpr int kDelayedRounds = 64;
    int eintr_escaped = 0;
    int wake_not_completed = 0;
    for (int i = 0; i < kDelayedRounds; ++i) {
      int pfd[2];
      if (pipe(pfd) != 0) {
        ++failures;
        break;
      }
      uint32_t tflags = pc::kInitialFlags;
      std::atomic<bool> in_guard{false};
      std::atomic<bool> wake_sent{false};
      std::atomic<bool> in_nocancel_read{false};
      std::atomic<pthread_t> target_tid{};
      std::atomic<bool> tid_ready{false};

      std::thread target([&] {
        target_tid.store(pthread_self(), std::memory_order_release);
        tid_ready.store(true, std::memory_order_release);
        {
          pc::CancelPointGuard g(&tflags);
          in_guard.store(true, std::memory_order_release);
          // Observe cancellation immediately (simulating entry.S returning -EINTR before
          // the sender resumes and sends tgkill).
          while (!pc::should_cancel_active(&tflags)) sched_yield();
        }
        // Guard teardown must not return before sender finished sending + finish_cancel_wake.
        if (!wake_sent.load(std::memory_order_acquire)) ++wake_not_completed;
        in_nocancel_read.store(true, std::memory_order_release);
        char ch = 0;
        ssize_t n = read(pfd[0], &ch, 1);
        if (n != 1 || ch != 'X') ++eintr_escaped;
      });

      while (!tid_ready.load(std::memory_order_acquire)) sched_yield();
      while (!in_guard.load(std::memory_order_acquire)) sched_yield();

      bool woke = pc::mark_cancel(&tflags);
      if (woke) {
        // Force target into ~CancelPointGuard() before sending the signal.
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
        pthread_kill(target_tid.load(std::memory_order_acquire), SIGUSR1);
        wake_sent.store(true, std::memory_order_release);
        pc::finish_cancel_wake(&tflags);
      }

      while (!in_nocancel_read.load(std::memory_order_acquire)) sched_yield();
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
      char b = 'X';
      (void)write(pfd[1], &b, 1);
      target.join();
      close(pfd[0]);
      close(pfd[1]);
    }
    pc::g_drain_cancel_signal = nullptr;
    pc::g_notify_cancel_wake = nullptr;
    check(wake_not_completed == 0, "guard teardown waits for delayed in-flight cancel wake");
    check(eintr_escaped == 0, "delayed cancel wake never interrupts subsequent non-cancelable read");
    check(g_drain_calls.load(std::memory_order_relaxed) == kDelayedRounds,
          "guard teardown drains cancel signal on every woken round");
    check(g_notify_calls.load(std::memory_order_relaxed) > 0,
          "finish_cancel_wake notifies target waiting in teardown");
  }

  return failures ? 1 : 0;
}
