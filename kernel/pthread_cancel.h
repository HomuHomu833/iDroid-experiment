// SPDX-License-Identifier: GPL-3.0-or-later

// POSIX thread cancellation state machine matching XNU bsd/sys/user.h and
// bsd/kern/kern_sig.c (__pthread_markcancel, __pthread_canceled, __pthread_testcancel).
// Kept self-contained so host unit tests exercise the exact state transitions without
// linking the full kernel.
#pragma once

#include <cerrno>
#include <cstdint>
#include <sched.h>

namespace idroid::pthread_cancel {

// Per-thread cancellation flags (XNU bsd/sys/user.h uthread.uu_flag).
inline constexpr uint32_t kNotCancelPt = 0x00000004u;    // UT_NOTCANCELPT
inline constexpr uint32_t kCancel = 0x00000008u;         // UT_CANCEL
inline constexpr uint32_t kCanceled = 0x00000010u;       // UT_CANCELED
inline constexpr uint32_t kCancelDisable = 0x00000020u;  // UT_CANCELDISABLE
// Internal wake-coordination state outside 0x3c so entry.S's `(flags & 0x3c) == 0x08`
// check is unchanged. kWakeSent records that at least one wake was initiated while the
// thread was inside a cancellation point; bits [8..31] count senders currently issuing
// location_wait wakes / tgkill(kCancelSignal) (between mark_cancel and finish_cancel_wake).
inline constexpr uint32_t kWakeSent = 0x00000040u;
inline constexpr uint32_t kWakeInFlightUnit = 0x00000100u;
inline constexpr uint32_t kWakeInFlightMask = 0xffffff00u;
// entry.S idroid_cancel_syscall tests `(flags & 0x3c) == 0x08` directly.
static_assert((kNotCancelPt | kCancel | kCanceled | kCancelDisable) == 0x3cu && kCancel == 0x08u);
static_assert((kWakeSent & 0x3cu) == 0 && (kWakeInFlightMask & 0x7fu) == 0);

// __pthread_canceled(int action) actions (XNU bsd/kern/kern_sig.c).
inline constexpr int32_t kActionCheck = 0;
inline constexpr int32_t kActionEnable = 1;
inline constexpr int32_t kActionDisable = 2;

// ulock_wait / ulock_wait2 flag marking a wait as a cancellation point (XNU bsd/sys/ulock.h).
inline constexpr uint32_t kUlfWaitCancelPoint = 0x00020000u;

// Initial state of a new thread (or child after fork/exec): cancellation enabled,
// not canceled, and outside any cancellation point.
inline constexpr uint32_t kInitialFlags = kNotCancelPt;

// Installed by install_signal_handlers() (signals.cpp -> entry.S idroid_cancel_syscall).
// Null in standalone host unit tests that do not link entry.S / signals.cpp.
inline long (*g_cancel_syscall)(const uint32_t* cancel_flags, long num,
                                long a0, long a1, long a2, long a3, long a4, long a5) = nullptr;
inline void (*g_wait_cancel_wake)(uint32_t* cancel_flags, uint32_t expected) = nullptr;
inline void (*g_notify_cancel_wake)(uint32_t* cancel_flags) = nullptr;
inline void (*g_drain_cancel_signal)() = nullptr;

// Non-null only while the calling thread is inside an active CancelPointGuard.
inline thread_local const uint32_t* t_active_cancel_flags = nullptr;

// True if cancellation has been requested, is enabled, and has not yet been acknowledged.
inline bool should_cancel(uint32_t flags) {
  return (flags & (kCancelDisable | kCancel | kCanceled)) == kCancel;
}

inline bool should_cancel_atomic(const uint32_t* flags) {
  return flags && should_cancel(__atomic_load_n(flags, __ATOMIC_ACQUIRE));
}

// True if cancellation is actionable right now AND the thread is currently inside a
// cancellation point (UT_NOTCANCELPT is clear). Uses seq_cst load so callers pairing
// with mark_cancel() after publishing a futex location_wait preserve Dekker ordering.
inline bool should_cancel_active(const uint32_t* flags) {
  if (!flags) return false;
  const uint32_t v = __atomic_load_n(flags, __ATOMIC_SEQ_CST);
  return (v & (kNotCancelPt | kCancelDisable | kCancel | kCanceled)) == kCancel;
}

// __pthread_markcancel(target): marks the target thread canceled (if not already
// acknowledged with UT_CANCELED). Returns true if the target currently has cancellation
// enabled and is inside a cancellation point, meaning the caller MUST wake/interrupt
// any blocking wait (analogous to XNU's thread_abort_safely) and then call
// finish_cancel_wake(flags) once wake delivery has completed.
inline bool mark_cancel(uint32_t* flags) {
  if (!flags) return false;
  uint32_t cur = __atomic_load_n(flags, __ATOMIC_ACQUIRE);
  for (;;) {
    if (cur & kCanceled) return false;
    const bool will_wake = (cur & (kNotCancelPt | kCancelDisable)) == 0;
    if ((cur & kCancel) && !will_wake) return false;
    uint32_t next = cur | kCancel;
    if (will_wake) {
      if ((cur & kWakeInFlightMask) == kWakeInFlightMask) continue;
      next = (next | kWakeSent) + kWakeInFlightUnit;
    }
    if (__atomic_compare_exchange_n(flags, &cur, next, false,
                                    __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
      return will_wake;
    }
  }
}

// Pairs with a true return from mark_cancel(): decrements the in-flight wake count after
// location_wait wake and tgkill(kCancelSignal) have returned, waking a target waiting in
// CancelPointGuard teardown once all in-flight senders finish.
inline void finish_cancel_wake(uint32_t* flags) {
  if (!flags) return;
  const uint32_t prev = __atomic_fetch_sub(flags, kWakeInFlightUnit, __ATOMIC_SEQ_CST);
  const uint32_t after = prev - kWakeInFlightUnit;
  if ((after & kWakeInFlightMask) == 0 && (after & kNotCancelPt) != 0 &&
      g_notify_cancel_wake != nullptr) {
    g_notify_cancel_wake(flags);
  }
}

// Waits for any in-flight mark_cancel() wakes that observed this cancellation point active
// to finish issuing tgkill(kCancelSignal), then drains any pending kCancelSignal so a
// delayed wake cannot escape into a subsequent non-cancelable wait (e.g. cleanup read_nocancel).
inline void quiesce_and_drain_wake(uint32_t* flags) {
  const int saved_errno = errno;
  uint32_t cur = __atomic_load_n(flags, __ATOMIC_ACQUIRE);
  while ((cur & kWakeInFlightMask) != 0) {
    if (g_wait_cancel_wake != nullptr) {
      g_wait_cancel_wake(flags, cur);
    } else {
      sched_yield();
    }
    cur = __atomic_load_n(flags, __ATOMIC_ACQUIRE);
  }
  if (g_drain_cancel_signal != nullptr) g_drain_cancel_signal();
  __atomic_fetch_and(flags, ~kWakeSent, __ATOMIC_RELEASE);
  errno = saved_errno;
}

// __pthread_canceled(action):
//   1: clear UT_CANCELDISABLE, return true (0)
//   2: set UT_CANCELDISABLE, return true (0)
//   0 (or any other value, matching XNU's `case 0: default:`): if UT_CANCEL is set and
//      neither UT_CANCELDISABLE nor UT_CANCELED is set, atomically clear UT_CANCEL and
//      set UT_CANCELED, returning true (0); otherwise return false (EINVAL).
inline bool canceled(uint32_t* flags, int32_t action) {
  if (!flags) return false;
  if (action == kActionEnable) {
    __atomic_fetch_and(flags, ~kCancelDisable, __ATOMIC_SEQ_CST);
    return true;
  }
  if (action == kActionDisable) {
    __atomic_fetch_or(flags, kCancelDisable, __ATOMIC_SEQ_CST);
    return true;
  }
  uint32_t cur = __atomic_load_n(flags, __ATOMIC_ACQUIRE);
  for (;;) {
    if (!should_cancel(cur)) return false;
    const uint32_t next = (cur & ~kCancel) | kCanceled;
    if (__atomic_compare_exchange_n(flags, &cur, next, false,
                                    __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
      return true;
    }
  }
}

// RAII scope for entering a cancellation point: clears UT_NOTCANCELPT with seq_cst
// ordering (pairing with mark_cancel's seq_cst CAS), publishes t_active_cancel_flags
// for zero-window blocking host syscalls, and restores UT_NOTCANCELPT on exit (waiting
// for any in-flight cancel wake and draining pending kCancelSignal before leaving).
struct CancelPointGuard {
  uint32_t* flags;
  const uint32_t* prev_active;
  bool pending;

  explicit CancelPointGuard(uint32_t* f)
      : flags(f), prev_active(t_active_cancel_flags), pending(false) {
    if (flags) {
      const uint32_t prev = __atomic_fetch_and(flags, ~kNotCancelPt, __ATOMIC_SEQ_CST);
      pending = should_cancel(prev);
      t_active_cancel_flags = flags;
    }
  }
  ~CancelPointGuard() {
    t_active_cancel_flags = prev_active;
    if (!flags || prev_active != nullptr) return;
    const uint32_t prev = __atomic_fetch_or(flags, kNotCancelPt, __ATOMIC_SEQ_CST);
    if (__builtin_expect((prev & (kWakeInFlightMask | kWakeSent)) != 0, 0)) {
      quiesce_and_drain_wake(flags);
    }
  }
  bool should_cancel_now() const { return pending; }

  CancelPointGuard(const CancelPointGuard&) = delete;
  CancelPointGuard& operator=(const CancelPointGuard&) = delete;
};

// True when inside an active CancelPointGuard and entry.S idroid_cancel_syscall is installed.
inline bool use_cancel_syscall() {
  return __builtin_expect(t_active_cancel_flags != nullptr && g_cancel_syscall != nullptr, 0);
}

// Issues a raw Linux syscall via entry.S idroid_cancel_syscall with zero lost-wakeup
// window before `svc #0`. Translates Linux -errno returns into -1 + errno like libc.
// `num` must be a call Android's app seccomp filter allows, which is what bionic itself
// uses (its SYSCALLS.TXT and allowlists): any other kills the process with SIGSYS. On arm64
// that is accept4, not accept. Neither `adb shell` nor `run-as` has the filter, so tests
// there do not catch it.
inline long raw_or_cancel(long num, long a0 = 0, long a1 = 0, long a2 = 0,
                          long a3 = 0, long a4 = 0, long a5 = 0) {
  const long r = g_cancel_syscall(t_active_cancel_flags, num, a0, a1, a2, a3, a4, a5);
  if (r < 0 && r > -4096) {
    errno = static_cast<int>(-r);
    return -1;
  }
  return r;
}

}  // namespace idroid::pthread_cancel
