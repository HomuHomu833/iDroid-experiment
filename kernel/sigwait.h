// SPDX-License-Identifier: GPL-3.0-or-later

// What __sigwait takes (XNU's __sigwait_nocancel, bsd/kern/kern_sig.c): the lowest-numbered
// signal of the set that is pending, or, when none is, the one that ends its sleep. The
// signal is taken off what is pending and its number is the call's answer: no handler runs
// for it and no default action is taken, whatever the thread's mask says of it.
//
// Where a signal is pending, in ikernel: a signal the guest blocks is blocked on the host
// too and waits there, so the host's own queue holds most of them and sigtimedwait takes one
// out. A signal ikernel's handler was handed while the thread was in a call is a bit in
// ThreadHost::pending_sigs or in the process-wide set ("soft" here), until the thread is
// back in guest code.
//
// Not as in XNU: XNU looks through the pending signals of every thread of the process. Here
// the calling thread's soft bits and the process-wide ones are looked at, and what the host
// holds for the thread and for the process; a soft bit of another thread is left to that
// thread, which has the signal open and is about to run its handler. And where XNU's sleep
// ends with ERESTART it answers the lowest signal of the set though none came; here a wait
// answers only a signal it took.
//
// The masks are Darwin's 32-bit sigset_t (bit dsig - 1), as ThreadHost::guest_sigmask. This
// file knows nothing else of ikernel, so that tests/host/sigwaittest.cpp runs it as it is.
#pragma once
#include <errno.h>
#include <signal.h>
#include <time.h>

#include <cstdint>

namespace idroid::sigwait {

constexpr uint32_t bit(int dsig) { return 1u << (dsig - 1); }

// SIGKILL and SIGSTOP are waited for by nobody: XNU takes them out of the set, and a set
// with nothing left is EINVAL.
inline constexpr uint32_t kNeverWaited = bit(9) | bit(17);
constexpr uint32_t waited(uint32_t set) { return set & ~kNeverWaited; }

// Whether a signal with this action is one the process ignores: XNU forgets such a signal
// as it is posted (psignal_internal looks at p_sigignore before it looks for a thread in
// sigwait), so no wait ever takes it. That is an action of SIG_IGN (handler 1), and the
// default (0) where the default is to discard: SIGURG, SIGCHLD, SIGIO, SIGWINCH, SIGINFO.
// Not SIGCONT, which XNU keeps out of p_sigignore whatever its action. `host_ignores`: the
// host ignores it while the guest never set an action, which is how an action of ignoring
// from before the program began is known (guest_sigaction reads it so).
constexpr bool ignores(int dsig, uint64_t handler, bool host_ignores) {
  if (dsig == 19 /*SIGCONT*/) return false;
  if (handler == 1) return true;
  if (handler != 0) return false;
  return host_ignores || dsig == 16 || dsig == 20 || dsig == 23 || dsig == 28 || dsig == 29;
}

enum class From { kNone, kThread, kProcess, kHost };
struct Found {
  int dsig = 0;
  From from = From::kNone;
};

// The lowest-numbered signal of `set` that is pending, by Darwin's numbers (the host's
// differ: its SIGUSR1 is below its SIGTERM), and where it is. `thread_soft` and
// `process_soft` are the soft bits, `host` what the host holds for the thread and the
// process (sigpending), `linux_of` the host's number for a Darwin one, or 0 for a signal
// that never waits with the host. Of a signal that is pending in more than one place the
// soft bit is taken first: it came first.
template <class LinuxOf>
Found lowest(uint32_t set, uint32_t thread_soft, uint32_t process_soft, const sigset_t& host,
             LinuxOf linux_of) {
  for (int dsig = 1; dsig <= 31; ++dsig) {
    if (!(set & bit(dsig))) continue;
    if (thread_soft & bit(dsig)) return {dsig, From::kThread};
    if (process_soft & bit(dsig)) return {dsig, From::kProcess};
    const int lsig = linux_of(dsig);
    if (lsig > 0 && sigismember(&host, lsig) == 1) return {dsig, From::kHost};
  }
  return {};
}

// Takes a signal of `set` (not empty, see waited()) for the calling thread and returns its
// Darwin number; 0 if the wait was interrupted; -errno if the host refuses to wait.
//
// The caller has blocked, on the host and for this thread, every signal `env.linux_of`
// names, and does so before this looks: from then on none of them can reach ikernel's
// handler on this thread, so every one that comes is either seen by the look or ends the
// sleep, and none is lost between the two. That also holds off, as XNU does for the time
// of the wait, every signal outside the set (it is delivered once the caller restores the
// mask), and keeps a handler the guest has for a signal of the set from running: the
// signal is taken here instead.
//
// `thread_soft` (may be null) and `process_soft` are the soft bits, taken with an atomic
// clear as the delivery on the way out of a call takes them. `env` is ikernel's side:
//   int linux_of(int dsig)     the host's number, 0 for a signal that never waits there
//   bool ignored(int dsig)     the process ignores it now (ignores()): forgotten, not taken
//   bool interrupted()         the thread is to leave the wait (EINTR)
//   void dequeued(int dsig)    taken from the host, whose handler will not see it
//
// Lowest number first holds for what is pending when this looks. A wait that sleeps takes
// the signal that ends the sleep, as XNU's does (psignal_internal hands the sleeper that
// one signal); of two that come in the same instant the host hands out the lower by its
// own numbering.
template <class Env>
int take(uint32_t set, uint32_t* thread_soft, uint32_t* process_soft, Env& env,
         int wake_lsig = 0) {
  auto linux_of = [&](int dsig) { return env.linux_of(dsig); };
  sigset_t waitable;
  sigemptyset(&waitable);
  for (int dsig = 1; dsig <= 31; ++dsig) {
    const int lsig = (set & bit(dsig)) ? linux_of(dsig) : 0;
    if (lsig > 0) sigaddset(&waitable, lsig);
  }
  if (wake_lsig > 0) sigaddset(&waitable, wake_lsig);
  for (;;) {
    if (env.interrupted()) return 0;
    sigset_t held;
    sigemptyset(&held);
    sigpending(&held);
    const Found f = lowest(set, thread_soft ? __atomic_load_n(thread_soft, __ATOMIC_ACQUIRE) : 0,
                           __atomic_load_n(process_soft, __ATOMIC_ACQUIRE), held, linux_of);
    int dsig = 0;
    if (f.from == From::kThread || f.from == From::kProcess) {
      uint32_t* soft = f.from == From::kThread ? thread_soft : process_soft;
      // (Another thread may have taken the process's meanwhile: look again.)
      if (!(__atomic_fetch_and(soft, ~bit(f.dsig), __ATOMIC_ACQ_REL) & bit(f.dsig))) continue;
      dsig = f.dsig;
    } else {
      int lsig;
      if (f.from == From::kHost) {
        // That one and no other, without waiting: the host would hand out the lowest by its
        // own numbers. EAGAIN if another thread took a signal of the process's first.
        sigset_t one;
        sigemptyset(&one);
        sigaddset(&one, linux_of(f.dsig));
        const timespec now{0, 0};
        lsig = sigtimedwait(&one, nullptr, &now);
      } else {
        // Nothing pending: sleep until one of the set comes (the host wakes a thread that
        // waits for a signal as it wakes one that has it open), or until a signal of
        // ikernel's own interrupts (EINTR), for which the loop looks at env.interrupted().
        // With no signal of the set known to the host this only sleeps.
        lsig = sigtimedwait(&waitable, nullptr, nullptr);
      }
      if (lsig <= 0) {
        if (errno != EAGAIN && errno != EINTR) return -errno;
        continue;
      }
      for (int d = 1; d <= 31 && !dsig; ++d)
        if ((set & bit(d)) && linux_of(d) == lsig) dsig = d;
      if (!dsig) continue;
      env.dequeued(dsig);
    }
    if (env.ignored(dsig)) continue;
    return dsig;
  }
}

}  // namespace idroid::sigwait
