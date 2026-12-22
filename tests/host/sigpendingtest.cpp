// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of what sigpending answers (kernel/sigpending.h): the signals that are pending
// for the thread, its own and the process's, and blocked. Not covered: the system call's
// copy-out and its EFAULT (kernel/bsd_misc.cpp), and the guest's view through libc; those
// need a guest program.
//   scripts/test-host.sh
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>

#include "../../kernel/sigpending.h"

using idroid::sigpending_set;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

constexpr uint32_t bit(int dsig) { return 1u << (dsig - 1); }
constexpr int kUsr1 = 30;  // Darwin SIGUSR1
constexpr int kUsr2 = 31;  // Darwin SIGUSR2
constexpr int kHup = 1;    // Darwin SIGHUP

// Darwin numbers 1 (HUP), 30 (USR1), 31 (USR2) to the host's; the rest are not delivered.
static int to_host(int dsig) {
  switch (dsig) {
    case kHup: return SIGHUP;
    case kUsr1: return SIGUSR1;
    case kUsr2: return SIGUSR2;
    default: return 0;
  }
}

int main() {
  sigset_t none;
  sigemptyset(&none);

  check(sigpending_set(0, 0, none, ~0u, to_host) == 0, "nothing pending: empty set");
  check(sigpending_set(0, 0, none, 0, to_host) == 0, "nothing pending, nothing blocked: empty set");

  // Queued by the handler (ThreadHost::pending_sigs / the process-wide set).
  check(sigpending_set(bit(kUsr1), 0, none, bit(kUsr1), to_host) == bit(kUsr1),
        "thread-directed, blocked: in the set");
  check(sigpending_set(0, bit(kUsr2), none, bit(kUsr2), to_host) == bit(kUsr2),
        "process-directed, blocked: in the set");
  check(sigpending_set(bit(kUsr1), bit(kUsr2), none, bit(kUsr1) | bit(kUsr2), to_host) ==
            (bit(kUsr1) | bit(kUsr2)),
        "thread- and process-directed together");
  check(sigpending_set(bit(kUsr1), bit(kUsr2), none, bit(kUsr1), to_host) == bit(kUsr1),
        "only the blocked one of two is in the set");
  check(sigpending_set(bit(kUsr1), bit(kUsr2), none, 0, to_host) == 0,
        "not blocked: delivered, so not pending");

  // Held by the host while blocked (what a self-sent guest signal becomes).
  sigset_t host;
  sigemptyset(&host);
  sigaddset(&host, SIGUSR1);
  check(sigpending_set(0, 0, host, bit(kUsr1), to_host) == bit(kUsr1), "host-pending and blocked");
  check(sigpending_set(0, 0, host, 0, to_host) == 0, "host-pending but unblocked: not in the set");
  sigaddset(&host, SIGTERM);  // not mapped by to_host
  check(sigpending_set(0, 0, host, ~0u, to_host) == bit(kUsr1), "a host signal the guest never sees is left out");

  // The same with a real host signal: block SIGUSR1 here, send it to this thread, ask the host.
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  pthread_sigmask(SIG_BLOCK, &set, nullptr);
  sigset_t held;
  sigemptyset(&held);
  sigpending(&held);
  check(sigpending_set(0, 0, held, bit(kUsr1), to_host) == 0, "real host: nothing sent, empty set");
  pthread_kill(pthread_self(), SIGUSR1);
  sigemptyset(&held);
  sigpending(&held);
  check(sigpending_set(0, 0, held, bit(kUsr1), to_host) == bit(kUsr1), "real host: blocked and sent to itself");
  check(sigpending_set(0, 0, held, 0, to_host) == 0, "real host: same signal, unblocked mask");
  // Discard it: ignore, then unblock, so it is consumed without a handler running.
  signal(SIGUSR1, SIG_IGN);
  pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
  sigemptyset(&held);
  sigpending(&held);
  check(sigpending_set(0, 0, held, bit(kUsr1), to_host) == 0, "real host: delivered, no longer pending");

  return failures ? 1 : 0;
}
