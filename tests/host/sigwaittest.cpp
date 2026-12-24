// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of __sigwait's rules and of its wait (kernel/sigwait.h), with real signals of
// this host: which signal a wait takes, that it takes it off what is pending without its
// handler running, that it sleeps until one comes, and what does and does not end it.
// The environment is a stand-in for ikernel's (guest_sigwait in kernel/signals.cpp), and
// the mask is changed around the wait as that function changes it. Not covered: the system
// call's copy-in and copy-out and their errors, the guest's actions, and the guest's view
// through libc; those need a guest program (tests/guest/sigwait.c).
//   scripts/test-host.sh
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <initializer_list>

#include "../../kernel/sigwait.h"

namespace sw = idroid::sigwait;
using sw::bit;
using sw::From;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

// Darwin's numbers. The host's order differs: its SIGUSR1 (10) is below its SIGTERM (15).
constexpr int kHup = 1, kSegv = 11, kTerm = 15, kUsr1 = 30, kUsr2 = 31;
// A signal of the host's that stands for one of ikernel's own (a suspension, a dump): it has
// a handler, is never blocked, and no guest signal maps to it.
static const int kOwn = SIGRTMIN + 1;

static int to_host(int dsig) {
  switch (dsig) {
    case kHup: return SIGHUP;
    case kTerm: return SIGTERM;
    case kUsr1: return SIGUSR1;
    case kUsr2: return SIGUSR2;
    default: return 0;  // (kSegv: a fault signal never waits with the host)
  }
}

static std::atomic<int> g_handled;  // a "guest" signal reached a handler
static std::atomic<int> g_own;      // kOwn did
static void on_guest_signal(int) { g_handled.fetch_add(1); }
static void on_own_signal(int) { g_own.fetch_add(1); }

struct Env {
  uint32_t ignored_set = 0;
  std::atomic<bool> stop{false};
  int looks = 0;
  uint32_t from_host = 0;
  int linux_of(int dsig) const { return to_host(dsig); }
  bool ignored(int dsig) const { return (ignored_set & bit(dsig)) != 0; }
  bool interrupted() {
    ++looks;
    return stop.load();
  }
  void dequeued(int dsig) { from_host |= bit(dsig); }
};

// Every signal to_host names, as guest_sigwait blocks them before the wait looks.
static sigset_t all_mapped() {
  sigset_t set;
  sigemptyset(&set);
  for (int dsig = 1; dsig <= 31; ++dsig)
    if (to_host(dsig) > 0) sigaddset(&set, to_host(dsig));
  return set;
}

// The wait as ikernel makes it: all blocked first, the wait, the thread's mask again.
static int wait_as_kernel(uint32_t set, uint32_t* thread_soft, uint32_t* process_soft, Env& env) {
  sigset_t all = all_mapped(), saved;
  pthread_sigmask(SIG_BLOCK, &all, &saved);
  const int dsig = sw::take(set, thread_soft, process_soft, env);
  pthread_sigmask(SIG_SETMASK, &saved, nullptr);
  return dsig;
}

static bool host_pending(int lsig) {
  sigset_t held;
  sigemptyset(&held);
  sigpending(&held);
  return sigismember(&held, lsig) == 1;
}

static long ms_since(const timespec& t0) {
  timespec t1;
  clock_gettime(CLOCK_MONOTONIC, &t1);
  return (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
}

static void sleep_ms(long ms) {
  timespec ts{ms / 1000, (ms % 1000) * 1000000};
  while (nanosleep(&ts, &ts) != 0) {}
}

// A sender: after `delay_ms`, `first` to the process (or to `thread` if `own`), and then,
// `gap_ms` later, `second` to the process if there is one.
struct Send {
  long delay_ms;
  int first;
  bool own;
  pthread_t thread;
  long gap_ms;
  int second;
  Env* stop;
};

static void* sender(void* arg) {
  auto* s = static_cast<Send*>(arg);
  sleep_ms(s->delay_ms);
  if (s->stop) s->stop->stop.store(true);
  if (s->own) pthread_kill(s->thread, s->first);
  else if (s->first) kill(getpid(), s->first);
  if (s->second) {
    sleep_ms(s->gap_ms);
    kill(getpid(), s->second);
  }
  return nullptr;
}

struct Waiter {
  uint32_t set;
  int got;
};

static void* waiter(void* arg) {
  auto* w = static_cast<Waiter*>(arg);
  Env env;
  uint32_t none = 0;
  w->got = wait_as_kernel(w->set, nullptr, &none, env);
  return nullptr;
}

int main() {
  alarm(30);  // a wait that never ends fails the test instead of hanging it
  setvbuf(stdout, nullptr, _IONBF, 0);

  // The set that is waited for.
  check(sw::waited(bit(kUsr1) | bit(9) | bit(17)) == bit(kUsr1), "SIGKILL and SIGSTOP are taken out of the set");
  check(sw::waited(bit(9) | bit(17)) == 0, "a set of SIGKILL and SIGSTOP alone is empty");
  check(sw::waited(0) == 0, "an empty set is empty");
  check(sw::waited(~0u) == (~0u & ~(bit(9) | bit(17))), "a full set keeps the rest");

  // Signals the process ignores are never taken.
  check(sw::ignores(kUsr1, 1, false), "SIG_IGN: ignored");
  check(!sw::ignores(kUsr1, 0, false), "default of a signal that ends the process: not ignored");
  check(!sw::ignores(kUsr1, 0x1000, false), "caught: not ignored");
  check(sw::ignores(kHup, 0, true), "no action set and the host ignores: ignored since before the program");
  check(!sw::ignores(kHup, 0x1000, true), "caught: what the host does says nothing");
  bool discarded = true;
  for (int dsig : {16, 20, 23, 28, 29})
    discarded = discarded && sw::ignores(dsig, 0, false) && !sw::ignores(dsig, 0x1000, false);
  check(discarded, "SIGURG, SIGCHLD, SIGIO, SIGWINCH, SIGINFO: ignored by default, not when caught");
  check(!sw::ignores(19, 0, false) && !sw::ignores(19, 1, false) && !sw::ignores(19, 0, true),
        "SIGCONT is never forgotten");

  // Which pending signal, by Darwin's numbers.
  sigset_t none;
  sigemptyset(&none);
  sw::Found f = sw::lowest(~0u, 0, 0, none, to_host);
  check(f.dsig == 0 && f.from == From::kNone, "nothing pending: nothing found");
  f = sw::lowest(bit(kUsr1) | bit(kUsr2), bit(kUsr2), 0, none, to_host);
  check(f.dsig == kUsr2 && f.from == From::kThread, "a soft bit of the thread");
  f = sw::lowest(bit(kUsr1) | bit(kUsr2), 0, bit(kUsr1), none, to_host);
  check(f.dsig == kUsr1 && f.from == From::kProcess, "a soft bit of the process");
  f = sw::lowest(bit(kUsr1), bit(kUsr2), bit(kHup), none, to_host);
  check(f.dsig == 0, "pending signals outside the set are not found");
  sigset_t host;
  sigemptyset(&host);
  sigaddset(&host, SIGUSR1);
  sigaddset(&host, SIGTERM);
  f = sw::lowest(bit(kUsr1) | bit(kTerm), 0, 0, host, to_host);
  check(f.dsig == kTerm && f.from == From::kHost, "host: Darwin's lowest, though the host numbers SIGUSR1 lower");
  f = sw::lowest(bit(kUsr1), 0, 0, host, to_host);
  check(f.dsig == kUsr1 && f.from == From::kHost, "host: the one of the set");
  f = sw::lowest(bit(kUsr1) | bit(kTerm), bit(kUsr1), 0, host, to_host);
  check(f.dsig == kTerm && f.from == From::kHost, "a lower one with the host goes before a higher soft one");
  f = sw::lowest(bit(kUsr1) | bit(kTerm), bit(kTerm), bit(kTerm), host, to_host);
  check(f.dsig == kTerm && f.from == From::kThread, "pending in three places: the thread's soft bit first");
  f = sw::lowest(bit(kUsr1) | bit(kTerm), 0, bit(kTerm), host, to_host);
  check(f.dsig == kTerm && f.from == From::kProcess, "pending in two places: the soft bit first");
  sigaddset(&host, SIGSEGV);
  f = sw::lowest(bit(kSegv), 0, 0, host, to_host);
  check(f.dsig == 0, "a signal with no host number is not looked for with the host");
  f = sw::lowest(bit(kSegv), bit(kSegv), 0, host, to_host);
  check(f.dsig == kSegv && f.from == From::kThread, "but its soft bit is found");

  // The wait, with real signals. The "guest" signals have a handler that must never run
  // and are blocked in every thread from here on, as a guest blocks what it waits for.
  struct sigaction sa{};
  sa.sa_handler = on_guest_signal;
  for (int lsig : {SIGHUP, SIGTERM, SIGUSR1, SIGUSR2}) sigaction(lsig, &sa, nullptr);
  sa.sa_handler = on_own_signal;  // no SA_RESTART, and sigtimedwait is not restarted anyway
  sigaction(kOwn, &sa, nullptr);
  sigset_t guest = all_mapped();
  pthread_sigmask(SIG_BLOCK, &guest, nullptr);
  uint32_t thread_soft = 0, process_soft = 0;

  {
    Env env;
    kill(getpid(), SIGUSR1);
    check(host_pending(SIGUSR1), "sent while blocked: pending with the host");
    int got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    check(got == kUsr1, "already pending: taken at once");
    check(!host_pending(SIGUSR1), "and no longer pending");
    check(env.from_host == bit(kUsr1), "the environment is told it came from the host");
    check(g_handled.load() == 0, "its handler did not run");
  }
  {
    Env env;
    kill(getpid(), SIGUSR1);  // the host's lower number
    kill(getpid(), SIGTERM);
    int first = wait_as_kernel(bit(kUsr1) | bit(kTerm), &thread_soft, &process_soft, env);
    check(first == kTerm && host_pending(SIGUSR1), "two pending: Darwin's lower number first, the other stays");
    int second = wait_as_kernel(bit(kUsr1) | bit(kTerm), &thread_soft, &process_soft, env);
    check(second == kUsr1 && !host_pending(SIGUSR1) && !host_pending(SIGTERM), "then the other");
  }
  {
    Env env;
    kill(getpid(), SIGHUP);  // lower, and outside the set
    kill(getpid(), SIGUSR2);
    int got = wait_as_kernel(bit(kUsr2), &thread_soft, &process_soft, env);
    check(got == kUsr2, "a pending signal outside the set is passed over");
    check(host_pending(SIGHUP), "and is still pending");
    got = wait_as_kernel(bit(kHup), &thread_soft, &process_soft, env);
    check(got == kHup && !host_pending(SIGHUP), "until a wait asks for it");
  }
  {
    Env env;
    thread_soft = bit(kUsr2) | bit(kSegv);
    process_soft = bit(kUsr1);
    int got = wait_as_kernel(bit(kUsr1) | bit(kUsr2), &thread_soft, &process_soft, env);
    check(got == kUsr1 && process_soft == 0 && thread_soft == (bit(kUsr2) | bit(kSegv)),
          "soft bits: the lowest is taken and cleared, the rest stay");
    got = wait_as_kernel(bit(kUsr1) | bit(kUsr2), &thread_soft, &process_soft, env);
    check(got == kUsr2 && thread_soft == bit(kSegv), "then the thread's");
    got = wait_as_kernel(bit(kSegv), &thread_soft, &process_soft, env);
    check(got == kSegv && thread_soft == 0, "a soft bit of a signal with no host number is taken too");
    check(env.from_host == 0, "none of these came from the host");
    thread_soft = bit(kUsr1);
    kill(getpid(), SIGUSR1);
    got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    check(got == kUsr1 && thread_soft == 0 && host_pending(SIGUSR1), "soft and host: the soft bit first, the host keeps its own");
    got = wait_as_kernel(bit(kUsr1), nullptr, &process_soft, env);
    check(got == kUsr1 && !host_pending(SIGUSR1), "a thread with no block of its own still takes the host's");
  }
  {
    // Sleeps until the signal comes.
    Env env;
    Send s{100, SIGUSR1, false, pthread_self(), 0, 0, nullptr};
    pthread_t t;
    timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_create(&t, nullptr, sender, &s);
    int got = wait_as_kernel(bit(kUsr1) | bit(kTerm), &thread_soft, &process_soft, env);
    long ms = ms_since(t0);
    pthread_join(t, nullptr);
    check(got == kUsr1, "nothing pending: the signal that comes is taken");
    check(ms >= 90, "and the wait slept until it came");
    check(!host_pending(SIGUSR1) && g_handled.load() == 0, "taken off the host, no handler");
  }
  {
    // The thread has the signal open and a handler for it; the wait takes it all the same.
    Env env;
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    pthread_sigmask(SIG_UNBLOCK, &usr1, nullptr);
    Send s{100, SIGUSR1, true, pthread_self(), 0, 0, nullptr};
    pthread_t t;
    pthread_create(&t, nullptr, sender, &s);
    int got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    pthread_join(t, nullptr);
    check(got == kUsr1 && g_handled.load() == 0, "a signal the thread has open, with a handler: taken, the handler does not run");
    pthread_sigmask(SIG_BLOCK, &usr1, nullptr);
  }
  {
    // A signal outside the set that the thread has open waits for the end of the wait.
    Env env;
    sigset_t usr2;
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    pthread_sigmask(SIG_UNBLOCK, &usr2, nullptr);
    Send s{50, SIGUSR2, true, pthread_self(), 100, SIGUSR1, nullptr};
    pthread_t t;
    timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_create(&t, nullptr, sender, &s);
    sigset_t all = all_mapped(), saved;
    pthread_sigmask(SIG_BLOCK, &all, &saved);
    int got = sw::take(bit(kUsr1), &thread_soft, &process_soft, env);
    long ms = ms_since(t0);
    int during = g_handled.load();
    pthread_sigmask(SIG_SETMASK, &saved, nullptr);
    pthread_join(t, nullptr);
    check(got == kUsr1 && ms >= 140, "an open signal outside the set does not end the wait");
    check(during == 0 && g_handled.load() == 1, "it is delivered once the wait is over");
    g_handled.store(0);
    pthread_sigmask(SIG_BLOCK, &usr2, nullptr);
  }
  {
    // A signal the process ignores is forgotten, and the wait goes on.
    Env env;
    env.ignored_set = bit(kUsr2);
    kill(getpid(), SIGUSR2);
    Send s{100, SIGUSR2, false, pthread_self(), 100, SIGUSR1, nullptr};
    pthread_t t;
    timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_create(&t, nullptr, sender, &s);
    int got = wait_as_kernel(bit(kUsr1) | bit(kUsr2), &thread_soft, &process_soft, env);
    long ms = ms_since(t0);
    pthread_join(t, nullptr);
    check(got == kUsr1 && ms >= 190, "ignored signals, pending or coming, are not taken");
    check(!host_pending(SIGUSR2), "they are forgotten");
    check(env.from_host == (bit(kUsr1) | bit(kUsr2)), "the environment is told of each one taken from the host");
    env.ignored_set = bit(kHup);
    thread_soft = bit(kHup);
    kill(getpid(), SIGUSR1);
    got = wait_as_kernel(bit(kUsr1) | bit(kHup), &thread_soft, &process_soft, env);
    check(got == kUsr1 && thread_soft == 0, "an ignored soft bit is forgotten too");
  }
  {
    // One of ikernel's own signals makes the wait look again, no more.
    Env env;
    Send s{50, kOwn, true, pthread_self(), 100, SIGUSR1, nullptr};
    pthread_t t;
    timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_create(&t, nullptr, sender, &s);
    int got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    long ms = ms_since(t0);
    pthread_join(t, nullptr);
    check(got == kUsr1 && ms >= 140, "a signal of ikernel's own does not end the wait");
    check(g_own.load() == 1 && env.looks >= 2, "its handler ran and the wait looked again");
  }
  {
    // Unless the thread is to leave.
    Env env;
    Send s{100, kOwn, true, pthread_self(), 0, 0, &env};
    pthread_t t;
    timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_create(&t, nullptr, sender, &s);
    int got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    long ms = ms_since(t0);
    pthread_join(t, nullptr);
    check(got == 0 && ms >= 90, "interrupted: no signal, once the thread is told to leave");
    env.stop.store(true);
    kill(getpid(), SIGUSR1);
    got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    check(got == 0 && host_pending(SIGUSR1), "told to leave before it looks: nothing is taken");
    env.stop.store(false);
    got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    check(got == kUsr1, "the signal is still there for the next wait");
  }
  {
    // A set the host knows no signal of only sleeps, until the thread is to leave.
    Env env;
    Send s{100, kOwn, true, pthread_self(), 0, 0, &env};
    pthread_t t;
    timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pthread_create(&t, nullptr, sender, &s);
    kill(getpid(), SIGUSR1);  // pending, and not asked for
    int got = wait_as_kernel(bit(kSegv), &thread_soft, &process_soft, env);
    long ms = ms_since(t0);
    pthread_join(t, nullptr);
    check(got == 0 && ms >= 90 && host_pending(SIGUSR1), "a set with no host signal sleeps until interrupted");
    env.stop.store(false);
    got = wait_as_kernel(bit(kUsr1), &thread_soft, &process_soft, env);
    check(got == kUsr1, "(the pending one is taken by a wait for it)");
  }
  {
    // Two threads wait for the same set; two signals of the process's come: each is taken
    // once, one by each thread.
    Waiter a{bit(kUsr1) | bit(kUsr2), 0}, b{bit(kUsr1) | bit(kUsr2), 0};
    pthread_t ta, tb;
    pthread_create(&ta, nullptr, waiter, &a);
    pthread_create(&tb, nullptr, waiter, &b);
    sleep_ms(100);
    kill(getpid(), SIGUSR1);
    sleep_ms(50);
    kill(getpid(), SIGUSR2);
    pthread_join(ta, nullptr);
    pthread_join(tb, nullptr);
    check((a.got == kUsr1 && b.got == kUsr2) || (a.got == kUsr2 && b.got == kUsr1),
          "two waiting threads, two signals: one each");
    check(!host_pending(SIGUSR1) && !host_pending(SIGUSR2), "and none is left");
  }
  check(g_handled.load() == 0, "no handler of a waited signal ran in the whole test");

  if (failures) {
    fprintf(stderr, "%d FAILED\n", failures);
    return 1;
  }
  printf("PASS\n");
  return 0;
}
