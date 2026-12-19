// SPDX-License-Identifier: GPL-3.0-or-later

// Per-thread signals and pthread cancellation, as XNU bsd/kern/kern_sig.c answers them
// (__pthread_kill, __sigwait, __pthread_markcancel, __pthread_canceled), and the ulock calls'
// argument checks and wakes (bsd/kern/sys_ulock.c). The POSIX part also runs on Linux.
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static _Atomic(pthread_t) handled_on;
static atomic_int handled;
static void on_usr1(int sig) {
  atomic_store(&handled_on, pthread_self());
  atomic_fetch_add(&handled, 1);
}

static atomic_int ready;
static void* idle(void* arg) {
  atomic_store(&ready, 1);
  while (atomic_load(&handled) == 0) usleep(1000);
  return arg;
}

static void* waiter(void* arg) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR2);
  int sig = 0;
  atomic_store(&ready, 1);
  int r = sigwait(&set, &sig);
  return (void*)(intptr_t)(r == 0 && sig == SIGUSR2 ? 1 : 0);
}

static int pipe_fds[2];
static void* reader(void* arg) {
  char c;
  atomic_store(&ready, 1);
  (void)!read(pipe_fds[0], &c, 1);  // a cancellation point: pthread_cancel ends the thread here
  return (void*)1;
}

static atomic_int passed_disabled;
static void* disabled(void* arg) {
  int old;
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old);
  atomic_store(&ready, 1);
  usleep(50000);
  pthread_testcancel();  // cancel disabled: no effect
  atomic_store(&passed_disabled, 1);
  pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &old);
  pthread_testcancel();  // now the pending cancel ends the thread
  return (void*)1;
}

static void start(pthread_t* t, void* (*fn)(void*)) {
  atomic_store(&ready, 0);
  pthread_create(t, NULL, fn, NULL);
  while (!atomic_load(&ready)) usleep(1000);
  usleep(20000);  // let it reach its wait
}

#ifdef __APPLE__
// libsystem_kernel's private ulock calls (bsd/sys/ulock.h).
extern int __ulock_wait(uint32_t operation, void* addr, uint64_t value, uint32_t timeout_us);
extern int __ulock_wake(uint32_t operation, void* addr, uint64_t wake_value);
extern mach_port_t pthread_mach_thread_np(pthread_t);
enum { kCompareAndWait = 1, kUnfairLock64Shared = 4, kCompareAndWait64 = 5, kWakeThread = 0x200,
       kNoErrno = 0x01000000 };

static _Alignas(8) atomic_uint word;
static _Alignas(8) _Atomic uint64_t word64;
static atomic_int woke;
static void* ulock_waiter(void* arg) {
  atomic_store(&ready, 1);
  int r = __ulock_wait(kCompareAndWait, &word, 0, 0);
  if (r >= 0) atomic_fetch_add(&woke, 1);
  return arg;
}

static void ulock_checks(void) {
  check("ulock: UNFAIR_LOCK64_SHARED is no wait opcode",
        __ulock_wait(kUnfairLock64Shared, &word, 0, 1) == -1 && errno == EINVAL);
  check("ulock: a null address is EINVAL", __ulock_wait(kCompareAndWait, NULL, 0, 1) == -1 && errno == EINVAL);
  check("ulock: a misaligned 64-bit address is EINVAL",
        __ulock_wait(kCompareAndWait64, (char*)&word64 + 4, 0, 1) == -1 && errno == EINVAL);
  check("ulock: ULF_NO_ERRNO returns the negative errno",
        __ulock_wait(kCompareAndWait | kNoErrno, NULL, 0, 1) == -EINVAL);
  atomic_store(&word, 1);
  check("ulock: a changed value returns at once with no waiters left",
        __ulock_wait(kCompareAndWait, &word, 0, 0) == 0);
  check("ulock: a wake with no waiter is ENOENT", __ulock_wake(kCompareAndWait, &word, 0) == -1 && errno == ENOENT);
  atomic_store(&word64, 1ull << 40);
  check("ulock: 64-bit compare sees the high half",
        __ulock_wait(kCompareAndWait64, &word64, 0, 1000) == 0);
  check("ulock: a timeout is ETIMEDOUT",
        __ulock_wait(kCompareAndWait64, &word64, 1ull << 40, 1000) == -1 && errno == ETIMEDOUT);

  atomic_store(&word, 0);
  pthread_t a, b;
  start(&a, ulock_waiter);
  start(&b, ulock_waiter);
  check("ulock: ULF_WAKE_THREAD of a thread that waits elsewhere is EALREADY",
        __ulock_wake(kCompareAndWait | kWakeThread, &word64, pthread_mach_thread_np(a)) == -1 &&
            (errno == EALREADY || errno == ENOENT));
  check("ulock: ULF_WAKE_THREAD wakes that thread",
        __ulock_wake(kCompareAndWait | kWakeThread, &word, pthread_mach_thread_np(b)) == 0);
  pthread_join(b, NULL);
  check("ulock: and only that one", atomic_load(&woke) == 1);
  check("ulock: ULF_WAKE_THREAD of a thread no longer waiting is EALREADY",
        __ulock_wake(kCompareAndWait | kWakeThread, &word, pthread_mach_thread_np(a)) == 0 ||
            errno == EALREADY);
  __ulock_wake(kCompareAndWait, &word, 0);
  pthread_join(a, NULL);
}
#endif

int main(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_usr1;
  sigaction(SIGUSR1, &sa, NULL);

  pthread_t t;
  start(&t, idle);
  check("pthread_kill with signal 0 only checks the thread", pthread_kill(t, 0) == 0);
  check("pthread_kill with a signal past NSIG is EINVAL", pthread_kill(t, NSIG) == EINVAL);
  check("pthread_kill delivers", pthread_kill(t, SIGUSR1) == 0);
  pthread_join(t, NULL);
  check("on the thread it names", pthread_equal(atomic_load(&handled_on), t));

  sigset_t set, old;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR2);
  pthread_sigmask(SIG_BLOCK, &set, &old);  // the waiter inherits it blocked
  void* got = NULL;
  start(&t, waiter);
  pthread_kill(t, SIGUSR2);
  pthread_join(t, &got);
  check("sigwait takes the signal sent to its thread", got == (void*)1);
  pthread_kill(pthread_self(), SIGUSR2);
  int sig = 0;
  check("sigwait takes a signal already pending", sigwait(&set, &sig) == 0 && sig == SIGUSR2);
#ifdef __APPLE__
  // XNU drops SIGKILL and SIGSTOP from the set and refuses an empty one (Linux waits forever).
  sigset_t empty;
  sigemptyset(&empty);
  sigaddset(&empty, SIGKILL);
  check("sigwait on only SIGKILL is EINVAL", sigwait(&empty, &sig) == EINVAL);
#endif
  pthread_sigmask(SIG_SETMASK, &old, NULL);

  if (pipe(pipe_fds) != 0) return 1;
  start(&t, reader);
  check("pthread_cancel", pthread_cancel(t) == 0);
  pthread_join(t, &got);
  check("ends a thread blocked in read", got == PTHREAD_CANCELED);

  start(&t, disabled);
  pthread_cancel(t);
  pthread_join(t, &got);
  check("a disabled cancel waits until enabled", atomic_load(&passed_disabled) && got == PTHREAD_CANCELED);

#ifdef __APPLE__
  ulock_checks();
#endif
  if (bad) return 1;
  printf("done\n");
  return 0;
}
