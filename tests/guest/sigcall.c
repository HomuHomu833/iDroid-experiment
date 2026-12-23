// SPDX-License-Identifier: GPL-3.0-or-later
// A signal that comes just as a system call is made: the handler makes calls of its own, and the
// call interrupted is then still the one it was, with its own arguments. XNU restores every
// register (bsd/dev/arm/unix_signal.c, sigreturn). Homebrew's Ruby lost a read(2) to its
// handler's write(2).
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static int g_null;
static _Atomic int g_signals, g_stop;
static void on_signal(int s) {
  int e = errno;
  write(g_null, "x", 1);
  atomic_fetch_add(&g_signals, 1);
  errno = e;
  (void)s;
}

static void* sender(void* target) {
  for (uint32_t sent = 1; !atomic_load(&g_stop); ++sent) {
    pthread_kill((pthread_t)target, SIGUSR1);
    // Some 10 to 40 us apart and off the beat of the calls, so that they land all over them.
    for (volatile uint32_t i = 10000 + sent * 7919 % 30000; i > 0; --i) {}
  }
  return NULL;
}

static uint64_t now_us(void) {
  struct timeval t;
  gettimeofday(&t, NULL);
  return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_usec;
}

int main(void) {
  g_null = open("/dev/null", O_WRONLY);
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_signal;
  sa.sa_flags = SA_RESTART;
  sigaction(SIGUSR1, &sa, NULL);
  pthread_t t;
  pthread_create(&t, NULL, sender, (void*)pthread_self());

  // The shortest call there is: most of the time goes to making it.
  const pid_t parent = getppid();
  int calls = 0, wrong = 0, last = 0;
  for (const uint64_t until = now_us() + 4000000; now_us() < until;)
    for (int i = 0; i < 200; ++i, ++calls) {
      const pid_t is = getppid();
      if (is != parent) { ++wrong; last = is; }
    }
  atomic_store(&g_stop, 1);
  pthread_join(t, NULL);
  printf("  %d calls, %d signals, %d calls went wrong (the last said %d)\n", calls, atomic_load(&g_signals), wrong, last);
  int ok = wrong == 0 && atomic_load(&g_signals) > 1000;
  printf("an interrupted call is the call it was %s\n", ok ? "ok" : "FAIL");
  puts(ok ? "done" : "FAILED");
  return !ok;
}
