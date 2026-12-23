// SPDX-License-Identifier: GPL-3.0-or-later

// Another thread's registers, read and changed while it takes signals and returns from them: a
// thread sent elsewhere goes there with every register it was given, never back to where the
// signal had come. A second suspender finds the thread stopped as well, and a handler's floating
// point control does not outlive it. Behavior: XNU osfmk/kern/thread_act.c
// (thread_set_state_internal), sched_prim.c (thread_stop), bsd/dev/arm/unix_signal.c (sigreturn).
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

#define STATE64 6         // ARM_THREAD_STATE64: x0..x28, fp, lr, sp, pc, cpsr and flags
#define STATE64_COUNT 68
enum { SP = 31, PC = 32 };

static _Alignas(16) char g_stack[256 * 1024];
uint64_t g_seen[32] __asm("_g_seen");  // what the thread arrived with
static _Atomic uint64_t g_landed;

static void on_signal(int s) { (void)s; }

// Signals to itself without end, each one a frame made and a sigreturn.
__attribute__((noreturn, used)) void go_on(void) __asm("_go_on");
void go_on(void) {
  atomic_store(&g_landed, g_seen[0]);
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  pthread_sigmask(SIG_UNBLOCK, &set, NULL);  // it may have left a handler
  for (;;) pthread_kill(pthread_self(), SIGUSR1);
}

__attribute__((naked, used)) static void landing(void) {
  __asm volatile(
      "adrp x16, _g_seen@PAGE\n add x16, x16, _g_seen@PAGEOFF\n"
      "stp x0, x1, [x16]\n stp x2, x3, [x16, #16]\n stp x4, x5, [x16, #32]\n stp x6, x7, [x16, #48]\n"
      "stp x8, x9, [x16, #64]\n stp x19, x20, [x16, #80]\n stp x21, x22, [x16, #96]\n"
      "stp x23, x24, [x16, #112]\n stp x25, x26, [x16, #128]\n stp x27, x28, [x16, #144]\n"
      "mov x17, sp\n str x17, [x16, #160]\n"
      "mov x29, #0\n mov x30, #0\n b _go_on");
}
static const int kept[20] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28};

static void* start(void* arg) {
  (void)arg;
  go_on();
}

static uint64_t now_us(void) {
  struct timeval t;
  gettimeofday(&t, NULL);
  return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_usec;
}

static mach_port_t target;
static atomic_int others_stop, others_bad;
static int on_its_stack(const uint64_t* st, uint64_t lo, uint64_t hi) { return st[SP] >= lo && st[SP] <= hi; }

static int look(uint64_t* st) {
  mach_msg_type_number_t n = STATE64_COUNT;
  if (thread_suspend(target)) return 1;
  const int kr = thread_get_state(target, STATE64, (thread_state_t)st, &n);
  return thread_resume(target) || kr;
}

static void* other(void* arg) {
  uint64_t st[34];
  while (!atomic_load(&others_stop))
    if (look(st) || !on_its_stack(st, (uint64_t)g_stack, (uint64_t)(g_stack + sizeof g_stack))) atomic_fetch_add(&others_bad, 1);
  return arg;
}

static uint64_t control(void) {
  uint64_t v;
  __asm volatile("mrs %0, fpcr" : "=r"(v));
  return v;
}
static uint64_t flags(void) {
  uint64_t v;
  __asm volatile("mrs %0, fpsr" : "=r"(v));
  return v;
}
static void on_float(int s) {
  (void)s;
  __asm volatile("msr fpcr, %0\n msr fpsr, %1" : : "r"(3ull << 22), "r"(0x1full));  // round to zero; every flag
}

int main(void) {
  struct sigaction act;
  memset(&act, 0, sizeof act);
  act.sa_handler = on_signal;
  sigaction(SIGUSR1, &act, NULL);
  act.sa_handler = on_float;
  sigaction(SIGUSR2, &act, NULL);

  __asm volatile("msr fpsr, xzr");
  const uint64_t before = control();
  pthread_kill(pthread_self(), SIGUSR2);
  const uint64_t after = control(), raised = flags();
  __asm volatile("msr fpcr, %0" : : "r"(before));
  check("a handler's rounding mode and flags end with it", after == before && raised == 0);

  pthread_t t;
  if (pthread_create(&t, NULL, start, NULL)) return 1;
  target = pthread_mach_thread_np(t);
  usleep(20000);

  int rounds = 0, failed = 0, lost = 0, changed = 0;
  const uint64_t end = now_us() + 8000000;
  for (uint64_t i = 1; i <= 3000 && lost < 5 && now_us() < end; ++i, ++rounds) {
    uint64_t st[34];
    mach_msg_type_number_t n = STATE64_COUNT;
    if (thread_suspend(target)) { ++failed; continue; }
    int kr = thread_get_state(target, STATE64, (thread_state_t)st, &n);
    for (int k = 0; k < 20; ++k) st[kept[k]] = i + (uint64_t)k * 0x100000000ull;
    st[SP] = (uint64_t)(g_stack + sizeof g_stack);
    st[PC] = (uint64_t)__builtin_ptrauth_strip((void*)landing, 0);
    if (!kr) kr = thread_set_state(target, STATE64, (thread_state_t)st, STATE64_COUNT);
    failed += kr != 0;
    thread_resume(target);
    const uint64_t until = now_us() + 500000;
    while (atomic_load(&g_landed) != i && now_us() < until) usleep(20);
    if (atomic_load(&g_landed) != i) { ++lost; continue; }
    int same = g_seen[20] == st[SP];
    for (int k = 0; k < 20; ++k) same &= g_seen[k] == st[kept[k]];
    changed += !same;
  }
  printf("  %d rounds: %d failed, %d lost, %d changed\n", rounds, failed, lost, changed);
  check("a thread sent elsewhere gets there", failed == 0 && lost == 0 && rounds >= 200);
  check("  with every register as given", changed == 0);

  pthread_t others[2];
  for (int k = 0; k < 2; ++k) pthread_create(&others[k], NULL, other, NULL);
  int wrong = 0;
  const uint64_t enough = now_us() + 1500000;
  for (uint64_t st[34]; now_us() < enough;)
    wrong += look(st) || !on_its_stack(st, (uint64_t)g_stack, (uint64_t)(g_stack + sizeof g_stack));
  atomic_store(&others_stop, 1);
  for (int k = 0; k < 2; ++k) pthread_join(others[k], NULL);
  printf("  %d and %d looks went wrong\n", wrong, atomic_load(&others_bad));
  check("three threads suspend it and look at once", wrong == 0 && atomic_load(&others_bad) == 0);

  puts(bad ? "FAILED" : "done");
  fflush(stdout);
  _exit(bad != 0);
}
