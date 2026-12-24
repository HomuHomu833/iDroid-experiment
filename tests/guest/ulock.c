// SPDX-License-Identifier: GPL-3.0-or-later

// The ulock calls on memory two processes share, and the order of their wakes, as XNU
// bsd/kern/sys_ulock.c has them: a wait answers how many still wait, a wake can name one of this
// process's threads, and a queue has one opcode. (threadsig.c has the argument checks.)
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern int __ulock_wait(uint32_t operation, void* addr, uint64_t value, uint32_t timeout_us);
extern int __ulock_wake(uint32_t operation, void* addr, uint64_t wake_value);
extern unsigned pthread_mach_thread_np(pthread_t);
// bsd/sys/ulock.h
enum { kPrivate = 1, kUnfair = 2, kShared = 3, kShared64 = 6, kWakeAll = 0x100, kWakeThread = 0x200,
       kAdaptiveSpin = 0x40000 };

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int fails(int err, int r) { return r == -1 && errno == err; }

struct page { _Atomic uint32_t word, other; _Atomic uint64_t wide; atomic_int left[4], done; };
static struct page* p;

struct waiter { pthread_t t; int op, result, order; atomic_int ready, back; };
static atomic_int woken;
static void* wait_on(void* arg) {
  struct waiter* w = arg;
  atomic_store(&w->ready, 1);
  w->result = __ulock_wait(w->op, (void*)&p->word, 0, 5000000);
  w->order = atomic_fetch_add(&woken, 1);
  atomic_store(&w->back, 1);
  return NULL;
}
static void start(struct waiter* w, int op) {
  *w = (struct waiter){.op = op};
  pthread_create(&w->t, NULL, wait_on, w);
  while (!atomic_load(&w->ready)) usleep(1000);
  usleep(30000);  // let it reach its wait
}
static int back_soon(struct waiter* w) {
  for (int i = 0; i < 200 && !atomic_load(&w->back); ++i) usleep(5000);
  return atomic_load(&w->back);
}

static pid_t child_waits(int slot) {
  pid_t pid = fork();
  if (pid) return pid;
  int r = __ulock_wait(kShared, (void*)&p->word, 0, 5000000);
  atomic_store(&p->left[slot], r);
  atomic_fetch_add(&p->done, 1);
  _exit(0);
}

static void across_processes(void) {
  pid_t kids[2] = {child_waits(0), child_waits(1)};
  usleep(150000);
  check("a changed value says how many wait, in any process", __ulock_wait(kShared, (void*)&p->word, 7, 0) == 2);
  check("a wait that times out does too", fails(ETIMEDOUT, __ulock_wait(kShared, (void*)&p->word, 0, 1000)));
  check("one wake", __ulock_wake(kShared, (void*)&p->word, 0) == 0);
  for (int i = 0; i < 200 && atomic_load(&p->done) < 1; ++i) usleep(5000);
  usleep(50000);
  check("wakes one process", atomic_load(&p->done) == 1);
  check("which hears of the one that waits still", atomic_load(&p->left[0]) + atomic_load(&p->left[1]) == 1);
  check("wake them all", __ulock_wake(kShared | kWakeAll, (void*)&p->word, 0) == 0);
  for (int i = 0; i < 2; ++i) waitpid(kids[i], NULL, 0);
  check("and nobody is left", atomic_load(&p->done) == 2 && fails(ENOENT, __ulock_wake(kShared, (void*)&p->word, 0)));
}

static void by_name(void) {
  struct waiter a, b;
  start(&a, kShared);
  start(&b, kShared);
  check("a shared queue has one opcode (wait)", fails(EDOM, __ulock_wait(kShared64, (void*)&p->word, 0, 1000)));
  check("a shared queue has one opcode (wake)", fails(EDOM, __ulock_wake(kShared64, (void*)&p->word, 0)));
  check("a private queue at the address is another", fails(ENOENT, __ulock_wake(kPrivate, (void*)&p->word, 0)));
  check("a named thread of a shared queue",
        __ulock_wake(kShared | kWakeThread, (void*)&p->word, pthread_mach_thread_np(b.t)) == 0);
  check("wakes", back_soon(&b));
  usleep(50000);
  check("and the other does not", !atomic_load(&a.back));
  check("a thread that waits elsewhere is EALREADY",
        fails(EALREADY, __ulock_wake(kShared | kWakeThread, (void*)&p->word, pthread_mach_thread_np(b.t))) ||
            errno == ESRCH);
  __ulock_wake(kShared | kWakeAll, (void*)&p->word, 0);
  pthread_join(a.t, NULL);
  pthread_join(b.t, NULL);
  check("a wake between two words is ENOENT", fails(ENOENT, __ulock_wake(kShared, (char*)&p->word + 1, 0)));
}

static void in_order(void) {
  struct waiter w[4];
  for (int op = kPrivate; op <= kShared; op += kShared - kPrivate) {
    atomic_store(&woken, 0);
    // The first slot is freed and taken again, so that the order is not the slots'.
    struct waiter gone;
    start(&gone, op);
    for (int i = 0; i < 2; ++i) start(&w[i], op);
    __ulock_wake(op, (void*)&p->word, 0);
    int first = back_soon(&gone);
    for (int i = 2; i < 4; ++i) start(&w[i], op);
    int ok = first;
    for (int i = 0; i < 4; ++i) {
      __ulock_wake(op, (void*)&p->word, 0);
      ok &= back_soon(&w[i]) && w[i].order == i + 1 && w[i].result == 3 - i;
    }
    check(op == kPrivate ? "private waiters wake as they came" : "shared waiters wake as they came", ok);
    pthread_join(gone.t, NULL);
    for (int i = 0; i < 4; ++i) pthread_join(w[i].t, NULL);
  }
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  p = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  if (p == MAP_FAILED) return 1;
  across_processes();
  by_name();
  in_order();
  check("a spinning wait for a lock that moved on is 0", __ulock_wait(kUnfair | kAdaptiveSpin, (void*)&p->word, 9, 0) == 0);
  check("a debug kernel's commands are EINVAL", fails(EINVAL, __ulock_wake(254, (void*)&p->word, 0)) &&
                                                   fails(EINVAL, __ulock_wake(255, (void*)&p->word, 0)));
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
