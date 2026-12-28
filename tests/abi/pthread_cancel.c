// SPDX-License-Identifier: GPL-3.0-or-later

// POSIX thread cancellation: __pthread_markcancel (332), __pthread_canceled (333),
// cancelable vs _nocancel BSD syscall entry checks, fork flag reset, and real
// pthread_cancel / pthread_testcancel / pthread_setcancelstate / pthread_cleanup_push /
// pthread_join behavior on sleeping and blocked threads.

#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "abi.h"

#ifndef SYS_ulock_wait2
#define SYS_ulock_wait2 544
#endif

extern int __pthread_markcancel(int thread_port);
extern int __pthread_canceled(int action);
extern int __disable_threadsignal(int value);

struct RawRes {
  int64_t x0;
  int carry;
};

// Raw arm64 Darwin BSD syscall returning x0 and carry separately so tests can distinguish
// errno-in-carry (carry=1, x0=+errno) from ULF_NO_ERRNO (carry=0, x0=-errno).
static struct RawRes raw_bsd_full(int num, uint64_t a0, uint64_t a1, uint64_t a2,
                                  uint64_t a3, uint64_t a4, uint64_t a5) {
  register uint64_t x0 __asm__("x0") = a0;
  register uint64_t x1 __asm__("x1") = a1;
  register uint64_t x2 __asm__("x2") = a2;
  register uint64_t x3 __asm__("x3") = a3;
  register uint64_t x4 __asm__("x4") = a4;
  register uint64_t x5 __asm__("x5") = a5;
  register uint64_t x16 __asm__("x16") = (uint64_t)num;
  uint64_t carry = 0;
  __asm__ volatile(
      "svc #0x80\n"
      "cset %[c], cs\n"
      : "+r"(x0), "+r"(x1), [c] "=r"(carry)
      : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16)
      : "memory", "cc");
  struct RawRes r = { (int64_t)x0, (int)carry };
  return r;
}

// Raw arm64 Darwin BSD syscall so libc's cancelable wrappers do not exit the thread
// when probing kernel-level __pthread_testcancel(1) vs _nocancel behavior directly.
static int64_t raw_bsd(int num, uint64_t a0, uint64_t a1, uint64_t a2,
                       uint64_t a3, uint64_t a4, uint64_t a5) {
  struct RawRes r = raw_bsd_full(num, a0, a1, a2, a3, a4, a5);
  return r.carry ? -r.x0 : r.x0;
}

static int call_markcancel(int port) {
  errno = 0;
  int r = __pthread_markcancel(port);
  return r == 0 ? 0 : -errno;
}

static int call_canceled(int action) {
  errno = 0;
  int r = __pthread_canceled(action);
  return r == 0 ? 0 : -errno;
}

// 1. Raw __pthread_canceled(action) state machine on a fresh thread.
static void* raw_state_worker(void* arg) {
  int* out = (int*)arg;
  int self = (int)mach_thread_self();
  out[0] = call_canceled(0);
  out[1] = call_canceled(3);
  out[2] = call_canceled(-1);
  out[3] = call_canceled(2);          // disable
  out[4] = call_markcancel(self);     // mark while disabled
  out[5] = call_canceled(0);          // still disabled -> EINVAL
  out[6] = call_canceled(1);          // enable
  out[7] = call_canceled(0);          // first check -> 0 (sets UT_CANCELED)
  out[8] = call_canceled(0);          // second check -> EINVAL
  out[9] = call_markcancel(self);     // re-mark after UT_CANCELED -> 0
  out[10] = call_canceled(0);         // stays EINVAL
  out[11] = call_canceled(2);         // disable after UT_CANCELED -> 0
  out[12] = call_canceled(1);         // enable after UT_CANCELED -> 0
  mach_port_deallocate(mach_task_self(), (mach_port_t)self);
  return NULL;
}

// 2. Default action values (3, -1) behave like action 0 when UT_CANCEL is pending.
struct DefaultActionRes {
  int action;
  int first;
  int second;
};

static void* default_action_worker(void* arg) {
  struct DefaultActionRes* res = (struct DefaultActionRes*)arg;
  int self = (int)mach_thread_self();
  (void)call_markcancel(self);
  res->first = call_canceled(res->action);
  res->second = call_canceled(0);
  mach_port_deallocate(mach_task_self(), (mach_port_t)self);
  return NULL;
}

// 2b. __disable_threadsignal, which pthread_exit calls before the cleanup handlers: a thread
// marked before or after it is not canceled any more, until canceled(1).
static void* disable_threadsignal_worker(void* arg) {
  int* out = (int*)arg;
  int self = (int)mach_thread_self();
  char b;
  out[0] = call_markcancel(self);
  errno = 0;
  out[1] = __disable_threadsignal(1) == 0 ? 0 : -errno;
  out[2] = (int)raw_bsd(SYS_read, (uint64_t)-1, (uint64_t)&b, 1, 0, 0, 0);  // EBADF, not EINTR
  out[3] = call_canceled(0);
  out[4] = call_markcancel(self);
  out[5] = call_canceled(0);
  out[6] = call_canceled(1);
  out[7] = call_canceled(0);
  mach_port_deallocate(mach_task_self(), (mach_port_t)self);
  return NULL;
}

// 3. Cancelable vs _nocancel raw syscalls on a marked thread.
static void* raw_syscall_worker(void* arg) {
  int64_t* out = (int64_t*)arg;
  int pfd[2];
  if (pipe(pfd) != 0) return NULL;
  (void)raw_bsd(SYS_write_nocancel, (uint64_t)pfd[1], (uint64_t)"abcd", 4, 0, 0, 0);

  uint32_t self = mach_thread_self();
  out[0] = raw_bsd(SYS___pthread_markcancel, self, 0, 0, 0, 0, 0);

  char buf[4];
  struct pollfd pf = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
  uint32_t uword = 1;

  // Cancelable syscalls return EINTR before acting; _nocancel variants proceed.
  out[1] = raw_bsd(SYS_read, (uint64_t)pfd[0], (uint64_t)buf, 1, 0, 0, 0);
  out[2] = raw_bsd(SYS_read_nocancel, (uint64_t)pfd[0], (uint64_t)buf, 1, 0, 0, 0);
  out[3] = raw_bsd(SYS_poll, (uint64_t)&pf, 1, 0, 0, 0, 0);
  out[4] = raw_bsd(SYS_poll_nocancel, (uint64_t)&pf, 1, 0, 0, 0, 0);
  // ULF_WAIT_CANCEL_POINT (0x00020000) makes ulock_wait check cancellation at entry.
  out[5] = raw_bsd(SYS_ulock_wait, 1u | 0x00020000u, (uint64_t)&uword, 999, 1000, 0, 0);
  out[6] = raw_bsd(SYS_ulock_wait, 1u, (uint64_t)&uword, 999, 1000, 0, 0);

  // Disabling cancellation lets cancelable syscalls proceed.
  out[7] = raw_bsd(SYS___pthread_canceled, 2, 0, 0, 0, 0, 0);
  out[8] = raw_bsd(SYS_read, (uint64_t)pfd[0], (uint64_t)buf, 1, 0, 0, 0);

  // Re-enabling makes cancelable syscalls return EINTR again until acknowledged.
  out[9] = raw_bsd(SYS___pthread_canceled, 1, 0, 0, 0, 0, 0);
  out[10] = raw_bsd(SYS_read, (uint64_t)pfd[0], (uint64_t)buf, 1, 0, 0, 0);
  out[11] = raw_bsd(SYS___pthread_canceled, 0, 0, 0, 0, 0, 0);
  out[12] = raw_bsd(SYS_read, (uint64_t)pfd[0], (uint64_t)buf, 1, 0, 0, 0);

  (void)raw_bsd(SYS_close_nocancel, (uint64_t)pfd[0], 0, 0, 0, 0, 0);
  (void)raw_bsd(SYS_close_nocancel, (uint64_t)pfd[1], 0, 0, 0, 0, 0);
  mach_port_deallocate(mach_task_self(), self);
  return NULL;
}

// 3b. __semwait_signal on a marked thread: signals mutex_sem before EINTR, consumes an
// already-signaled cond_sem token returning 0, and returns EINVAL for a bad cond_sem.
static void* semwait_precedence_worker(void* arg) {
  int64_t* out = (int64_t*)arg;
  semaphore_t cond = MACH_PORT_NULL, mutex = MACH_PORT_NULL;
  semaphore_create(mach_task_self(), &cond, SYNC_POLICY_FIFO, 0);
  semaphore_create(mach_task_self(), &mutex, SYNC_POLICY_FIFO, 0);
  uint32_t self = mach_thread_self();
  (void)raw_bsd(SYS___pthread_markcancel, self, 0, 0, 0, 0, 0);

  mach_timespec_t zero = {0, 0};
  out[0] = raw_bsd(SYS___semwait_signal, 0xdeadbeefu, 0, 1, 1, 0, 1000000);
  out[1] = raw_bsd(SYS___semwait_signal, cond, mutex, 1, 1, 0, 1000000);
  out[2] = semaphore_timedwait(mutex, zero) == KERN_SUCCESS ? 1 : 0;
  semaphore_signal(cond);
  out[3] = raw_bsd(SYS___semwait_signal, cond, 0, 1, 1, 0, 1000000);
  out[4] = semaphore_timedwait(cond, zero) == KERN_SUCCESS ? 1 : 0;

  (void)raw_bsd(SYS___pthread_canceled, 0, 0, 0, 0, 0, 0);
  semaphore_destroy(mach_task_self(), cond);
  semaphore_destroy(mach_task_self(), mutex);
  mach_port_deallocate(mach_task_self(), self);
  return NULL;
}

// 3c. ulock_wait / ulock_wait2 with ULF_WAIT_CANCEL_POINT and ULF_NO_ERRNO:
// record x0 and carry separately for both pending-at-entry and mid-wait cancellation.
struct UlockNoErrnoEntryRes {
  struct RawRes wait_errno;
  struct RawRes wait_no_errno;
  struct RawRes wait2_errno;
  struct RawRes wait2_no_errno;
};

static void* ulock_no_errno_entry_worker(void* arg) {
  struct UlockNoErrnoEntryRes* out = (struct UlockNoErrnoEntryRes*)arg;
  uint32_t self = mach_thread_self();
  uint32_t uword = 1;
  const uint32_t kCancelPt = 0x00020000u;
  const uint32_t kNoErrno = 0x01000000u;
  (void)raw_bsd(SYS___pthread_markcancel, self, 0, 0, 0, 0, 0);
  out->wait_errno = raw_bsd_full(SYS_ulock_wait, 1u | kCancelPt, (uint64_t)&uword, 999, 1000, 0, 0);
  out->wait_no_errno =
      raw_bsd_full(SYS_ulock_wait, 1u | kCancelPt | kNoErrno, (uint64_t)&uword, 999, 1000, 0, 0);
  out->wait2_errno =
      raw_bsd_full(SYS_ulock_wait2, 1u | kCancelPt, (uint64_t)&uword, 999, 1000000, 0, 0);
  out->wait2_no_errno = raw_bsd_full(SYS_ulock_wait2, 1u | kCancelPt | kNoErrno, (uint64_t)&uword,
                                     999, 1000000, 0, 0);
  (void)raw_bsd(SYS___pthread_canceled, 0, 0, 0, 0, 0, 0);
  mach_port_deallocate(mach_task_self(), self);
  return NULL;
}

// Waits (5 s at most) until the thread sleeps in the kernel.
static int wait_asleep(mach_port_t thread) {
  int waiting = 0;
  for (int i = 0; i < 1000 && waiting < 3; ++i) {
    struct thread_basic_info info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    if (thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&info, &count) == KERN_SUCCESS &&
        info.run_state == TH_STATE_WAITING)
      ++waiting;
    else
      waiting = 0;
    usleep(5000);
  }
  return waiting >= 3;
}

struct UlockNoErrnoBlockedCtx {
  _Atomic uint32_t port;
  uint32_t uword;
  struct RawRes res;
};

static void* ulock_no_errno_blocked_worker(void* arg) {
  struct UlockNoErrnoBlockedCtx* c = (struct UlockNoErrnoBlockedCtx*)arg;
  uint32_t self = mach_thread_self();
  const uint32_t kCancelPt = 0x00020000u;
  const uint32_t kNoErrno = 0x01000000u;
  atomic_store_explicit(&c->port, self, memory_order_release);
  c->res = raw_bsd_full(SYS_ulock_wait, 1u | kCancelPt | kNoErrno, (uint64_t)&c->uword, 1,
                        5000000u, 0, 0);
  (void)raw_bsd(SYS___pthread_canceled, 0, 0, 0, 0, 0, 0);
  mach_port_deallocate(mach_task_self(), self);
  return NULL;
}

// 5h. Thread blocked in open(..., O_EXLOCK) while another descriptor holds the lock.
struct OpenCancelCtx {
  const char* path;
  int flags;
  _Atomic int started;
};

static void* open_cancel_worker(void* arg) {
  struct OpenCancelCtx* c = (struct OpenCancelCtx*)arg;
  atomic_store_explicit(&c->started, 1, memory_order_release);
  int fd = open(c->path, c->flags);
  if (fd >= 0) close(fd);
  pthread_testcancel();
  return (void*)0xbad;
}

// 5i. Cleanup handler performing a blocking non-cancelable read after cancellation.
struct CleanupReadCtx {
  int block_fd;
  int cleanup_fd;
  _Atomic int started;
  _Atomic int in_cleanup;
  int64_t read_ret;
  char got;
};

static void cleanup_blocking_read(void* arg) {
  struct CleanupReadCtx* c = (struct CleanupReadCtx*)arg;
  atomic_store_explicit(&c->in_cleanup, 1, memory_order_release);
  c->read_ret = raw_bsd(SYS_read_nocancel, (uint64_t)c->cleanup_fd, (uint64_t)&c->got, 1, 0, 0, 0);
}

static void* cleanup_read_worker(void* arg) {
  struct CleanupReadCtx* c = (struct CleanupReadCtx*)arg;
  pthread_cleanup_push(cleanup_blocking_read, c);
  atomic_store_explicit(&c->started, 1, memory_order_release);
  char ch = 0;
  (void)read(c->block_fd, &ch, 1);
  pthread_testcancel();
  pthread_cleanup_pop(0);
  return (void*)0xbad;
}

static void* dead_port_worker(void* arg) {
  *(uint32_t*)arg = mach_thread_self();
  return NULL;
}

// 4. Child thread does not inherit UT_CANCELDISABLE from creator.
static void* inherit_worker(void* arg) {
  int* out = (int*)arg;
  int self = (int)mach_thread_self();
  (void)call_markcancel(self);
  *out = call_canceled(0);
  mach_port_deallocate(mach_task_self(), (mach_port_t)self);
  return NULL;
}

// 5a. Thread polling pthread_testcancel().
struct PollCancelCtx {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int ready;
};

static void* testcancel_worker(void* arg) {
  struct PollCancelCtx* c = (struct PollCancelCtx*)arg;
  pthread_mutex_lock(&c->mu);
  c->ready = 1;
  pthread_cond_signal(&c->cv);
  pthread_mutex_unlock(&c->mu);
  for (;;) {
    pthread_testcancel();
    sched_yield();
  }
  return NULL;
}

// 5b. Thread with PTHREAD_CANCEL_DISABLE ignoring cancel until re-enabled.
struct DisableCtx {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int disabled_ready;
  int cancel_sent;
  int old_disable;
  int old_enable;
  int survived_disabled_test;
};

static void* disable_worker(void* arg) {
  struct DisableCtx* c = (struct DisableCtx*)arg;
  pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &c->old_disable);
  pthread_mutex_lock(&c->mu);
  c->disabled_ready = 1;
  pthread_cond_signal(&c->cv);
  while (!c->cancel_sent) {
    pthread_cond_wait(&c->cv, &c->mu);
  }
  pthread_mutex_unlock(&c->mu);

  // Must not cancel while disabled.
  pthread_testcancel();
  c->survived_disabled_test = 1;

  pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &c->old_enable);
  pthread_testcancel();
  return (void*)0xbad;
}

// 5c. Thread blocked in usleep() (__semwait_signal).
static void* usleep_worker(void* arg) {
  _Atomic int* started = (_Atomic int*)arg;
  atomic_store_explicit(started, 1, memory_order_release);
  usleep(10000000);
  return (void*)0xbad;
}

// 5d. Thread blocked in read() on an empty pipe.
struct PipeReadCtx {
  int fd;
  _Atomic int started;
};

static void* pipe_read_worker(void* arg) {
  struct PipeReadCtx* c = (struct PipeReadCtx*)arg;
  atomic_store_explicit(&c->started, 1, memory_order_release);
  char ch = 0;
  (void)read(c->fd, &ch, 1);
  pthread_testcancel();
  return (void*)0xbad;
}

// 5e. Thread blocked in pthread_cond_wait() with cleanup handler.
struct CondCancelCtx {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int ready;
  int cleanup_ran;
};

// The handlers here end in a cancellation point: a thread that could still be canceled
// there would run them again.
static void cond_cleanup(void* arg) {
  struct CondCancelCtx* c = (struct CondCancelCtx*)arg;
  if (++c->cleanup_ran == 1) pthread_mutex_unlock(&c->mu);
  usleep(1000);
}

static void* cond_worker(void* arg) {
  struct CondCancelCtx* c = (struct CondCancelCtx*)arg;
  pthread_mutex_lock(&c->mu);
  pthread_cleanup_push(cond_cleanup, c);
  c->ready = 1;
  pthread_cond_signal(&c->cv);
  for (;;) {
    pthread_cond_wait(&c->cv, &c->mu);
  }
  pthread_cleanup_pop(1);
  return (void*)0xbad;
}

// 5f. Thread blocked in pthread_join().
struct JoinCancelCtx {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int release_sleeper;
  pthread_t sleeper;
  _Atomic int joining;
};

static void* join_sleeper(void* arg) {
  struct JoinCancelCtx* c = (struct JoinCancelCtx*)arg;
  pthread_mutex_lock(&c->mu);
  while (!c->release_sleeper) {
    pthread_cond_wait(&c->cv, &c->mu);
  }
  pthread_mutex_unlock(&c->mu);
  return (void*)0x42;
}

static void* join_waiter(void* arg) {
  struct JoinCancelCtx* c = (struct JoinCancelCtx*)arg;
  atomic_store_explicit(&c->joining, 1, memory_order_release);
  void* res = NULL;
  pthread_join(c->sleeper, &res);
  return (void*)0xbad;
}

// 5g. Self-cancellation with cleanup handler.
static void self_cleanup(void* arg) {
  ++*(int*)arg;
  usleep(1000);
}

static void* self_cancel_worker(void* arg) {
  int* ran = (int*)arg;
  pthread_cleanup_push(self_cleanup, ran);
  (void)pthread_cancel(pthread_self());
  pthread_testcancel();
  pthread_cleanup_pop(0);
  return (void*)0xbad;
}

int main(void) {
  pthread_t t;
  void* ret = NULL;

  // 1. Raw __pthread_canceled state machine.
  int st[13] = {0};
  pthread_create(&t, NULL, raw_state_worker, st);
  pthread_join(t, NULL);
  REC("raw canceled(0) initial", "%d", st[0]);
  REC("raw canceled(3) unmarked", "%d", st[1]);
  REC("raw canceled(-1) unmarked", "%d", st[2]);
  REC("raw canceled(2) disable", "%d", st[3]);
  REC("raw markcancel self while disabled", "%d", st[4]);
  REC("raw canceled(0) while disabled", "%d", st[5]);
  REC("raw canceled(1) enable", "%d", st[6]);
  REC("raw canceled(0) first after enable", "%d", st[7]);
  REC("raw canceled(0) second", "%d", st[8]);
  REC("raw markcancel self after canceled", "%d", st[9]);
  REC("raw canceled(0) after re-mark", "%d", st[10]);
  REC("raw canceled(2) after canceled", "%d", st[11]);
  REC("raw canceled(1) after canceled", "%d", st[12]);

  // 2. Default action values when marked.
  struct DefaultActionRes d3 = { 3, 99, 99 };
  pthread_create(&t, NULL, default_action_worker, &d3);
  pthread_join(t, NULL);
  REC("raw canceled(3) marked", "first=%d second=%d", d3.first, d3.second);

  struct DefaultActionRes dm1 = { -1, 99, 99 };
  pthread_create(&t, NULL, default_action_worker, &dm1);
  pthread_join(t, NULL);
  REC("raw canceled(-1) marked", "first=%d second=%d", dm1.first, dm1.second);

  int dt[8] = {0};
  pthread_create(&t, NULL, disable_threadsignal_worker, dt);
  pthread_join(t, NULL);
  REC("disable_threadsignal on a marked thread",
      "mark=%d disable=%d read=%d canceled(0)=%d mark=%d canceled(0)=%d canceled(1)=%d canceled(0)=%d",
      dt[0], dt[1], dt[2], dt[3], dt[4], dt[5], dt[6], dt[7]);

  // 3. Raw __pthread_markcancel invalid ports.
  REC("markcancel null port", "%d", call_markcancel(0));
  REC("markcancel -1 port", "%d", call_markcancel(-1));
  REC("markcancel task port", "%d", call_markcancel((int)mach_task_self()));
  mach_port_t non_thread = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &non_thread);
  REC("markcancel receive port", "%d", call_markcancel((int)non_thread));
  mach_port_mod_refs(mach_task_self(), non_thread, MACH_PORT_RIGHT_RECEIVE, -1);
  REC("markcancel destroyed port", "%d", call_markcancel((int)non_thread));

  uint32_t dead_port = MACH_PORT_NULL;
  pthread_create(&t, NULL, dead_port_worker, &dead_port);
  pthread_join(t, NULL);
  // pthread_join can return a moment before the thread's port is dead.
  int dead = 0;
  for (int i = 0; i < 500 && (dead = call_markcancel((int)dead_port)) == 0; ++i) usleep(10000);
  REC("markcancel exited thread port", "%d", dead);
  mach_port_deallocate(mach_task_self(), dead_port);

  // 4. Raw cancelable vs _nocancel syscalls on a marked thread.
  int64_t sr[13] = {0};
  pthread_create(&t, NULL, raw_syscall_worker, sr);
  pthread_join(t, NULL);
  REC("raw marked read vs nocancel", "mark=%lld read=%lld nocancel=%lld",
      (long long)sr[0], (long long)sr[1], (long long)sr[2]);
  REC("raw marked poll vs nocancel", "poll=%lld nocancel=%lld",
      (long long)sr[3], (long long)sr[4]);
  REC("raw marked ulock cancel_pt vs plain", "cancel_pt=%lld plain=%lld",
      (long long)sr[5], (long long)sr[6]);
  REC("raw disabled read then re-enabled", "dis=%lld read=%lld en=%lld read=%lld ack=%lld after=%lld",
      (long long)sr[7], (long long)sr[8], (long long)sr[9],
      (long long)sr[10], (long long)sr[11], (long long)sr[12]);

  int64_t sw[5] = {0};
  pthread_create(&t, NULL, semwait_precedence_worker, sw);
  pthread_join(t, NULL);
  REC("raw marked semwait_signal precedence", "bad=%lld empty_mut=%lld mut_sig=%lld ready=%lld left=%lld",
      (long long)sw[0], (long long)sw[1], (long long)sw[2], (long long)sw[3], (long long)sw[4]);

  struct UlockNoErrnoEntryRes ul = {0};
  pthread_create(&t, NULL, ulock_no_errno_entry_worker, &ul);
  pthread_join(t, NULL);
  REC("raw marked ulock_wait errno vs no_errno",
      "errno=(%lld,c=%d) no_errno=(%lld,c=%d)",
      (long long)ul.wait_errno.x0, ul.wait_errno.carry,
      (long long)ul.wait_no_errno.x0, ul.wait_no_errno.carry);
  REC("raw marked ulock_wait2 errno vs no_errno",
      "errno=(%lld,c=%d) no_errno=(%lld,c=%d)",
      (long long)ul.wait2_errno.x0, ul.wait2_errno.carry,
      (long long)ul.wait2_no_errno.x0, ul.wait2_no_errno.carry);
  {
    struct UlockNoErrnoBlockedCtx uctx = { 0, 1, {0, 0} };
    pthread_create(&t, NULL, ulock_no_errno_blocked_worker, &uctx);
    uint32_t port = 0;
    while ((port = atomic_load_explicit(&uctx.port, memory_order_acquire)) == 0) sched_yield();
    if (!wait_asleep(port)) REC("raw blocked ulock_wait no_errno", "never seen asleep");
    (void)call_markcancel((int)port);
    pthread_join(t, NULL);
    REC("raw blocked ulock_wait no_errno", "x0=%lld c=%d",
        (long long)uctx.res.x0, uctx.res.carry);
  }

  // 5. New thread does not inherit UT_CANCELDISABLE.
  (void)call_canceled(2);
  int child_res = 99;
  pthread_create(&t, NULL, inherit_worker, &child_res);
  pthread_join(t, NULL);
  (void)call_canceled(1);
  REC("child thread inherits disable", "%d", child_res);

  // 6. Fork clears UT_CANCELDISABLE and UT_CANCEL.
  {
    (void)call_canceled(2);
    pid_t pid = fork();
    if (pid == 0) {
      int self = (int)mach_thread_self();
      (void)call_markcancel(self);
      int r = call_canceled(0);
      _exit(r == 0 ? 0 : 1);
    }
    int wst = 0;
    waitpid(pid, &wst, 0);
    (void)call_canceled(1);
    REC("fork clears UT_CANCELDISABLE", "exit=%d", WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
  }
  {
    // Fork in a helper child so parent's main thread never sets UT_CANCELED.
    pid_t outer = fork();
    if (outer == 0) {
      (void)call_canceled(2);
      (void)call_markcancel((int)mach_thread_self());
      pid_t inner = fork();
      if (inner == 0) {
        (void)call_canceled(1);
        int r = call_canceled(0);
        _exit(r == -EINVAL ? 0 : 1);
      }
      int wst = 0;
      waitpid(inner, &wst, 0);
      _exit(WIFEXITED(wst) ? WEXITSTATUS(wst) : 2);
    }
    int wst = 0;
    waitpid(outer, &wst, 0);
    REC("fork clears UT_CANCEL", "exit=%d", WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);
  }

  // 7a. Polling pthread_testcancel().
  {
    struct PollCancelCtx ctx = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0 };
    pthread_create(&t, NULL, testcancel_worker, &ctx);
    pthread_mutex_lock(&ctx.mu);
    while (!ctx.ready) pthread_cond_wait(&ctx.cv, &ctx.mu);
    pthread_mutex_unlock(&ctx.mu);
    int cr = pthread_cancel(t);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    REC("cancel polling testcancel", "cancel=%d join=%d canceled=%s",
        cr, jr, ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7b. PTHREAD_CANCEL_DISABLE -> cancel -> PTHREAD_CANCEL_ENABLE + pthread_testcancel().
  {
    struct DisableCtx ctx = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, -1, -1, 0 };
    pthread_create(&t, NULL, disable_worker, &ctx);
    pthread_mutex_lock(&ctx.mu);
    while (!ctx.disabled_ready) pthread_cond_wait(&ctx.cv, &ctx.mu);
    int cr = pthread_cancel(t);
    ctx.cancel_sent = 1;
    pthread_cond_signal(&ctx.cv);
    pthread_mutex_unlock(&ctx.mu);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    REC("cancel disabled then enabled", "cancel=%d join=%d old_dis=%s old_en=%s survived=%d canceled=%s",
        cr, jr,
        ctx.old_disable == PTHREAD_CANCEL_ENABLE ? "enable" : "other",
        ctx.old_enable == PTHREAD_CANCEL_DISABLE ? "disable" : "other",
        ctx.survived_disabled_test,
        ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7c. Blocked in usleep().
  {
    _Atomic int started = 0;
    pthread_create(&t, NULL, usleep_worker, &started);
    while (!atomic_load_explicit(&started, memory_order_acquire)) sched_yield();
    usleep(20000);
    int cr = pthread_cancel(t);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    REC("cancel blocked usleep", "cancel=%d join=%d canceled=%s",
        cr, jr, ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7d. Blocked in read() on a pipe.
  {
    int pfd[2];
    pipe(pfd);
    struct PipeReadCtx ctx = { pfd[0], 0 };
    pthread_create(&t, NULL, pipe_read_worker, &ctx);
    while (!atomic_load_explicit(&ctx.started, memory_order_acquire)) sched_yield();
    usleep(20000);
    int cr = pthread_cancel(t);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    close(pfd[0]);
    close(pfd[1]);
    REC("cancel blocked pipe read", "cancel=%d join=%d canceled=%s",
        cr, jr, ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7e. Blocked in pthread_cond_wait() with cleanup handler.
  {
    struct CondCancelCtx ctx = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0 };
    pthread_create(&t, NULL, cond_worker, &ctx);
    pthread_mutex_lock(&ctx.mu);
    while (!ctx.ready) pthread_cond_wait(&ctx.cv, &ctx.mu);
    pthread_mutex_unlock(&ctx.mu);
    usleep(20000);
    int cr = pthread_cancel(t);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    // Verify cleanup handler unlocked the mutex.
    int trylock = pthread_mutex_trylock(&ctx.mu);
    if (trylock == 0) pthread_mutex_unlock(&ctx.mu);
    REC("cancel blocked cond_wait cleanup", "cancel=%d join=%d cleanup=%d unlocked=%d canceled=%s",
        cr, jr, ctx.cleanup_ran, trylock == 0 ? 1 : 0,
        ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7f. Blocked in pthread_join().
  {
    struct JoinCancelCtx ctx = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0 };
    pthread_t waiter;
    pthread_create(&ctx.sleeper, NULL, join_sleeper, &ctx);
    pthread_create(&waiter, NULL, join_waiter, &ctx);
    while (!atomic_load_explicit(&ctx.joining, memory_order_acquire)) sched_yield();
    usleep(20000);
    int cr = pthread_cancel(waiter);
    ret = NULL;
    int jr = pthread_join(waiter, &ret);
    pthread_mutex_lock(&ctx.mu);
    ctx.release_sleeper = 1;
    pthread_cond_signal(&ctx.cv);
    pthread_mutex_unlock(&ctx.mu);
    void* sret = NULL;
    int sjr = pthread_join(ctx.sleeper, &sret);
    REC("cancel blocked pthread_join", "cancel=%d join=%d canceled=%s sleeper_join=%d sleeper_val=%d",
        cr, jr, ret == PTHREAD_CANCELED ? "yes" : "no", sjr, sret == (void*)0x42 ? 1 : 0);
  }

  // 7g. Self-cancellation with cleanup handler.
  {
    int ran = 0;
    pthread_create(&t, NULL, self_cancel_worker, &ran);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    REC("self cancel cleanup", "join=%d cleanup=%d canceled=%s",
        jr, ran, ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7h. Blocked in open(..., O_EXLOCK) while another descriptor holds the lock.
  {
    char path[128];
    snprintf(path, sizeof path, "/tmp/idroid_abi_pc_exlock_%d", (int)getpid());
    unlink(path);
    int holder = open(path, O_RDWR | O_CREAT | O_TRUNC | O_EXLOCK, 0600);
    struct OpenCancelCtx ctx = { path, O_RDONLY | O_EXLOCK, 0 };
    pthread_create(&t, NULL, open_cancel_worker, &ctx);
    while (!atomic_load_explicit(&ctx.started, memory_order_acquire)) sched_yield();
    usleep(20000);
    int cr = pthread_cancel(t);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    if (holder >= 0) close(holder);
    unlink(path);
    REC("cancel blocked open O_EXLOCK", "cancel=%d join=%d canceled=%s",
        cr, jr, ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7i. Blocked in open(fifo, O_RDONLY) on a FIFO with no writer.
  {
    char path[128];
    snprintf(path, sizeof path, "/tmp/idroid_abi_pc_fifo_%d", (int)getpid());
    unlink(path);
    int mf = mkfifo(path, 0600);
    struct OpenCancelCtx ctx = { path, O_RDONLY, 0 };
    pthread_create(&t, NULL, open_cancel_worker, &ctx);
    while (!atomic_load_explicit(&ctx.started, memory_order_acquire)) sched_yield();
    usleep(20000);
    int cr = pthread_cancel(t);
    ret = NULL;
    int jr = pthread_join(t, &ret);
    unlink(path);
    REC("cancel blocked fifo open", "mkfifo=%d cancel=%d join=%d canceled=%s",
        mf, cr, jr, ret == PTHREAD_CANCELED ? "yes" : "no");
  }

  // 7j. Cleanup handler performing a blocking read_nocancel right after cancellation.
  {
    const int kRounds = 16;
    int ok = 0;
    for (int i = 0; i < kRounds; ++i) {
      int bp[2], cp[2];
      if (pipe(bp) != 0 || pipe(cp) != 0) break;
      struct CleanupReadCtx ctx = { bp[0], cp[0], 0, 0, -99, 0 };
      pthread_create(&t, NULL, cleanup_read_worker, &ctx);
      while (!atomic_load_explicit(&ctx.started, memory_order_acquire)) sched_yield();
      usleep(i == 0 ? 10000 : 1000);
      int cr = pthread_cancel(t);
      while (!atomic_load_explicit(&ctx.in_cleanup, memory_order_acquire)) sched_yield();
      usleep(2000);
      char msg = 'K';
      (void)write(cp[1], &msg, 1);
      ret = NULL;
      int jr = pthread_join(t, &ret);
      close(bp[0]);
      close(bp[1]);
      close(cp[0]);
      close(cp[1]);
      if (cr == 0 && jr == 0 && ret == PTHREAD_CANCELED && ctx.read_ret == 1 && ctx.got == 'K')
        ++ok;
    }
    REC("cancel cleanup blocking read_nocancel", "ok=%d/%d", ok, kRounds);
  }

  ABI_END();
  return 0;
}
