// SPDX-License-Identifier: GPL-3.0-or-later

// Kqueue/kevent calls in kernel/kevent.cpp given unmapped (PROT_NONE) or read-only
// (PROT_READ) guest pointers answer EFAULT, as XNU's copyin/copyout do, without
// faulting the kernel. Valid pointers keep their normal behavior.
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <unistd.h>

// Origin of these BSD system call numbers: kernel/gen/trap_names.inc (generated from
// XNU's system call table by tools/gen_trap_names.py):
//   B_kevent64 = 369, B_kevent_qos = 374, B_kqueue_workloop_ctl = 530.
#define BSD_kevent_qos 374
#define BSD_kqueue_workloop_ctl 530
#ifndef KEVENT_FLAG_IMMEDIATE
#define KEVENT_FLAG_IMMEDIATE 1
#endif

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static long bsd6(int number, long a, long b, long c, long d, long e, long f) {
  return syscall(number, a, b, c, d, e, f);
}
static long bsd8(int number, long a, long b, long c, long d, long e, long f, long g, long h) {
  return syscall(number, a, b, c, d, e, f, g, h);
}
#pragma clang diagnostic pop

int main(void) {
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  void* ro = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(bad != MAP_FAILED && ro != MAP_FAILED);

  int kq = kqueue();
  assert(kq >= 0);
  struct timespec zero = {0, 0};
  struct kevent ev, ch;
  EV_SET(&ch, 1, EVFILT_USER, EV_ADD | EV_ENABLE | EV_RECEIPT, 0, 0, NULL);

  errno = 0;
  assert(kevent(kq, bad, 1, &ev, 1, &zero) == -1 && errno == EFAULT);
  errno = 0;
  assert(kevent(kq, &ch, 1, bad, 1, &zero) == -1 && errno == EFAULT);
  errno = 0;
  assert(kevent(kq, &ch, 1, ro, 1, &zero) == -1 && errno == EFAULT);
  errno = 0;
  assert(kevent(kq, NULL, 0, &ev, 1, bad) == -1 && errno == EFAULT);

  /* Valid EVFILT_USER receipt succeeds. */
  assert(kevent(kq, &ch, 1, &ev, 1, &zero) == 1);
  assert((ev.flags & EV_ERROR) && ev.data == 0);

  /* Triggered event collected into a PROT_READ eventlist returns EFAULT. */
  EV_SET(&ch, 2, EVFILT_USER, EV_ADD | EV_ENABLE, 0, 0, NULL);
  assert(kevent(kq, &ch, 1, NULL, 0, &zero) == 0);
  EV_SET(&ch, 2, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  assert(kevent(kq, &ch, 1, NULL, 0, &zero) == 0);
  errno = 0;
  assert(kevent(kq, NULL, 0, ro, 1, &zero) == -1 && errno == EFAULT);

  /* kevent64: bad changelist, bad timeout, and read-only eventlist (fresh kq). */
  int kq64 = kqueue();
  assert(kq64 >= 0);
  struct kevent64_s ev64, ch64;
  EV_SET64(&ch64, 3, EVFILT_USER, EV_ADD | EV_ENABLE | EV_RECEIPT, 0, 0, 0, 0, 0);
  errno = 0;
  assert(kevent64(kq64, bad, 1, &ev64, 1, 0, &zero) == -1 && errno == EFAULT);
  errno = 0;
  assert(kevent64(kq64, NULL, 0, &ev64, 1, 0, bad) == -1 && errno == EFAULT);
  errno = 0;
  assert(kevent64(kq64, &ch64, 1, ro, 1, 0, &zero) == -1 && errno == EFAULT);
  close(kq64);

  /* kevent_qos: bad data_available pointer returns EFAULT. */
  errno = 0;
  assert(bsd8(BSD_kevent_qos, kq, 0, 0, (long)&ev, 1, (long)ro, (long)bad,
              KEVENT_FLAG_IMMEDIATE) == -1 &&
         errno == EFAULT);

  /* kqueue_workloop_ctl: bad params pointer returns EFAULT. */
  errno = 0;
  assert(bsd6(BSD_kqueue_workloop_ctl, 1, 0, (long)bad, 32, 0, 0) == -1 && errno == EFAULT);

  /* Invalid kqueue fd still reports EBADF before copying changelist. */
  errno = 0;
  assert(kevent(-1, bad, 1, &ev, 1, &zero) == -1 && errno == EBADF);

  close(kq);
  assert(munmap(bad, page) == 0);
  assert(munmap(ro, page) == 0);
  puts("done");
}
