// SPDX-License-Identifier: GPL-3.0-or-later

// SIGEV_KEVENT: a finished aio request tells a kqueue, whose event takes its result (XNU
// bsd/kern/kern_aio.c aio_filtops); and the filters kevent_register refuses.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern int syscall(int, ...);
struct event;
extern int kevent_qos(int kq, const struct event* in, int nin, struct event* out, int nout, void* data, size_t* left,
                      unsigned flags);
enum { SYS_kqueue = 362, SYS_aio_return = 314, SYS_aio_error = 317, SYS_aio_read = 318,
       SYS_aio_write = 319, SYS_lio_listio = 320, EVFILT_AIO = -3 };

struct request {
  int32_t fd, pad;
  int64_t offset;
  void* buf;
  uint64_t bytes;
  int32_t priority, pad1;
  struct { int32_t notify, signo; void* value; void* function; void* attributes; } event;
  int32_t opcode, pad2;
};
struct event {
  uint64_t ident;
  int16_t filter;
  uint16_t flags;
  int32_t qos;
  uint64_t udata;
  uint32_t fflags, xflags;
  int64_t data;
  uint64_t ext[4];
};

static int bad;
static void check(const char* what, int ok) {
  printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int fails(int r, int error) { return r == -1 && errno == error; }
static int collect(int kq, struct event* out, int n) {
  return kevent_qos(kq, NULL, 0, out, n, NULL, NULL, 1u /*KEVENT_FLAG_IMMEDIATE*/);
}
// Changes one note; 0, or the error it was given.
static int change(int kq, uint64_t ident, int filter, int flags) {
  struct event in = {.ident = ident, .filter = (int16_t)filter, .flags = (uint16_t)flags}, out = {0};
  const int r = kevent_qos(kq, &in, 1, &out, 1, NULL, NULL, 1u | 2u /*KEVENT_FLAG_ERROR_EVENTS*/);
  return r < 0 ? errno : r == 1 && (out.flags & 0x4000 /*EV_ERROR*/) ? (int)out.data : 0;
}

int main(void) {
  const int kq = syscall(SYS_kqueue), fd = open("/tmp/kqaio-data", O_RDWR | O_CREAT | O_TRUNC, 0600);
  char text[] = "sixteen bytes ok", back[16] = {0};
  struct request r = {.fd = fd, .buf = text, .bytes = 16, .event = {4 /*SIGEV_KEVENT*/, kq, (void*)0x5150, NULL, NULL}};
  struct event ev[4];
  check("a write that tells a kqueue", kq >= 0 && fd >= 0 && syscall(SYS_aio_write, &r) == 0);
  check("nobody changes its note: ENOTSUP", change(kq, (uint64_t)(uintptr_t)&r, EVFILT_AIO, 4 /*EV_ENABLE*/) == ENOTSUP);
  memset(ev, 0, sizeof ev);
  check("one event", collect(kq, ev, 4) == 1);
  check("of that request", ev[0].ident == (uint64_t)(uintptr_t)&r && ev[0].filter == EVFILT_AIO && ev[0].udata == 0x5150);
  check("with its error and return value", ev[0].fflags == 1 && ev[0].ext[0] == 0 && ev[0].ext[1] == 16 && ev[0].data == 0);
  check("which took the result: aio_return is EINVAL", fails(syscall(SYS_aio_return, &r), EINVAL));
  check("once", collect(kq, ev, 4) == 0);

  r.buf = (void*)8;
  check("a write from nowhere", syscall(SYS_aio_write, &r) == 0 && collect(kq, ev, 4) == 1 && ev[0].ext[0] == EFAULT &&
                                    ev[0].ext[1] == (uint64_t)-1);
  r.buf = back;
  check("a read", syscall(SYS_aio_read, &r) == 0 && syscall(SYS_aio_error, &r) == 0);
  check("its note deleted, the result stays", change(kq, (uint64_t)(uintptr_t)&r, EVFILT_AIO, 2 /*EV_DELETE*/) == 0 &&
                                                   collect(kq, ev, 4) == 0 && syscall(SYS_aio_return, &r) == 16 &&
                                                   !memcmp(back, text, 16));

  r.event.signo = fd;
  check("a descriptor that is no kqueue is EBADF", fails(syscall(SYS_aio_read, &r), EBADF) && fails(syscall(SYS_aio_error, &r), EINVAL));
  r.event.signo = 0;
  check("a queue of 0 is EINVAL", fails(syscall(SYS_aio_read, &r), EINVAL));
  r.event.signo = kq;
  r.opcode = 1 /*LIO_READ*/;
  struct request two = r, *list[2] = {&r, &two};
  char other[16];
  two.buf = other;
  check("lio_listio: an event each", syscall(SYS_lio_listio, 1 /*LIO_NOWAIT*/, list, 2, NULL) == 0 && collect(kq, ev, 4) == 2);
  check("but none when it waits", syscall(SYS_lio_listio, 2 /*LIO_WAIT*/, list, 2, NULL) == 0 && collect(kq, ev, 4) == 0 &&
                                      syscall(SYS_aio_return, &r) == 16 && syscall(SYS_aio_return, &two) == 16);

  check("only the kernel adds an EVFILT_AIO: EPERM", change(kq, 1, EVFILT_AIO, 1 /*EV_ADD*/) == EPERM);
  check("deleting none is ENOENT", change(kq, 1, EVFILT_AIO, 2) == ENOENT);
  check("EVFILT_VM and the unused one are ENOTSUP", change(kq, 1, -12, 1) == ENOTSUP && change(kq, 1, -11, 1) == ENOTSUP);
  check("no such filter is EINVAL", change(kq, 1, -19, 1) == EINVAL && change(kq, 1, 0, 1) == EINVAL && change(kq, 1, 5, 1) == EINVAL);
  unlink("/tmp/kqaio-data");
  if (bad) return printf("%d failed\n", bad), 1;
  puts("done");
  return 0;
}
