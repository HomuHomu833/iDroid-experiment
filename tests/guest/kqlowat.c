// SPDX-License-Identifier: GPL-3.0-or-later

// NOTE_LOWAT as XNU's: a read or write note on a pipe or a socket waits for that many bytes,
// held to the size of the buffer (bsd/kern/sys_pipe.c filt_pipelowwat, bsd/kern/uipc_socket.c
// filt_soread_common and filt_sowrite_common). An end of file and a connection do not wait.
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int bad, kq;
static char junk[65536];
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// The error of a change, or 0. A mark of 0 asks for none.
static int change(int fd, int filter, int flags, long mark) {
  struct kevent k = {(uintptr_t)fd, (int16_t)filter, (uint16_t)flags, mark ? NOTE_LOWAT : 0, mark, NULL};
  return kevent(kq, &k, 1, NULL, 0, NULL) ? errno : 0;
}

// The next event's data within `ms`, -1 when there is none.
static struct kevent last;
static long next(int ms) {
  struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
  return kevent(kq, NULL, 0, &last, 1, &t) == 1 ? (long)last.data : -1;
}
static int quiet(void) { return next(100) == -1; }

static int listener(struct sockaddr_in* a) {
  const int l = socket(AF_INET, SOCK_STREAM, 0);
  socklen_t len = sizeof *a;
  memset(a, 0, sizeof *a);
  a->sin_len = sizeof *a;
  a->sin_family = AF_INET;
  a->sin_addr.s_addr = htonl(0x7f000001);
  if (bind(l, (struct sockaddr*)a, sizeof *a) || listen(l, 1) || getsockname(l, (struct sockaddr*)a, &len)) return -1;
  return l;
}

enum { PIPE, LOCAL, TCP };
static const char* const kinds[] = {"a pipe", "a local socket", "a TCP socket"};

// s[0] is read, s[1] written.
static int make(int kind, int s[2]) {
  if (kind == PIPE) return pipe(s);
  if (kind == LOCAL) return socketpair(AF_UNIX, SOCK_STREAM, 0, s);
  struct sockaddr_in a;
  const int l = listener(&a);
  s[1] = socket(AF_INET, SOCK_STREAM, 0);
  if (l < 0 || connect(s[1], (struct sockaddr*)&a, sizeof a)) return -1;
  s[0] = accept(l, NULL, NULL);
  close(l);
  return s[0] < 0 ? -1 : 0;
}

static void reading(int kind) {
  int s[2];
  printf("reading %s\n", kinds[kind]);
  if (make(kind, s)) {
    check("made", 0);
    return;
  }
  check("a mark of 10", change(s[0], EVFILT_READ, EV_ADD, 10) == 0);
  check("nothing yet", quiet());
  write(s[1], junk, 4);
  check("4 bytes are not enough", quiet());
  struct pollfd p = {kq, POLLIN, 0};
  check("  nor is the kqueue readable", poll(&p, 1, 0) == 0);
  write(s[1], junk, 6);
  check("10 are", next(2000) == 10);
  check("and still are", next(2000) == 10);
  read(s[0], junk, 3);
  check("7 are not", quiet());
  write(s[1], junk, 3);
  check("10 are again", next(2000) == 10);
  check("a mark of 12", change(s[0], EVFILT_READ, EV_ADD, 12) == 0 && quiet());
  check("a mark of 5", change(s[0], EVFILT_READ, EV_ADD, 5) == 0 && next(2000) == 10);
  read(s[0], junk, 7);
  check("3 are below it", quiet());
  check("no mark", change(s[0], EVFILT_READ, EV_ADD, 0) == 0 && next(2000) == 3);
  check("a mark on a note without one", change(s[0], EVFILT_READ, EV_ADD, 4) == 0 && quiet());
  check("deleted", change(s[0], EVFILT_READ, EV_DELETE, 0) == 0);

  check("EV_DISPATCH", change(s[0], EVFILT_READ, EV_ADD | EV_DISPATCH, 4) == 0 && quiet());
  write(s[1], junk, 1);
  check("  delivered once", next(2000) == 4 && quiet());
  write(s[1], junk, 1);
  check("  and again once enabled", quiet() && change(s[0], EVFILT_READ, EV_ENABLE, 5) == 0 && next(2000) == 5);
  change(s[0], EVFILT_READ, EV_DELETE, 0);

  check("EV_CLEAR", change(s[0], EVFILT_READ, EV_ADD | EV_CLEAR, 6) == 0 && quiet());
  write(s[1], junk, 1);
  check("  delivered once", next(2000) == 6 && quiet());
  write(s[1], junk, 1);
  check("  and with what comes next", next(2000) == 7);
  change(s[0], EVFILT_READ, EV_DELETE, 0);

  check("EV_ONESHOT", change(s[0], EVFILT_READ, EV_ADD | EV_ONESHOT, 8) == 0 && quiet());
  write(s[1], junk, 1);
  check("  delivered, and gone", next(2000) == 8 && change(s[0], EVFILT_READ, EV_DELETE, 0) == ENOENT);

  check("a mark of 100", change(s[0], EVFILT_READ, EV_ADD, 100) == 0 && quiet());
  close(s[1]);
  check("the end of file does not wait for it", next(2000) == 8 && (last.flags & EV_EOF));
  close(s[0]);
}

// A mark above the buffer's size is the buffer's.
static void beyond(void) {
  int s[2];
  puts("a mark above the buffer");
  pipe(s);
  change(s[0], EVFILT_READ, EV_ADD, 1 << 20);
  write(s[1], junk, 16000);
  check("16000 bytes in a pipe are not enough", quiet());
  write(s[1], junk, 384);
  check("16384 are", next(2000) == 16384);
  close(s[0]);
  close(s[1]);
}

static void accepting(void) {
  struct sockaddr_in a;
  const int l = listener(&a), c = socket(AF_INET, SOCK_STREAM, 0);
  puts("a listening socket");
  check("a mark of 10", change(l, EVFILT_READ, EV_ADD, 10) == 0 && quiet());
  connect(c, (struct sockaddr*)&a, sizeof a);
  check("a connection does not wait for it", next(2000) >= 1);
  close(c);
  close(l);
}

static void writing_pipe(int flags, const char* name) {
  int s[2];
  printf("writing a pipe%s\n", name);
  pipe(s);
  write(s[1], junk, 10000);
  check("6384 bytes of room, a mark of 8192", change(s[1], EVFILT_WRITE, EV_ADD | flags, 8192) == 0 && quiet());
  read(s[0], junk, 1000);
  check("7384 are not enough", quiet());
  read(s[0], junk, 4000);
  check("11384 are", next(2000) == 11384);
  check("  once with EV_CLEAR only", flags ? quiet() : next(2000) == 11384);
  check("a mark above the buffer waits for all of it", change(s[1], EVFILT_WRITE, EV_ADD, 1 << 20) == 0 && quiet());
  read(s[0], junk, 5000);
  check("  which there is", next(2000) == 16384);
  close(s[0]);
  close(s[1]);
}

static void writing_socket(int kind) {
  int s[2];
  long n, all = 0;
  printf("writing %s\n", kinds[kind]);
  if (make(kind, s)) {
    check("made", 0);
    return;
  }
  check("room for 4096", change(s[1], EVFILT_WRITE, EV_ADD, 4096) == 0 && next(2000) >= 4096);
  fcntl(s[1], F_SETFL, O_NONBLOCK);
  fcntl(s[0], F_SETFL, O_NONBLOCK);
  for (int idle = 0; idle < 3; ++idle, usleep(50000))
    while ((n = write(s[1], junk, 4096)) > 0) all += n, idle = 0;
  check("none when it is full", all > 0 && quiet());
  while (all > 0) {
    if ((n = read(s[0], junk, sizeof junk)) > 0) all -= n;
    else usleep(1000);
  }
  check("room again once it is read", next(2000) >= 4096);
  close(s[0]);
  close(s[1]);
}

int main(void) {
  kq = kqueue();
  for (int k = PIPE; k <= TCP; ++k) reading(k);
  beyond();
  accepting();
  writing_pipe(0, "");
  writing_pipe(EV_CLEAR, ", EV_CLEAR");
  writing_socket(LOCAL);
  writing_socket(TCP);
  printf("kqlowat: %d failed\n", bad);
  if (!bad) puts("done");
  return bad != 0;
}
