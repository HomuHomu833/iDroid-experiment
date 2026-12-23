// SPDX-License-Identifier: GPL-3.0-or-later

// The event for a connection that ended tells its error, as XNU's (bsd/kern/uipc_socket.c
// filt_soread_common, filt_sowrite_common, filt_sockev_common), and leaves it for the program's
// next read, connect or getsockopt(SO_ERROR), which alone takes it. A write on such a connection
// is EPIPE, with SIGPIPE but for SO_NOSIGPIPE, and leaves the error too (sosendcheck, soo_write).
// So for send and sendmsg (sendit), and SO_NOSIGPIPE stays with a socket passed on.
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef EVFILT_SOCK
#define EVFILT_SOCK (-13)  // sys/event_private.h
#define NOTE_CONNECTED 0x800
#define NOTE_DISCONNECTED 0x1000
#endif

static int bad, kq;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static int change(int fd, int filter, int flags, unsigned fflags) {
  struct kevent k = {(uintptr_t)fd, (int16_t)filter, (uint16_t)flags, fflags, 0, NULL};
  return kevent(kq, &k, 1, NULL, 0, NULL) ? errno : 0;
}

// The next event within `ms`; its filter is 0 when there is none.
static struct kevent next(int ms) {
  struct kevent k;
  struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
  if (kevent(kq, NULL, 0, &k, 1, &t) != 1) memset(&k, 0, sizeof k);
  return k;
}
static int ended(struct kevent k, int filter, unsigned error) {
  return k.filter == filter && (k.flags & EV_EOF) && k.fflags == error;
}

static int so_error(int fd) {
  int value = -1;
  socklen_t len = sizeof value;
  return getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) ? -1 : value;
}

static struct sockaddr_in at;  // where the last listener was
static int connected(int s[2]) {
  const int l = socket(AF_INET, SOCK_STREAM, 0);
  socklen_t len = sizeof at;
  memset(&at, 0, sizeof at);
  at.sin_len = sizeof at;
  at.sin_family = AF_INET;
  at.sin_addr.s_addr = htonl(0x7f000001);
  s[0] = socket(AF_INET, SOCK_STREAM, 0);
  const int ok = !bind(l, (struct sockaddr*)&at, sizeof at) && !listen(l, 1) &&
                 !getsockname(l, (struct sockaddr*)&at, &len) && !connect(s[0], (struct sockaddr*)&at, sizeof at) &&
                 (s[1] = accept(l, NULL, NULL)) >= 0;
  close(l);
  if (!ok) check("a connection", 0);
  return ok;
}

// Closes with a reset in place of a FIN.
static void reset(int fd) {
  struct linger now = {1, 0};
  setsockopt(fd, SOL_SOCKET, SO_LINGER, &now, sizeof now);
  close(fd);
}

static int reads(int fd, int how) {
  char c[4];
  struct iovec v = {c, sizeof c};
  struct msghdr m;
  memset(&m, 0, sizeof m);
  m.msg_iov = &v;
  m.msg_iovlen = 1;
  errno = 0;
  const long n = how == 0 ? read(fd, c, sizeof c) : how == 1 ? readv(fd, &v, 1) : how == 2 ? recv(fd, c, sizeof c, 0)
                                                                                           : recvmsg(fd, &m, 0);
  return n < 0 ? -errno : (int)n;
}

static void a_reset(int filter, int flags, const char* name) {
  int s[2];
  printf("a reset, %s\n", name);
  if (!connected(s)) return;
  change(s[1], filter, EV_ADD | flags, 0);
  if (filter == EVFILT_WRITE) check("writable, no end and no error", ended(next(2000), filter, 0) == 0);
  reset(s[0]);
  usleep(50000);
  check("the end, and ECONNRESET", ended(next(2000), filter, ECONNRESET));
  if (!flags) check("told again as long as it is pending", ended(next(2000), filter, ECONNRESET));
  check("getsockopt(SO_ERROR) takes it", so_error(s[1]) == ECONNRESET && so_error(s[1]) == 0);
  if (!flags) check("then the end alone", ended(next(2000), filter, 0));
  close(s[1]);
}

static void read_after(int how, const char* name) {
  int s[2];
  char c[4];
  printf("%s after the event\n", name);
  if (!connected(s)) return;
  change(s[1], EVFILT_READ, EV_ADD, 0);
  write(s[0], "abc", 3);
  usleep(50000);
  reset(s[0]);
  usleep(50000);
  struct kevent k = next(2000);
  if (!(k.flags & EV_EOF)) k = next(2000);
  check("the end and its error, with the data before it", ended(k, EVFILT_READ, ECONNRESET) && k.data == 3);
  const int twin = dup(s[1]);
  check("the data first", reads(s[1], how) == 3);
  check("MSG_PEEK sees the error", recv(s[1], c, 1, MSG_PEEK) == -1 && errno == ECONNRESET);
  check("a read of a duplicate takes it", reads(twin, how) == -ECONNRESET);
  check("then the end", reads(s[1], how) == 0 && so_error(s[1]) == 0);
  close(twin);
  close(s[1]);
}

static void refused(void) {
  int s[2];
  puts("a connection refused");
  if (!connected(s)) return;  // its listener is gone
  close(s[0]);
  close(s[1]);
  for (int again = 0; again < 2; ++again) {
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    fcntl(c, F_SETFL, O_NONBLOCK);
    if (connect(c, (struct sockaddr*)&at, sizeof at) == 0 || errno != EINPROGRESS) check("in progress", 0);
    change(c, EVFILT_WRITE, EV_ADD | EV_ONESHOT, 0);
    check("the end, and ECONNREFUSED", ended(next(2000), EVFILT_WRITE, ECONNREFUSED));
    if (again) check("another connect tells it", connect(c, (struct sockaddr*)&at, sizeof at) == -1 && errno == ECONNREFUSED);
    else check("getsockopt(SO_ERROR) tells it", so_error(c) == ECONNREFUSED);
    close(c);
  }
}

static void no_error(void) {
  int s[2];
  puts("a connection closed");
  if (!connected(s)) return;
  change(s[1], EVFILT_READ, EV_ADD, 0);
  shutdown(s[0], SHUT_WR);
  check("the end, and no error", ended(next(2000), EVFILT_READ, 0) && so_error(s[1]) == 0);
  reset(s[0]);
  usleep(50000);
  struct kevent k = next(2000);
  if (!k.fflags) k = next(2000);
  check("reset after that: ECONNRESET", ended(k, EVFILT_READ, ECONNRESET));
  close(s[1]);

  puts("a local socket closed with data unread");
  socketpair(AF_UNIX, SOCK_STREAM, 0, s);
  write(s[1], "x", 1);
  change(s[1], EVFILT_READ, EV_ADD, 0);
  close(s[0]);
  check("the end, and no error", ended(next(2000), EVFILT_READ, 0) && reads(s[1], 0) == 0);
  close(s[1]);
}

static void state(void) {
  int s[2];
  puts("EVFILT_SOCK");
  if (!connected(s)) return;
  change(s[1], EVFILT_SOCK, EV_ADD, NOTE_DISCONNECTED);
  reset(s[0]);
  const struct kevent k = next(2000);
  check("NOTE_DISCONNECTED, and the error is its data",
        k.filter == EVFILT_SOCK && (k.fflags & NOTE_DISCONNECTED) && (k.flags & EV_EOF) && k.data == ECONNRESET);
  check("which stays pending", so_error(s[1]) == ECONNRESET);
  close(s[1]);
}

// An error that ends nothing is the program's to find.
static void datagram(void) {
  int s[2];
  puts("a datagram refused");
  if (!connected(s)) return;
  close(s[0]);
  close(s[1]);
  const int u = socket(AF_INET, SOCK_DGRAM, 0);
  connect(u, (struct sockaddr*)&at, sizeof at);
  change(u, EVFILT_READ, EV_ADD, 0);
  write(u, "x", 1);
  const struct kevent k = next(2000);
  check("ready, no end", k.filter == EVFILT_READ && k.fflags == 0);
  check("the read tells the error", reads(u, 2) == -ECONNREFUSED);
  close(u);
}

static volatile sig_atomic_t pipes;
static void on_pipe(int sig) {
  (void)sig;
  ++pipes;
}

static int writes(int fd, int how) {
  struct iovec v = {"x", 1};
  errno = 0;
  struct msghdr m = {0};
  m.msg_iov = &v;
  m.msg_iovlen = 1;
  const long n = how == 0   ? write(fd, "x", 1)
                 : how == 1 ? writev(fd, &v, 1)
                 : how == 2 ? send(fd, "x", 1, MSG_NOSIGNAL)
                 : how == 3 ? send(fd, "x", 1, 0)
                            : sendmsg(fd, &m, 0);
  return n < 0 ? -errno : (int)n;
}

static void write_after(int how, int quiet, const char* name) {
  int s[2], on = -1;
  socklen_t len = sizeof on;
  printf("%s after a reset\n", name);
  if (!connected(s)) return;
  check("SO_NOSIGPIPE is off", !getsockopt(s[1], SOL_SOCKET, SO_NOSIGPIPE, &on, &len) && on == 0);
  if (quiet) {
    on = 1;
    check("  turned on", !setsockopt(s[1], SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on) && fcntl(s[1], F_GETNOSIGPIPE) == 1);
  }
  const int signals = !quiet && how != 2;
  pipes = 0;
  reset(s[0]);
  usleep(50000);
  check("EPIPE", writes(s[1], how) == -EPIPE);
  check(signals ? "  and SIGPIPE" : "  and no SIGPIPE", pipes == signals);
  check("so is the next", writes(s[1], how) == -EPIPE && pipes == 2 * signals);
  change(s[1], EVFILT_READ, EV_ADD, 0);
  check("the event still tells ECONNRESET", ended(next(2000), EVFILT_READ, ECONNRESET));
  check("and a read takes it", reads(s[1], 0) == -ECONNRESET && reads(s[1], 0) == 0);
  close(s[1]);
}

static void no_signal(void) {
  int s[2], on = 1;
  socklen_t len = sizeof on;
  puts("SO_NOSIGPIPE");
  for (int quiet = 0; quiet < 2; ++quiet) {
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    if (quiet) check("set by fcntl", fcntl(s[1], F_SETNOSIGPIPE, 1) == 0);
    close(s[0]);
    pipes = 0;
    check(quiet ? "a local socket with it: no SIGPIPE" : "a local socket: SIGPIPE",
          writes(s[1], 0) == -EPIPE && writes(s[1], 1) == -EPIPE && pipes == (quiet ? 0 : 2));
    close(s[1]);
  }
  const int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
  at.sin_port = 0;
  setsockopt(l, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
  bind(l, (struct sockaddr*)&at, sizeof at);
  listen(l, 1);
  len = sizeof at;
  getsockname(l, (struct sockaddr*)&at, &len);
  connect(c, (struct sockaddr*)&at, sizeof at);
  const int a = accept(l, NULL, NULL);
  on = 0;
  len = sizeof on;
  check("an accepted socket has its listener's", !getsockopt(a, SOL_SOCKET, SO_NOSIGPIPE, &on, &len) && on == 1);
  close(a);
  close(c);
  close(l);
}

// The descriptor as another process gets it, over a local socket.
static int passed(int fd) {
  int s[2], got = -1;
  char room[CMSG_SPACE(sizeof got)], byte = 'x';
  struct iovec v = {&byte, 1};
  struct msghdr m = {0};
  socketpair(AF_UNIX, SOCK_STREAM, 0, s);
  m.msg_iov = &v;
  m.msg_iovlen = 1;
  m.msg_control = room;
  m.msg_controllen = sizeof room;
  struct cmsghdr* c = CMSG_FIRSTHDR(&m);
  c->cmsg_len = CMSG_LEN(sizeof fd);
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  memcpy(CMSG_DATA(c), &fd, sizeof fd);
  if (sendmsg(s[0], &m, 0) == 1 && recvmsg(s[1], &m, 0) == 1 && (c = CMSG_FIRSTHDR(&m)))
    memcpy(&got, CMSG_DATA(c), sizeof got);
  close(s[0]);
  close(s[1]);
  close(fd);
  return got;
}

static void sends(void) {
  int s[2];
  puts("send and sendmsg");
  for (int quiet = 0; quiet < 2; ++quiet) {
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    if (quiet) fcntl(s[1], F_SETNOSIGPIPE, 1);
    s[1] = passed(s[1]);
    check(quiet ? "a passed socket keeps SO_NOSIGPIPE" : "a passed socket has none of its own",
          fcntl(s[1], F_GETNOSIGPIPE) == quiet);
    close(s[0]);
    pipes = 0;
    check(quiet ? "  no SIGPIPE" : "  SIGPIPE for both",
          writes(s[1], 3) == -EPIPE && writes(s[1], 4) == -EPIPE && pipes == (quiet ? 0 : 2));
    check("  none with MSG_NOSIGNAL", writes(s[1], 2) == -EPIPE && pipes == (quiet ? 0 : 2));
    close(s[1]);
  }
  const int fresh = socket(AF_INET, SOCK_STREAM, 0);
  pipes = 0;
  check("ENOTCONN before a connection, and no signal",
        writes(fresh, 3) == -ENOTCONN && writes(fresh, 4) == -ENOTCONN && !pipes);
  shutdown(fresh, SHUT_WR);
  close(fresh);
  if (!connected(s)) return;
  shutdown(s[1], SHUT_WR);
  check("EPIPE and SIGPIPE after shutdown", writes(s[1], 3) == -EPIPE && pipes == 1);
  close(s[0]);
  close(s[1]);
}

int main(void) {
  kq = kqueue();
  signal(SIGPIPE, on_pipe);
  alarm(30);
  a_reset(EVFILT_READ, 0, "EVFILT_READ");
  a_reset(EVFILT_READ, EV_CLEAR, "EVFILT_READ with EV_CLEAR");
  a_reset(EVFILT_WRITE, 0, "EVFILT_WRITE");
  read_after(0, "read");
  read_after(1, "readv");
  read_after(2, "recv");
  read_after(3, "recvmsg");
  refused();
  no_error();
  state();
  datagram();
  write_after(0, 0, "write");
  write_after(1, 0, "writev");
  write_after(0, 1, "write with SO_NOSIGPIPE");
  write_after(1, 1, "writev with SO_NOSIGPIPE");
  write_after(2, 0, "send with MSG_NOSIGNAL");
  write_after(3, 0, "send");
  write_after(4, 0, "sendmsg");
  write_after(3, 1, "send with SO_NOSIGPIPE");
  no_signal();
  sends();
  printf("kqsockerr: %d failed\n", bad);
  if (!bad) puts("done");
  return bad != 0;
}
