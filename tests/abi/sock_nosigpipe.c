// SPDX-License-Identifier: GPL-3.0-or-later

// Socket F_SETNOSIGPIPE / F_GETNOSIGPIPE and SO_NOSIGPIPE interop, accept() inheritance,
// broken TCP and AF_UNIX stream write/writev/send/sendto/sendmsg behavior, concurrent flag
// updates across fork, and external SIGPIPE preservation.
#include "abi.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>

static int get_so(int fd, socklen_t cap, socklen_t* out_len, int* out_val, int* out_err) {
  int val = 0x5a5a5a5a;
  socklen_t len = cap;
  errno = 0;
  int r = getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &val, &len);
  if (out_err) *out_err = r ? errno : 0;
  if (out_len) *out_len = len;
  if (out_val) *out_val = val;
  return r;
}

static void check_socket_kind(const char* tag, int domain, int type) {
  int fd = socket(domain, type, 0);
  if (fd < 0) _exit(1);
  int alias = dup(fd);
  if (alias < 0) _exit(2);

  char key[96];
  int val = -1, err = 0;
  socklen_t len = 0;

  snprintf(key, sizeof key, "%s init", tag);
  get_so(fd, sizeof val, &len, &val, &err);
  REC(key, "fg=%d so=%d len=%u", fcntl(fd, F_GETNOSIGPIPE), val, len);

  int r = fcntl(fd, F_SETNOSIGPIPE, 1);
  int s_val = -1, a_val = -1;
  get_so(fd, sizeof s_val, NULL, &s_val, NULL);
  get_so(alias, sizeof a_val, NULL, &a_val, NULL);
  snprintf(key, sizeof key, "%s after F_SET(1)", tag);
  REC(key, "r=%d fg=%d dup_fg=%d so=%d dup_so=%d", r, fcntl(fd, F_GETNOSIGPIPE),
      fcntl(alias, F_GETNOSIGPIPE), s_val, a_val);

  int r_setfl = fcntl(alias, F_SETFL, O_NONBLOCK);
  int off = 0;
  int r_bio = ioctl(alias, FIONBIO, &off);
  get_so(fd, sizeof s_val, NULL, &s_val, NULL);
  snprintf(key, sizeof key, "%s after F_SETFL+FIONBIO", tag);
  REC(key, "setfl=%d bio=%d fg=%d so=%d", r_setfl, r_bio, fcntl(fd, F_GETNOSIGPIPE), s_val);

  r = fcntl(alias, F_SETNOSIGPIPE, 0);
  get_so(fd, sizeof s_val, NULL, &s_val, NULL);
  snprintf(key, sizeof key, "%s after F_SET(0)", tag);
  REC(key, "r=%d fg=%d so=%d", r, fcntl(fd, F_GETNOSIGPIPE), s_val);

  int one = 1, five = 5, neg = -1, zero = 0;
  int rs1 = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
  get_so(alias, sizeof a_val, NULL, &a_val, NULL);
  snprintf(key, sizeof key, "%s after SO(1)", tag);
  REC(key, "r=%d fg=%d dup_fg=%d dup_so=%d", rs1, fcntl(fd, F_GETNOSIGPIPE),
      fcntl(alias, F_GETNOSIGPIPE), a_val);

  int rs5 = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &five, sizeof five);
  get_so(fd, sizeof s_val, NULL, &s_val, NULL);
  int rsn = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &neg, sizeof neg);
  int n_val = -1;
  get_so(fd, sizeof n_val, NULL, &n_val, NULL);
  snprintf(key, sizeof key, "%s after SO(5) and SO(-1)", tag);
  REC(key, "r5=%d v5=%d rn=%d vn=%d fg=%d", rs5, s_val, rsn, n_val, fcntl(fd, F_GETNOSIGPIPE));

  // Verify F_SETNOSIGPIPE uses a 32-bit int argument (low 32 bits == 0 clears it).
  r = fcntl(fd, F_SETNOSIGPIPE, (long)0x100000000LL);
  get_so(fd, sizeof s_val, NULL, &s_val, NULL);
  snprintf(key, sizeof key, "%s after F_SET(1<<32)", tag);
  REC(key, "r=%d fg=%d so=%d", r, fcntl(fd, F_GETNOSIGPIPE), s_val);

  // Set back to 1 and clear via setsockopt(0).
  setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
  int rs0 = setsockopt(alias, SOL_SOCKET, SO_NOSIGPIPE, &zero, sizeof zero);
  get_so(fd, sizeof s_val, NULL, &s_val, NULL);
  snprintf(key, sizeof key, "%s after SO(0)", tag);
  REC(key, "r=%d fg=%d so=%d", rs0, fcntl(fd, F_GETNOSIGPIPE), s_val);

  close(alias);
  close(fd);
}

static void check_optlen_and_closed(void) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) _exit(1);
  int one = 1;
  errno = 0;
  int r = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 2);
  REC("unix set len=2", "r=%d errno=%d", r, r ? errno : 0);
  errno = 0;
  r = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 0);
  REC("unix set len=0", "r=%d errno=%d", r, r ? errno : 0);
  int two_ints[2] = {1, 0};
  errno = 0;
  r = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, two_ints, sizeof two_ints);
  REC("unix set len=8", "r=%d errno=%d fg=%d", r, r ? errno : 0, fcntl(fd, F_GETNOSIGPIPE));
  errno = 0;
  r = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, NULL, sizeof one);
  REC("unix set NULL", "r=%d errno=%d", r, r ? errno : 0);

  uint8_t buf[8];
  memset(buf, 0xaa, sizeof buf);
  socklen_t len = 2;
  errno = 0;
  r = getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, buf, &len);
  REC("unix get len=2", "r=%d errno=%d len=%u b0=%u b1=%u", r, r ? errno : 0, len, buf[0], buf[1]);
  len = 0;
  errno = 0;
  r = getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, buf, &len);
  REC("unix get len=0", "r=%d errno=%d len=%u", r, r ? errno : 0, len);
  len = 8;
  int val = -1;
  errno = 0;
  r = getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &val, &len);
  REC("unix get len=8", "r=%d errno=%d len=%u val=%d", r, r ? errno : 0, len, val);

  close(fd);
  errno = 0;
  r = fcntl(fd, F_GETNOSIGPIPE);
  REC("closed F_GETNOSIGPIPE", "r=%d errno=%d", r, r < 0 ? errno : 0);
  errno = 0;
  r = fcntl(fd, F_SETNOSIGPIPE, 1);
  REC("closed F_SETNOSIGPIPE", "r=%d errno=%d", r, r < 0 ? errno : 0);
}

static int tcp_pair(int* cli, int* srv, int listen_mode) {
  int l = socket(AF_INET, SOCK_STREAM, 0);
  if (l < 0) return -1;
  if (listen_mode == 1) {
    int one = 1;
    if (setsockopt(l, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)) return -1;
  } else if (listen_mode == 2) {
    if (fcntl(l, F_SETNOSIGPIPE, 1)) return -1;
  }
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t alen = sizeof a;
  if (bind(l, (struct sockaddr*)&a, sizeof a) || listen(l, 4) ||
      getsockname(l, (struct sockaddr*)&a, &alen)) {
    close(l);
    return -1;
  }
  *cli = socket(AF_INET, SOCK_STREAM, 0);
  if (*cli < 0 || connect(*cli, (struct sockaddr*)&a, sizeof a)) {
    close(l);
    return -1;
  }
  *srv = accept(l, NULL, NULL);
  close(l);
  return *srv < 0 ? -1 : 0;
}

static void check_accept_inherit(void) {
  const char* labels[3] = {"accept default", "accept from SO(1)", "accept from F_SET(1)"};
  for (int mode = 0; mode < 3; ++mode) {
    int c = -1, s = -1;
    if (tcp_pair(&c, &s, mode) != 0) _exit(1);
    int val = -1;
    get_so(s, sizeof val, NULL, &val, NULL);
    REC(labels[mode], "fg=%d so=%d", fcntl(s, F_GETNOSIGPIPE), val);
    close(c);
    close(s);
  }

  // Listener sets SO_NOSIGPIPE=1, queues an incoming connection, then clears
  // SO_NOSIGPIPE=0 before accept(). XNU snapshots SOF_NOSIGPIPE in sonewconn.
  int l = socket(AF_INET, SOCK_STREAM, 0);
  if (l < 0) _exit(2);
  int one = 1, zero = 0;
  if (setsockopt(l, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)) _exit(3);
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t alen = sizeof a;
  if (bind(l, (struct sockaddr*)&a, sizeof a) || listen(l, 4) ||
      getsockname(l, (struct sockaddr*)&a, &alen))
    _exit(4);
  int c = socket(AF_INET, SOCK_STREAM, 0);
  if (c < 0 || connect(c, (struct sockaddr*)&a, sizeof a)) _exit(5);
  struct pollfd pfd = {.fd = l, .events = POLLIN};
  if (poll(&pfd, 1, 5000) != 1 || !(pfd.revents & POLLIN)) _exit(6);
  if (setsockopt(l, SOL_SOCKET, SO_NOSIGPIPE, &zero, sizeof zero)) _exit(7);
  int s = accept(l, NULL, NULL);
  if (s < 0) _exit(8);
  int val = -1;
  get_so(s, sizeof val, NULL, &val, NULL);
  REC("accept queued before clear", "fg=%d so=%d", fcntl(s, F_GETNOSIGPIPE), val);
  close(c);
  close(s);
  close(l);
}

static void record_five_ops(const char* prefix, int fd) {
  char byte = 'x';
  struct iovec iov = {&byte, 1};
  struct msghdr mh;
  memset(&mh, 0, sizeof mh);
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;

  char key[96];
  ssize_t n;

  errno = 0;
  n = write(fd, &byte, 1);
  snprintf(key, sizeof key, "%s write", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);

  errno = 0;
  n = writev(fd, &iov, 1);
  snprintf(key, sizeof key, "%s writev", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);

  errno = 0;
  n = send(fd, &byte, 1, 0);
  snprintf(key, sizeof key, "%s send", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);

  errno = 0;
  n = sendto(fd, &byte, 1, 0, NULL, 0);
  snprintf(key, sizeof key, "%s sendto", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);

  errno = 0;
  n = sendmsg(fd, &mh, 0);
  snprintf(key, sizeof key, "%s sendmsg", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);
}

static void broken_unix(void) {
  signal(SIGPIPE, SIG_DFL);
  // Real peer close with F_SETNOSIGPIPE(1) set before disconnect.
  int sp1[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp1)) _exit(1);
  if (fcntl(sp1[0], F_SETNOSIGPIPE, 1)) _exit(2);
  close(sp1[1]);
  record_five_ops("unix F_SET(1)", sp1[0]);
  close(sp1[0]);

  // Real peer close with SO_NOSIGPIPE(1) set before disconnect.
  int sp2[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp2)) _exit(3);
  int one = 1;
  if (setsockopt(sp2[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)) _exit(4);
  close(sp2[1]);
  record_five_ops("unix SO(1)", sp2[0]);
  close(sp2[0]);

  // Toggle on and off after shutdown(SHUT_WR), then write raises SIGPIPE.
  int sp3[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp3)) _exit(5);
  if (shutdown(sp3[0], SHUT_WR)) _exit(6);
  if (fcntl(sp3[0], F_SETNOSIGPIPE, 1)) _exit(7);
  if (fcntl(sp3[0], F_SETNOSIGPIPE, 0)) _exit(8);
  char byte = 'x';
  (void)write(sp3[0], &byte, 1);
}

static void broken_unix_writev_sig(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) _exit(1);
  close(sp[1]);
  char byte = 'x';
  struct iovec iov = {&byte, 1};
  (void)writev(sp[0], &iov, 1);
}

static void broken_unix_send_sig(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) _exit(1);
  close(sp[1]);
  char byte = 'x';
  (void)send(sp[0], &byte, 1, 0);
}

static void broken_unix_sendmsg_sig(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) _exit(1);
  close(sp[1]);
  char byte = 'x';
  struct iovec iov = {&byte, 1};
  struct msghdr mh;
  memset(&mh, 0, sizeof mh);
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  (void)sendmsg(sp[0], &mh, 0);
}

static void broken_tcp(void) {
  signal(SIGPIPE, SIG_DFL);
  int c = -1, s = -1;
  if (tcp_pair(&c, &s, 0)) _exit(1);
  if (shutdown(c, SHUT_WR)) _exit(2);
  if (fcntl(c, F_SETNOSIGPIPE, 1)) _exit(3);
  record_five_ops("tcp F_SET(1)", c);
  if (fcntl(c, F_SETNOSIGPIPE, 0)) _exit(4);
  int one = 1;
  if (setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)) _exit(5);
  record_five_ops("tcp SO(1)", c);
  int zero = 0;
  if (setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &zero, sizeof zero)) _exit(6);
  char byte = 'x';
  (void)write(c, &byte, 1);
}

static void broken_tcp_send_sig(void) {
  signal(SIGPIPE, SIG_DFL);
  int c = -1, s = -1;
  if (tcp_pair(&c, &s, 0)) _exit(1);
  if (shutdown(c, SHUT_WR)) _exit(2);
  char byte = 'x';
  (void)send(c, &byte, 1, 0);
}

static void record_msg_nosignal_ops(const char* prefix, int fd) {
  char byte = 'x';
  struct iovec iov = {&byte, 1};
  struct msghdr mh;
  memset(&mh, 0, sizeof mh);
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;

  char key[96];
  ssize_t n;

  errno = 0;
  n = send(fd, &byte, 1, MSG_NOSIGNAL);
  snprintf(key, sizeof key, "%s send", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);

  errno = 0;
  n = sendto(fd, &byte, 1, MSG_NOSIGNAL, NULL, 0);
  snprintf(key, sizeof key, "%s sendto", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);

  errno = 0;
  n = sendmsg(fd, &mh, MSG_NOSIGNAL);
  snprintf(key, sizeof key, "%s sendmsg", prefix);
  REC(key, "%zd errno %d", n, n < 0 ? errno : 0);
}

static void broken_msg_nosignal(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) _exit(1);
  close(sp[1]);
  record_msg_nosignal_ops("unix MSG_NOSIGNAL", sp[0]);
  close(sp[0]);

  int c = -1, s = -1;
  if (tcp_pair(&c, &s, 0)) _exit(2);
  if (shutdown(c, SHUT_WR)) _exit(3);
  record_msg_nosignal_ops("tcp MSG_NOSIGNAL", c);
  close(c);
  close(s);
}

static void broken_unix_dgram_nosig(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp)) _exit(1);
  if (shutdown(sp[0], SHUT_WR)) _exit(2);
  record_msg_nosignal_ops("unix dgram MSG_NOSIGNAL", sp[0]);
  int one = 1;
  if (setsockopt(sp[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)) _exit(3);
  record_five_ops("unix dgram SO(1)", sp[0]);
  int zero = 0;
  if (setsockopt(sp[0], SOL_SOCKET, SO_NOSIGPIPE, &zero, sizeof zero)) _exit(4);
  char byte = 'x';
  (void)write(sp[0], &byte, 1);
}

static void broken_unix_dgram_send_sig(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp)) _exit(1);
  if (shutdown(sp[0], SHUT_WR)) _exit(2);
  char byte = 'x';
  (void)send(sp[0], &byte, 1, 0);
}

static void broken_unix_dgram_writev_sig(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp)) _exit(1);
  if (shutdown(sp[0], SHUT_WR)) _exit(2);
  char byte = 'x';
  struct iovec iov = {&byte, 1};
  (void)writev(sp[0], &iov, 1);
}

static void broken_unix_dgram_sendmsg_sig(void) {
  signal(SIGPIPE, SIG_DFL);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp)) _exit(1);
  if (shutdown(sp[0], SHUT_WR)) _exit(2);
  char byte = 'x';
  struct iovec iov = {&byte, 1};
  struct msghdr mh;
  memset(&mh, 0, sizeof mh);
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  (void)sendmsg(sp[0], &mh, 0);
}

static void broken_unix_dgram_sig_ign_and_blocked(void) {
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp)) _exit(1);
  if (shutdown(sp[0], SHUT_WR)) _exit(2);
  signal(SIGPIPE, SIG_IGN);
  record_five_ops("unix dgram SIG_IGN", sp[0]);

  signal(SIGPIPE, SIG_DFL);
  sigset_t set, pend;
  sigemptyset(&set);
  sigaddset(&set, SIGPIPE);
  if (sigprocmask(SIG_BLOCK, &set, NULL)) _exit(3);
  char byte = 'x';
  errno = 0;
  ssize_t n = send(sp[0], &byte, 1, 0);
  int err = n < 0 ? errno : 0;
  sigemptyset(&pend);
  if (sigpending(&pend)) _exit(4);
  REC("unix dgram blocked send", "%zd errno %d pending=%d", n, err,
      sigismember(&pend, SIGPIPE) ? 1 : 0);
  close(sp[0]);
  close(sp[1]);
}

static void fresh_tcp_unconnected(void) {
  signal(SIGPIPE, SIG_DFL);
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) _exit(1);
  record_five_ops("fresh tcp4 SO(0)", fd);
  int one = 1;
  if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)) _exit(2);
  record_five_ops("fresh tcp4 SO(1)", fd);
  close(fd);

  int lfd = socket(AF_INET, SOCK_STREAM, 0);
  if (lfd < 0) _exit(3);
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(lfd, (struct sockaddr*)&a, sizeof a) || listen(lfd, 4)) _exit(4);
  record_five_ops("listen tcp4 SO(0)", lfd);
  close(lfd);

  int fd6 = socket(AF_INET6, SOCK_STREAM, 0);
  if (fd6 < 0) _exit(5);
  record_five_ops("fresh tcp6 SO(0)", fd6);
  close(fd6);
}

static void concurrent_flags(void) {
  int sp[2], start[2], done[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) || pipe(start) || pipe(done)) _exit(1);
  pid_t child = fork();
  if (child < 0) _exit(2);
  char c = 0;
  if (!child) {
    close(start[1]);
    close(done[0]);
    int alias = dup(sp[0]);
    while (read(start[0], &c, 1) == 1) {
      int on = 1;
      if (c ? ioctl(alias, FIONBIO, &on) : fcntl(alias, F_SETFL, O_NONBLOCK)) _exit(3);
      if (write(done[1], &c, 1) != 1) _exit(4);
    }
    _exit(0);
  }
  close(start[0]);
  close(done[1]);
  for (int i = 0; i < 64; ++i) {
    c = (char)(i & 1);
    int zero = 0, one = 1;
    if (fcntl(sp[0], F_SETFL, 0) || setsockopt(sp[0], SOL_SOCKET, SO_NOSIGPIPE, &zero, sizeof zero))
      _exit(5);
    if (write(start[1], &c, 1) != 1) _exit(6);
    if ((i & 2) ? setsockopt(sp[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one)
                : fcntl(sp[0], F_SETNOSIGPIPE, 1))
      _exit(7);
    if (read(done[0], &c, 1) != 1) _exit(8);
    int fl = fcntl(sp[0], F_GETFL);
    int val = -1;
    get_so(sp[0], sizeof val, NULL, &val, NULL);
    if (fl < 0 || !(fl & O_NONBLOCK) || fcntl(sp[0], F_GETNOSIGPIPE) != 1 || val != 1) _exit(9);
  }
  close(start[1]);
  int st = 0;
  if (waitpid(child, &st, 0) != child || st) _exit(10);
}

static volatile sig_atomic_t got_sigpipe;
static void on_sigpipe(int sig) {
  (void)sig;
  got_sigpipe = 1;
}

static void external_sigpipe(void) {
  signal(SIGPIPE, on_sigpipe);
  sigset_t set, old;
  sigemptyset(&set);
  sigaddset(&set, SIGPIPE);
  if (sigprocmask(SIG_BLOCK, &set, &old)) _exit(1);
  int sp[2];
  char block[4096] = {0};
  int one = 1;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) ||
      setsockopt(sp[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one) ||
      fcntl(sp[0], F_SETFL, O_NONBLOCK))
    _exit(2);
  while (write(sp[0], block, sizeof block) > 0) {}
  if (errno != EAGAIN || fcntl(sp[0], F_SETFL, 0)) _exit(3);
  pid_t writer = getpid();
  pid_t reader = fork();
  if (reader < 0) _exit(4);
  if (!reader) {
    close(sp[0]);
    usleep(30000);
    if (kill(writer, SIGPIPE)) _exit(5);
    while (read(sp[1], block, sizeof block) > 0) {}
    _exit(0);
  }
  close(sp[1]);
  struct iovec v[] = {{block, 1}, {block, sizeof block - 1}};
  ssize_t n = writev(sp[0], v, 2);
  close(sp[0]);
  int st = 0;
  if (waitpid(reader, &st, 0) != reader || st) _exit(6);
  if (sigprocmask(SIG_SETMASK, &old, NULL)) _exit(7);
  REC("live socket writev", "%zd", n);
  REC("external signal", "%d", (int)got_sigpipe);
}

static void broken_unix_dgram_sig_caught(void) {
  got_sigpipe = 0;
  signal(SIGPIPE, on_sigpipe);
  int sp[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp)) _exit(1);
  if (shutdown(sp[0], SHUT_WR)) _exit(2);
  char byte = 'x';
  errno = 0;
  ssize_t n = send(sp[0], &byte, 1, 0);
  REC("unix dgram caught send", "%zd errno %d caught=%d", n, n < 0 ? errno : 0, (int)got_sigpipe);
  close(sp[0]);
  close(sp[1]);
}

int main(void) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;
  check_socket_kind("inet stream", AF_INET, SOCK_STREAM);
  check_socket_kind("inet dgram", AF_INET, SOCK_DGRAM);
  check_socket_kind("unix stream", AF_UNIX, SOCK_STREAM);
  check_socket_kind("unix dgram", AF_UNIX, SOCK_DGRAM);
  check_optlen_and_closed();
  check_accept_inherit();
  abi_child("fresh tcp unconnected", fresh_tcp_unconnected);
  abi_child("unix write after clear", broken_unix);
  abi_child("unix default writev", broken_unix_writev_sig);
  abi_child("unix default send", broken_unix_send_sig);
  abi_child("unix default sendmsg", broken_unix_sendmsg_sig);
  abi_child("tcp write after clear", broken_tcp);
  abi_child("tcp default send", broken_tcp_send_sig);
  abi_child("MSG_NOSIGNAL with SO(0)", broken_msg_nosignal);
  abi_child("unix dgram write after clear", broken_unix_dgram_nosig);
  abi_child("unix dgram default send", broken_unix_dgram_send_sig);
  abi_child("unix dgram default writev", broken_unix_dgram_writev_sig);
  abi_child("unix dgram default sendmsg", broken_unix_dgram_sendmsg_sig);
  abi_child("unix dgram SIG_IGN and blocked", broken_unix_dgram_sig_ign_and_blocked);
  abi_child("unix dgram caught SIGPIPE", broken_unix_dgram_sig_caught);
  abi_child("concurrent socket flags", concurrent_flags);
  abi_child("live socket external signal", external_sigpipe);
  ABI_END();
  return 0;
}
