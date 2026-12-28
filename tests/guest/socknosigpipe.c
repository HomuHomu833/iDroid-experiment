// SPDX-License-Identifier: GPL-3.0-or-later

// Guest test for socket F_SETNOSIGPIPE / F_GETNOSIGPIPE and SO_NOSIGPIPE:
// SwiftNIO sets F_SETNOSIGPIPE / SO_NOSIGPIPE on sockets and writes with write/writev.
// Verify broken TCP and AF_UNIX sockets, dup/fork/F_SETFL/FIONBIO preservation,
// accept() inheritance, and EINVAL on regular files/directories.
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int get_so(int fd) {
  int v = -1;
  socklen_t len = sizeof v;
  assert(getsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &v, &len) == 0 && len == sizeof v);
  return v;
}

static void set_so(int fd, int v) {
  assert(setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &v, sizeof v) == 0);
}

static int make_tcp_pair(int* cli, int* srv, int listen_nosig) {
  int l = socket(AF_INET, SOCK_STREAM, 0);
  if (l < 0) return -1;
  if (listen_nosig == 1) set_so(l, 1);
  else if (listen_nosig == 2) assert(fcntl(l, F_SETNOSIGPIPE, 1) == 0);
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t alen = sizeof a;
  assert(bind(l, (struct sockaddr*)&a, sizeof a) == 0);
  assert(listen(l, 4) == 0);
  assert(getsockname(l, (struct sockaddr*)&a, &alen) == 0);
  *cli = socket(AF_INET, SOCK_STREAM, 0);
  assert(*cli >= 0);
  assert(connect(*cli, (struct sockaddr*)&a, sizeof a) == 0);
  *srv = accept(l, NULL, NULL);
  close(l);
  assert(*srv >= 0);
  return 0;
}

static void expect_sigpipe(void (*fn)(void)) {
  fflush(stdout);
  pid_t pid = fork();
  assert(pid >= 0);
  if (pid == 0) {
    signal(SIGPIPE, SIG_DFL);
    fn();
    _exit(0);
  }
  int st = 0;
  assert(waitpid(pid, &st, 0) == pid);
  assert(WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE);
}

static void broken_unix_default_write(void) {
  int sp[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
  close(sp[1]);
  char c = 'a';
  (void)write(sp[0], &c, 1);
}

static void broken_unix_default_send(void) {
  int sp[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
  close(sp[1]);
  char c = 'a';
  (void)send(sp[0], &c, 1, 0);
}

static void broken_tcp_default_writev(void) {
  int c, s;
  make_tcp_pair(&c, &s, 0);
  assert(shutdown(c, SHUT_WR) == 0);
  char b = 'z';
  struct iovec v = {&b, 1};
  (void)writev(c, &v, 1);
}

static void broken_unix_dgram_default_write(void) {
  int sp[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
  assert(shutdown(sp[0], SHUT_WR) == 0);
  char b = 'd';
  (void)write(sp[0], &b, 1);
}

static void broken_unix_dgram_default_writev(void) {
  int sp[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
  assert(shutdown(sp[0], SHUT_WR) == 0);
  char b = 'd';
  struct iovec v = {&b, 1};
  (void)writev(sp[0], &v, 1);
}

static void broken_unix_dgram_default_send(void) {
  int sp[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
  assert(shutdown(sp[0], SHUT_WR) == 0);
  char b = 'd';
  (void)send(sp[0], &b, 1, 0);
}

static void broken_unix_dgram_default_sendmsg(void) {
  int sp[2];
  assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
  assert(shutdown(sp[0], SHUT_WR) == 0);
  char b = 'd';
  struct iovec v = {&b, 1};
  struct msghdr mh;
  memset(&mh, 0, sizeof mh);
  mh.msg_iov = &v;
  mh.msg_iovlen = 1;
  (void)sendmsg(sp[0], &mh, 0);
}

static void test_unconnected_tcp_enotconn(int fd) {
  char buf[4] = "abc";
  struct iovec v[2] = {{buf, 1}, {buf + 1, 2}};
  struct msghdr mh;
  memset(&mh, 0, sizeof mh);
  mh.msg_iov = v;
  mh.msg_iovlen = 2;

  errno = 0;
  assert(write(fd, buf, 3) == -1 && errno == ENOTCONN);
  errno = 0;
  assert(writev(fd, v, 2) == -1 && errno == ENOTCONN);
  errno = 0;
  assert(send(fd, buf, 3, 0) == -1 && errno == ENOTCONN);
  errno = 0;
  assert(sendto(fd, buf, 3, 0, NULL, 0) == -1 && errno == ENOTCONN);
  errno = 0;
  assert(sendmsg(fd, &mh, 0) == -1 && errno == ENOTCONN);
}

static void test_interop_and_preservation(int domain, int type) {
  int fd = socket(domain, type, 0);
  assert(fd >= 0);
  int alias = dup(fd);
  assert(alias >= 0);

  assert(fcntl(fd, F_GETNOSIGPIPE) == 0);
  assert(get_so(fd) == 0);

  assert(fcntl(fd, F_SETNOSIGPIPE, 1) == 0);
  assert(fcntl(fd, F_GETNOSIGPIPE) == 1);
  assert(fcntl(alias, F_GETNOSIGPIPE) == 1);
  assert(get_so(fd) == 1);
  assert(get_so(alias) == 1);

  assert(fcntl(alias, F_SETFL, O_NONBLOCK) == 0);
  assert(fcntl(fd, F_GETNOSIGPIPE) == 1 && get_so(fd) == 1);
  int off = 0;
  assert(ioctl(alias, FIONBIO, &off) == 0);
  assert(fcntl(fd, F_GETNOSIGPIPE) == 1 && get_so(fd) == 1);

  // Fork shares the open file description flag.
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    assert(fcntl(fd, F_GETNOSIGPIPE) == 1 && get_so(fd) == 1);
    set_so(fd, 0);
    _exit(0);
  }
  int st = 0;
  assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  assert(fcntl(fd, F_GETNOSIGPIPE) == 0 && get_so(fd) == 0);

  set_so(alias, 5);
  assert(fcntl(fd, F_GETNOSIGPIPE) == 1 && get_so(fd) == 1);
  assert(fcntl(fd, F_SETNOSIGPIPE, 0) == 0);
  assert(fcntl(alias, F_GETNOSIGPIPE) == 0 && get_so(alias) == 0);

  close(alias);
  close(fd);
}

static void test_broken_socket_epipe(int fd) {
  char buf[4] = "abc";
  struct iovec v[2] = {{buf, 1}, {buf + 1, 2}};
  struct msghdr mh;
  memset(&mh, 0, sizeof mh);
  mh.msg_iov = v;
  mh.msg_iovlen = 2;

  errno = 0;
  assert(write(fd, buf, 3) == -1 && errno == EPIPE);
  errno = 0;
  assert(writev(fd, v, 2) == -1 && errno == EPIPE);
  errno = 0;
  assert(send(fd, buf, 3, 0) == -1 && errno == EPIPE);
  errno = 0;
  assert(sendto(fd, buf, 3, 0, NULL, 0) == -1 && errno == EPIPE);
  errno = 0;
  assert(sendmsg(fd, &mh, 0) == -1 && errno == EPIPE);
}

int main(void) {
  signal(SIGPIPE, SIG_DFL);

  test_interop_and_preservation(AF_INET, SOCK_STREAM);
  test_interop_and_preservation(AF_INET, SOCK_DGRAM);
  test_interop_and_preservation(AF_UNIX, SOCK_STREAM);
  test_interop_and_preservation(AF_UNIX, SOCK_DGRAM);

  // Broken AF_UNIX stream socket with F_SETNOSIGPIPE and SO_NOSIGPIPE (set before peer close).
  {
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    assert(fcntl(sp[0], F_SETNOSIGPIPE, 1) == 0);
    close(sp[1]);
    test_broken_socket_epipe(sp[0]);
    close(sp[0]);

    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    set_so(sp[0], 1);
    close(sp[1]);
    test_broken_socket_epipe(sp[0]);
    close(sp[0]);
  }

  // Broken TCP socket (shutdown(SHUT_WR)) with F_SETNOSIGPIPE and SO_NOSIGPIPE.
  {
    int c, s;
    make_tcp_pair(&c, &s, 0);
    assert(shutdown(c, SHUT_WR) == 0);
    assert(fcntl(c, F_SETNOSIGPIPE, 1) == 0);
    test_broken_socket_epipe(c);
    assert(fcntl(c, F_SETNOSIGPIPE, 0) == 0);
    set_so(c, 1);
    test_broken_socket_epipe(c);
    close(c);
    close(s);
  }

  // accept() inherits listener's SO_NOSIGPIPE / F_SETNOSIGPIPE.
  {
    int c, s;
    make_tcp_pair(&c, &s, 1);
    assert(fcntl(s, F_GETNOSIGPIPE) == 1 && get_so(s) == 1);
    close(c);
    close(s);

    make_tcp_pair(&c, &s, 2);
    assert(fcntl(s, F_GETNOSIGPIPE) == 1 && get_so(s) == 1);
    close(c);
    close(s);
  }

  // Default SO_NOSIGPIPE=0 with MSG_NOSIGNAL suppresses SIGPIPE on send/sendto/sendmsg.
  {
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    close(sp[1]);
    char b = 'm';
    struct iovec v = {&b, 1};
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &v;
    mh.msg_iovlen = 1;
    errno = 0;
    assert(send(sp[0], &b, 1, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    errno = 0;
    assert(sendto(sp[0], &b, 1, MSG_NOSIGNAL, NULL, 0) == -1 && errno == EPIPE);
    errno = 0;
    assert(sendmsg(sp[0], &mh, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    close(sp[0]);
  }

  // Never-connected and listening TCP sockets return ENOTCONN without SIGPIPE.
  {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    test_unconnected_tcp_enotconn(fd);
    set_so(fd, 1);
    test_unconnected_tcp_enotconn(fd);
    close(fd);

    int l = socket(AF_INET, SOCK_STREAM, 0);
    assert(l >= 0);
    struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(l, (struct sockaddr*)&a, sizeof a) == 0);
    assert(listen(l, 4) == 0);
    test_unconnected_tcp_enotconn(l);
    close(l);
  }

  // AF_UNIX SOCK_DGRAM after shutdown(SHUT_WR): SO_NOSIGPIPE/MSG_NOSIGNAL return EPIPE,
  // default raises SIGPIPE across write/writev/send/sendmsg, and SIG_IGN / blocked SIGPIPE
  // preserve EPIPE (with SIGPIPE pending when blocked).
  {
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
    assert(shutdown(sp[0], SHUT_WR) == 0);
    char b = 'd';
    errno = 0;
    assert(send(sp[0], &b, 1, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    set_so(sp[0], 1);
    test_broken_socket_epipe(sp[0]);
    set_so(sp[0], 0);
    signal(SIGPIPE, SIG_IGN);
    test_broken_socket_epipe(sp[0]);
    signal(SIGPIPE, SIG_DFL);
    sigset_t set, old, pend;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    assert(sigprocmask(SIG_BLOCK, &set, &old) == 0);
    errno = 0;
    assert(send(sp[0], &b, 1, 0) == -1 && errno == EPIPE);
    sigemptyset(&pend);
    assert(sigpending(&pend) == 0 && sigismember(&pend, SIGPIPE));
    int sig = 0;
    assert(sigwait(&set, &sig) == 0 && sig == SIGPIPE);
    assert(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
    close(sp[0]);
    close(sp[1]);
  }

  // Default SO_NOSIGPIPE=0 raises SIGPIPE on broken socket write/writev/send/sendmsg.
  expect_sigpipe(broken_unix_default_write);
  expect_sigpipe(broken_unix_default_send);
  expect_sigpipe(broken_tcp_default_writev);
  expect_sigpipe(broken_unix_dgram_default_write);
  expect_sigpipe(broken_unix_dgram_default_writev);
  expect_sigpipe(broken_unix_dgram_default_send);
  expect_sigpipe(broken_unix_dgram_default_sendmsg);

  // Regular files and directories return EINVAL for F_SETNOSIGPIPE / F_GETNOSIGPIPE in ikernel.
  {
    char tmpl[] = "/tmp/socknosigpipe.XXXXXX";
    int f = mkstemp(tmpl);
    assert(f >= 0);
    unlink(tmpl);
    errno = 0;
    assert(fcntl(f, F_GETNOSIGPIPE) == -1 && errno == EINVAL);
    errno = 0;
    assert(fcntl(f, F_SETNOSIGPIPE, 1) == -1 && errno == EINVAL);
    close(f);

    int d = open("/tmp", O_RDONLY);
    assert(d >= 0);
    errno = 0;
    assert(fcntl(d, F_GETNOSIGPIPE) == -1 && errno == EINVAL);
    errno = 0;
    assert(fcntl(d, F_SETNOSIGPIPE, 1) == -1 && errno == EINVAL);
    close(d);
  }

  puts("done");
  return 0;
}
