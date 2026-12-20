// SPDX-License-Identifier: GPL-3.0-or-later

// sendfile in macOS mode, as XNU's uipc_syscalls.c answers it (SENDFILE is in macOS's
// configuration alone; iOS answers nosys, checked by nosys): a regular file to a connected
// stream socket, headers and trailers, what was sent written back whatever the outcome, the
// argument checks, and EPIPE with no SIGPIPE when the peer is gone.
// Run in macOS mode: build for arm64-apple-macos, put it in the Mac root and run it under a
// standalone ikernel (--root <mac root> --scratch DIR /private/tmp/.../sendfile). Not in
// scripts/test-guest.sh, whose tests run in iOS mode.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++failures;
}
static volatile sig_atomic_t pipes;
static void on_pipe(int sig) { (void)sig; ++pipes; }

struct iov { const void* base; unsigned long len; };
struct hdtr { struct iov* headers; int hdr_cnt; struct iov* trailers; int trl_cnt; };

static long sf(int fd, int s, long off, long long* len, struct hdtr* h, int flags) {
  return syscall(337, fd, s, off, len, h, flags);
}

int main(void) {
  char data[3000];
  for (unsigned i = 0; i < sizeof data; ++i) data[i] = (char)('a' + i % 26);
  const char* path = "/private/tmp/idroid-sendfile.src";
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
  check("source file", fd >= 0 && write(fd, data, sizeof data) == (long)sizeof data);
  int sv[2];
  check("stream pair", socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

  long long len = 100;
  char got[4000];
  check("a range: 0, all of it sent", sf(fd, sv[0], 10, &len, NULL, 0) == 0 && len == 100);
  check("a range: the bytes from the offset", read(sv[1], got, sizeof got) == 100 && !memcmp(got, data + 10, 100));

  len = 0;
  check("length 0: to the end of the file", sf(fd, sv[0], 2900, &len, NULL, 0) == 0 && len == 100);
  check("length 0: the file's last bytes", read(sv[1], got, sizeof got) == 100 && !memcmp(got, data + 2900, 100));

  struct iov head = {"H:", 2}, tail = {":T", 2};
  struct hdtr h = {&head, 1, &tail, 1};
  len = 5;
  check("headers and trailers count in what was sent", sf(fd, sv[0], 0, &len, &h, 0) == 0 && len == 9);
  check("headers, the range, trailers", read(sv[1], got, sizeof got) == 9 && !memcmp(got, "H:abcde:T", 9));

  len = 1;
  errno = 0;
  check("flags: EINVAL", sf(fd, sv[0], 0, &len, NULL, 1) == -1 && errno == EINVAL);
  errno = 0;
  check("negative offset: EINVAL", sf(fd, sv[0], -1, &len, NULL, 0) == -1 && errno == EINVAL);
  errno = 0;
  check("no length: EINVAL", sf(fd, sv[0], 0, NULL, NULL, 0) == -1 && errno == EINVAL);
  errno = 0;
  check("to a file: ENOTSOCK", sf(fd, fd, 0, &len, NULL, 0) == -1 && errno == ENOTSOCK);
  errno = 0;
  check("from a socket: ENOTSUP", sf(sv[1], sv[0], 0, &len, NULL, 0) == -1 && errno == ENOTSUP);
  int wo = open(path, O_WRONLY);
  errno = 0;
  check("from a write-only file: EBADF", sf(wo, sv[0], 0, &len, NULL, 0) == -1 && errno == EBADF);
  close(wo);
  int lone = socket(AF_INET, SOCK_STREAM, 0);
  errno = 0;
  check("unconnected: ENOTCONN", sf(fd, lone, 0, &len, NULL, 0) == -1 && errno == ENOTCONN);
  close(lone);
  int dv[2];
  socketpair(AF_UNIX, SOCK_DGRAM, 0, dv);
  errno = 0;
  check("datagram socket: EINVAL", sf(fd, dv[0], 0, &len, NULL, 0) == -1 && errno == EINVAL);
  close(dv[0]);
  close(dv[1]);

  signal(SIGPIPE, on_pipe);
  close(sv[1]);
  len = 10;
  errno = 0;
  check("peer gone: EPIPE, nothing sent", sf(fd, sv[0], 0, &len, NULL, 0) == -1 && errno == EPIPE && len == 0);
  check("peer gone: no SIGPIPE", pipes == 0);

  close(sv[0]);
  close(fd);
  unlink(path);
  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
