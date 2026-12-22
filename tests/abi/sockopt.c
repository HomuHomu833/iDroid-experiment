// SPDX-License-Identifier: GPL-3.0-or-later

// Socket options that are read back: SO_NOSIGPIPE, the receive timeout, the type, the buffer
// sizes and the low-water marks, with a stream's readiness under its receive mark; and a closed
// descriptor. A buffer size reads back as it was set, up to
// kern.ipc.maxsockbuf, where Linux reads back twice what it kept. That limit is the machine's
// (XNU lowers its 8 MiB on a small mbuf pool: 6 MiB on a Mac in CI), so a size above it is
// recorded against the sysctl, not as a number.
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

#include "abi.h"

static void get_int(const char* key, int fd, int opt) {
  int value = 0x5a5a5a5a;
  socklen_t len = sizeof value;
  errno = 0;
  int r = getsockopt(fd, SOL_SOCKET, opt, &value, &len);
  if (r) REC(key, "r=%d errno=%d", r, errno);
  else REC(key, "r=0 len=%u value=%d", len, value);
}

static void set_int(const char* key, int fd, int opt, int value) {
  errno = 0;
  int r = setsockopt(fd, SOL_SOCKET, opt, &value, sizeof value);
  REC(key, "r=%d errno=%d", r, r ? errno : 0);
}

// A connected TCP pair on the loopback: *out sends to *in.
static int stream_pair(int* out, int* in) {
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t n = sizeof a;
  int l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (l < 0 || bind(l, (struct sockaddr*)&a, sizeof a) || listen(l, 1) ||
      getsockname(l, (struct sockaddr*)&a, &n))
    return -1;
  *out = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (*out < 0 || connect(*out, (struct sockaddr*)&a, sizeof a)) return -1;
  *in = accept(l, NULL, NULL);
  close(l);
  return *in < 0 ? -1 : 0;
}

// Readable within a second: what arrives on the loopback is there long before.
static int readable(int fd) {
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 1000) == 1 && (p.revents & POLLIN) != 0;
}

int main(void) {
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  get_int("NOSIGPIPE of a new socket", fd, SO_NOSIGPIPE);
  set_int("set NOSIGPIPE 0", fd, SO_NOSIGPIPE, 0);
  get_int("NOSIGPIPE after 0", fd, SO_NOSIGPIPE);
  set_int("set NOSIGPIPE 1", fd, SO_NOSIGPIPE, 1);
  get_int("NOSIGPIPE after 1", fd, SO_NOSIGPIPE);
  set_int("set NOSIGPIPE 5", fd, SO_NOSIGPIPE, 5);
  get_int("NOSIGPIPE after 5", fd, SO_NOSIGPIPE);
  set_int("set NOSIGPIPE 0 again", fd, SO_NOSIGPIPE, 0);
  get_int("NOSIGPIPE after 0 again", fd, SO_NOSIGPIPE);
  get_int("TYPE of a datagram socket", fd, SO_TYPE);
  get_int("ERROR of a new socket", fd, SO_ERROR);

  // The timeout as a timeval whose padding is not zero (a time every tick length holds).
  struct timeval tv;
  memset(&tv, 0xaa, sizeof tv);
  tv.tv_sec = 1;
  tv.tv_usec = 500000;
  errno = 0;
  int r = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  REC("set RCVTIMEO", "r=%d errno=%d", r, r ? errno : 0);
  struct timeval got = {0, 0};
  socklen_t len = sizeof got;
  r = getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &got, &len);
  REC("RCVTIMEO", "r=%d len=%u sec=%lld usec=%d", r, len, (long long)got.tv_sec, (int)got.tv_usec);
  errno = 0;
  r = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, 4);
  REC("set RCVTIMEO, 4 bytes", "r=%d errno=%d", r, r ? errno : 0);

  set_int("set RCVBUF 100000", fd, SO_RCVBUF, 100000);
  get_int("RCVBUF after 100000", fd, SO_RCVBUF);
  set_int("set RCVBUF 1", fd, SO_RCVBUF, 1);
  get_int("RCVBUF after 1", fd, SO_RCVBUF);
  set_int("set RCVBUF INT_MAX", fd, SO_RCVBUF, INT_MAX);
  int most = 0, value = 0;
  size_t most_len = sizeof most;
  int sr = sysctlbyname("kern.ipc.maxsockbuf", &most, &most_len, NULL, 0);
  REC("kern.ipc.maxsockbuf", "r=%d len=%zu", sr, most_len);
  len = sizeof value;
  r = getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &value, &len);
  REC("RCVBUF after INT_MAX", "r=%d len=%u %s", r, len,
      value == most ? "kern.ipc.maxsockbuf" : value > most ? "above kern.ipc.maxsockbuf" : "below it");
  set_int("set RCVBUF 0", fd, SO_RCVBUF, 0);
  set_int("set RCVBUF -1", fd, SO_RCVBUF, -1);
  set_int("set SNDBUF 50000", fd, SO_SNDBUF, 50000);
  get_int("SNDBUF after 50000", fd, SO_SNDBUF);
  errno = 0;
  r = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &tv, 2);
  REC("set SNDBUF, 2 bytes", "r=%d errno=%d", r, r ? errno : 0);

  // The low-water marks. Network.framework sets the send one to a datagram's size when a send
  // would block, to hear when it fits; Linux refuses to set it (ENOPROTOOPT).
  get_int("SNDLOWAT of a new socket", fd, SO_SNDLOWAT);
  set_int("set SNDLOWAT 1367", fd, SO_SNDLOWAT, 1367);
  get_int("SNDLOWAT after 1367", fd, SO_SNDLOWAT);
  set_int("set SNDLOWAT 0", fd, SO_SNDLOWAT, 0);
  set_int("set SNDLOWAT -1", fd, SO_SNDLOWAT, -1);
  get_int("SNDLOWAT after 0 and -1", fd, SO_SNDLOWAT);
  set_int("set SNDLOWAT 1 MiB", fd, SO_SNDLOWAT, 1 << 20);
  get_int("SNDLOWAT after 1 MiB", fd, SO_SNDLOWAT);
  set_int("set SNDBUF 10000", fd, SO_SNDBUF, 10000);
  get_int("SNDLOWAT after SNDBUF 10000", fd, SO_SNDLOWAT);
  set_int("set SNDBUF 50000 again", fd, SO_SNDBUF, 50000);
  get_int("SNDLOWAT after SNDBUF 50000 again", fd, SO_SNDLOWAT);
  errno = 0;
  r = setsockopt(fd, SOL_SOCKET, SO_SNDLOWAT, &tv, 2);
  REC("set SNDLOWAT, 2 bytes", "r=%d errno=%d", r, r ? errno : 0);
  get_int("RCVLOWAT of a new socket", fd, SO_RCVLOWAT);
  set_int("set RCVLOWAT 100", fd, SO_RCVLOWAT, 100);
  get_int("RCVLOWAT after 100", fd, SO_RCVLOWAT);
  set_int("set RCVLOWAT 0", fd, SO_RCVLOWAT, 0);
  set_int("set RCVLOWAT -1", fd, SO_RCVLOWAT, -1);
  get_int("RCVLOWAT after 0 and -1", fd, SO_RCVLOWAT);
  set_int("set RCVBUF 20000", fd, SO_RCVBUF, 20000);
  set_int("set RCVLOWAT 1 MiB", fd, SO_RCVLOWAT, 1 << 20);
  get_int("RCVLOWAT after 1 MiB", fd, SO_RCVLOWAT);
  int stream = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  set_int("set SNDBUF 50000 of a stream socket", stream, SO_SNDBUF, 50000);
  get_int("SNDLOWAT of a new stream socket", stream, SO_SNDLOWAT);
  set_int("set SNDLOWAT 4096 of a stream socket", stream, SO_SNDLOWAT, 4096);
  get_int("SNDLOWAT of the stream socket after 4096", stream, SO_SNDLOWAT);
  close(stream);
  // A stream is readable once its receive mark has arrived, and a smaller buffer lowers the
  // mark it waits for.
  int out = -1, in = -1;
  REC("stream pair", "%d", stream_pair(&out, &in) == 0);
  set_int("set RCVLOWAT 4096 of the receiving end", in, SO_RCVLOWAT, 4096);
  static const char data[3000];
  REC("send 3000 bytes", "%d", send(out, data, sizeof data, 0) == (ssize_t)sizeof data);
  REC("readable, 3000 bytes of a mark of 4096", "%d", readable(in));
  set_int("set RCVBUF 2048 of the receiving end", in, SO_RCVBUF, 2048);
  get_int("RCVLOWAT after RCVBUF 2048", in, SO_RCVLOWAT);
  REC("readable after RCVBUF 2048", "%d", readable(in));
  set_int("set RCVBUF 50000 of the receiving end", in, SO_RCVBUF, 50000);
  get_int("RCVLOWAT after RCVBUF 50000", in, SO_RCVLOWAT);
  REC("readable after RCVBUF 50000", "%d", readable(in));
  close(out);
  close(in);

  close(fd);
  get_int("ERROR of a closed descriptor", fd, SO_ERROR);
  set_int("set NOSIGPIPE on a closed descriptor", fd, SO_NOSIGPIPE, 1);
  ABI_END();
  return 0;
}
