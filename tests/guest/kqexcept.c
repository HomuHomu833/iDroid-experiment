// SPDX-License-Identifier: GPL-3.0-or-later

// EVFILT_EXCEPT, EVFILT_FS and EVFILT_NW_CHANNEL as XNU's: EVFILT_EXCEPT is EVFILT_READ for
// sockets alone, and with NOTE_OOB either also fires for out-of-band data
// (bsd/kern/uipc_socket.c filt_soread_common); EVFILT_FS hears of mounts from its
// registration on (bsd/vfs/vfs_subr.c); EVFILT_NW_CHANNEL takes a Skywalk channel only.
// (The host test keventidletest delivers EVFILT_FS's events.)
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef EVFILT_NW_CHANNEL
#define EVFILT_NW_CHANNEL (-16)  // sys/event_private.h
#endif

static int bad, kq;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// The error of a change, or 0.
static int change(int ident, int filter, int flags, unsigned fflags) {
  struct kevent k = {(uintptr_t)ident, (int16_t)filter, (uint16_t)flags, fflags, 0, NULL};
  return kevent(kq, &k, 1, NULL, 0, NULL) ? errno : 0;
}

// The next event within `ms`; its filter is 0 when there is none.
static struct kevent next(int ms) {
  struct kevent k;
  struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
  if (kevent(kq, NULL, 0, &k, 1, &t) != 1) memset(&k, 0, sizeof k);
  return k;
}

static int quiet(void) { return next(100).filter == 0; }

static int connected(int s[2]) {
  int l = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  socklen_t len = sizeof a;
  memset(&a, 0, sizeof a);
  a.sin_len = sizeof a;
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(0x7f000001);
  s[0] = socket(AF_INET, SOCK_STREAM, 0);
  if (l < 0 || s[0] < 0 || bind(l, (struct sockaddr*)&a, sizeof a) || listen(l, 1) ||
      getsockname(l, (struct sockaddr*)&a, &len) || connect(s[0], (struct sockaddr*)&a, sizeof a))
    return 0;
  s[1] = accept(l, NULL, NULL);
  close(l);
  return s[1] >= 0;
}

// Out-of-band data on a fresh connection, watched with `filter` and NOTE_OOB.
static void out_of_band(int filter, const char* name) {
  int s[2], mark = -1;
  char buf[8];
  printf("%s with NOTE_OOB\n", name);
  if (!connected(s)) {
    check("a connection", 0);
    return;
  }
  check("registered", change(s[1], filter, EV_ADD, NOTE_OOB) == 0);
  check("nothing yet", quiet());
  send(s[0], "abc", 3, 0);
  struct kevent k = next(2000);
  check("ordinary data: fflags 0, data its size", k.filter == filter && k.fflags == 0 && k.data == 3);
  check("  read", recv(s[1], buf, sizeof buf, 0) == 3);
  check("then quiet", quiet());

  send(s[0], "x", 1, MSG_OOB);
  k = next(2000);
  check("out-of-band data: NOTE_OOB, nothing after it", k.filter == filter && k.fflags == NOTE_OOB && k.data == 0);
  check("SIOCATMARK: at the mark", ioctl(s[1], SIOCATMARK, &mark) == 0 && mark == 1);
  send(s[0], "de", 2, 0);
  usleep(100 * 1000);
  k = next(2000);
  check("and data after it", k.filter == filter && k.fflags == NOTE_OOB && k.data == 2);

  // Asked for no longer, then again: the change's fflags replace the note's.
  check("changed to no NOTE_OOB", change(s[1], filter, EV_ADD, 0) == 0);
  k = next(2000);
  check("then the ordinary data alone is told", k.filter == filter && k.fflags == 0);
  check("changed back", change(s[1], filter, EV_ADD, NOTE_OOB) == 0);
  k = next(2000);
  check("then the mark is again", k.filter == filter && k.fflags == NOTE_OOB);

  check("recv(MSG_OOB)", recv(s[1], buf, 1, MSG_OOB) == 1 && buf[0] == 'x');
  k = next(2000);
  check("the ordinary data is left", k.filter == filter && k.fflags == 0 && k.data == 2);
  check("  read", recv(s[1], buf, sizeof buf, 0) == 2);
  check("then quiet", quiet());
  close(s[0]);
  k = next(2000);
  check("the peer gone: EV_EOF", k.filter == filter && (k.flags & EV_EOF));
  close(s[1]);
}

int main(void) {
  int s[2], p[2];
  kq = kqueue();
  if (kq < 0 || pipe(p) || !connected(s)) {
    puts("kqexcept: no descriptors");
    return 1;
  }
  int f = open("/", O_RDONLY);

  out_of_band(EVFILT_EXCEPT, "EVFILT_EXCEPT");
  out_of_band(EVFILT_READ, "EVFILT_READ");

  puts("without it");
  check("EVFILT_READ", change(s[1], EVFILT_READ, EV_ADD, 0) == 0);
  send(s[0], "x", 1, MSG_OOB);
  check("out-of-band data alone is not told", quiet());
  check("EVFILT_EXCEPT, on the same socket, edges", change(s[1], EVFILT_EXCEPT, EV_ADD | EV_CLEAR, NOTE_OOB) == 0);
  struct kevent k = next(2000);
  check("it is told of what is there", k.filter == EVFILT_EXCEPT && k.fflags == NOTE_OOB);
  check("once", quiet());

  puts("what they refuse");
  check("EVFILT_EXCEPT: a pipe EINVAL", change(p[0], EVFILT_EXCEPT, EV_ADD, NOTE_OOB) == EINVAL);
  check("EVFILT_EXCEPT: a directory EINVAL", change(f, EVFILT_EXCEPT, EV_ADD, NOTE_OOB) == EINVAL);
  check("EVFILT_EXCEPT: no descriptor EBADF", change(700, EVFILT_EXCEPT, EV_ADD, NOTE_OOB) == EBADF);
  check("EVFILT_NW_CHANNEL: a socket EINVAL", change(s[1], EVFILT_NW_CHANNEL, EV_ADD, 1) == EINVAL);
  check("EVFILT_NW_CHANNEL: a pipe EINVAL", change(p[0], EVFILT_NW_CHANNEL, EV_ADD, 1) == EINVAL);
  check("EVFILT_NW_CHANNEL: no descriptor EBADF", change(700, EVFILT_NW_CHANNEL, EV_ADD, 1) == EBADF);
  check("  and nothing was registered", change(s[1], EVFILT_NW_CHANNEL, EV_DELETE, 0) == ENOENT);

  puts("EVFILT_FS");
  check("registered", change(0, EVFILT_FS, EV_ADD, 0) == 0);
  check("quiet for what is mounted already", quiet());
  check("deleted", change(0, EVFILT_FS, EV_DELETE, 0) == 0);
  check("once", change(0, EVFILT_FS, EV_DELETE, 0) == ENOENT);

  if (bad) {
    printf("kqexcept: %d failed\n", bad);
    return 1;
  }
  puts("done");
  return 0;
}
