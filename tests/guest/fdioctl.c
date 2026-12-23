// SPDX-License-Identifier: GPL-3.0-or-later

// The ioctls any descriptor may be asked, and those of sockets, old terminals (4.3BSD's
// sgttyb), disks and fsevents: XNU bsd/kern/sys_generic.c, sys_socket.c, tty.c, tty_compat.c,
// bsd/netinet/in.c, bsd/vfs/vfs_vnops.c, vfs_fsevents.c and IOStorageFamily's
// IOMediaBSDClient.cpp. Numbers are of bsd/sys/{filio,sockio_private,ioctl_compat,disk}.h.
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define OUT 0x40000000ul
#define IN 0x80000000ul
#define NONE 0x20000000ul
#define REQ(dir, group, n, size) ((dir) | (unsigned long)(size) << 16 | (group) << 8 | (n))

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// The request's error, or 0.
static int ask(int fd, unsigned long req, void* arg) {
  errno = 0;
  return ioctl(fd, req, arg) ? errno : 0;
}

static volatile sig_atomic_t got_io;
static void on_io(int sig) { got_io = sig; }

static int wait_status(pid_t child) {
  int status = -1;
  waitpid(child, &status, 0);
  return status;
}

static void owners(int file) {
  const unsigned long async = REQ(IN, 'f', 125, 4), setown = REQ(IN, 'f', 124, 4), getown = REQ(OUT, 'f', 123, 4);
  int pair[2], p[2], on = 1, off = 0, me = getpid(), mine = -getpgrp(), v = 7, dead = 99999;
  socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
  pipe(p);
  puts("owners and SIGIO");
  check("FIOSETOWN of a socket, F_GETOWN reads it", !ask(pair[0], setown, &me) && fcntl(pair[0], F_GETOWN) == me);
  check("SIOCGPGRP reads it too", !ask(pair[0], REQ(OUT, 's', 9, 4), &v) && v == me);
  check("SIOCSPGRP of our group", !ask(pair[0], REQ(IN, 's', 8, 4), &mine) && !ask(pair[0], REQ(OUT, 's', 9, 4), &v) && v == mine);
  v = 7;
  check("FIOGETOWN succeeds and writes nothing", !ask(pair[0], getown, &v) && v == 7);
  check("SIOCSPGRP of a pipe: ENOTTY", ask(p[0], REQ(IN, 's', 8, 4), &me) == ENOTTY);
  check("FIOSETOWN of a pipe", !ask(p[0], setown, &me));
  check("FIOSETOWN of a file: ENOTTY, of no process ESRCH",
        ask(file, setown, &me) == ENOTTY && ask(file, setown, &dead) == ESRCH);
  check("FIOGETOWN of a file: ENOTTY", ask(file, getown, &v) == ENOTTY);

  signal(SIGIO, on_io);
  ask(pair[0], setown, &me);
  check("FIOASYNC on: O_ASYNC", !ask(pair[0], async, &on) && (fcntl(pair[0], F_GETFL) & 0x40));
  write(pair[1], "x", 1);
  for (int i = 0; i < 100 && !got_io; ++i) usleep(10000);
  check("data raises SIGIO", got_io == SIGIO);
  got_io = 0;
  check("FIOASYNC off", !ask(pair[0], async, &off) && !(fcntl(pair[0], F_GETFL) & 0x40));
  write(pair[1], "x", 1);
  usleep(100000);
  check("and data raises none", !got_io);
  check("F_SETFL O_ASYNC is the same", !fcntl(pair[0], F_SETFL, 0x40) && (fcntl(pair[0], F_GETFL) & 0x40));
  check("FIOASYNC of a file", !ask(file, async, &on) && !ask(file, async, &off));
  check("FIOASYNC of a bad pointer: EFAULT, even of no descriptor",
        ask(pair[0], async, NULL) == EFAULT && ask(-1, async, NULL) == EFAULT && ask(-1, async, &on) == EBADF);
  struct sigaction old;
  signal(SIGIO, SIG_DFL);
  check("the default action reads back as SIG_DFL", !sigaction(SIGIO, NULL, &old) && old.sa_handler == SIG_DFL);
  pid_t child = fork();
  if (!child) {
    kill(getpid(), SIGIO);
    usleep(50000);
    _exit(3);
  }
  int status = wait_status(child);
  check("SIGIO unhandled ends nothing", WIFEXITED(status) && WEXITSTATUS(status) == 3);
  close(pair[0]);
  close(pair[1]);
  close(p[0]);
  close(p[1]);
}

static void files(int file) {
  int v = -1, dir = open("/usr", O_RDONLY);
  struct stat st, dst;
  fstat(file, &st);
  fstat(dir, &dst);
  puts("files");
  lseek(file, 100, SEEK_SET);
  check("FIONREAD of a file: what is past the offset", !ask(file, FIONREAD, &v) && v == st.st_size - 100);
  lseek(file, st.st_size + 5, SEEK_SET);
  check("0 past its end", !ask(file, FIONREAD, &v) && v == 0);
  check("FIONREAD of a directory: its size", !ask(dir, FIONREAD, &v) && v == dst.st_size);
  check("a request files do not know: ENOTTY", ask(file, REQ(NONE, 'z', 1, 0), NULL) == ENOTTY);
  uint32_t how = 2;  // FSCTL_SYNC_WAIT
  const long sync = REQ(IN, 'A', 1, 4);
  check("FSIOC_SYNC_VOLUME of a descriptor", syscall(SYS_ffsctl, dir, sync, &how, 0) == 0);
  check("and of a path", syscall(SYS_fsctl, "/usr", sync, &how, 0) == 0);
  errno = 0;
  check("and of no path: ENOENT", syscall(SYS_fsctl, "/nothing/here", sync, &how, 0) == -1 && errno == ENOENT);
  errno = 0;
  check("and of no descriptor: EBADF", syscall(SYS_ffsctl, 200, sync, &how, 0) == -1 && errno == EBADF);
  close(dir);
}

static void sockets(void) {
  struct { uint32_t count, pad; uint32_t* ids; } a = {9, 0, NULL};
  struct { uint32_t aid, count; uint32_t* ids; } c = {0, 9, NULL};
  const unsigned long assocs = REQ(IN | OUT, 's', 150, 16), conns = REQ(IN | OUT, 's', 151, 16);
  uint32_t id = 9;
  struct termios t;
  int inet = socket(AF_INET, SOCK_STREAM, 0), inet6 = socket(AF_INET6, SOCK_DGRAM, 0), local = socket(AF_UNIX, SOCK_STREAM, 0);
  int event = socket(32, SOCK_RAW, 1), control = socket(32, SOCK_DGRAM, 2);
  puts("sockets");
  check("an internet socket has no association", !ask(inet, assocs, &a) && a.count == 0);
  a.ids = &id;
  check("its id is SAE_ASSOCID_ANY", !ask(inet6, assocs, &a) && id == 0);
  check("not connected: no connection", !ask(inet, conns, &c) && c.count == 0);
  int listener = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in sin;
  memset(&sin, 0, sizeof sin);
  sin.sin_len = sizeof sin;
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(0x7f000001);
  socklen_t n = sizeof sin;
  bind(listener, (struct sockaddr*)&sin, n);
  listen(listener, 1);
  getsockname(listener, (struct sockaddr*)&sin, &n);
  check("connect", !connect(inet, (struct sockaddr*)&sin, n));
  c.ids = &id;
  check("connected: one, 1", !ask(inet, conns, &c) && c.count == 1 && id == 1);
  c.aid = 5;
  check("of another association: EINVAL", ask(inet, conns, &c) == EINVAL);
  check("a local socket has neither: EOPNOTSUPP", ask(local, assocs, &a) == EOPNOTSUPP && ask(local, conns, &c) == EOPNOTSUPP);
  errno = 0;
  check("isatty of an internet socket: ENXIO", tcgetattr(inet, &t) == -1 && errno == ENXIO);
  errno = 0;
  check("of a local one: EOPNOTSUPP", tcgetattr(local, &t) == -1 && errno == EOPNOTSUPP);
  check("of a system one: ENOTSUP", ask(event, REQ(NONE, 'z', 1, 0), NULL) == 45 && ask(control, REQ(NONE, 'z', 1, 0), NULL) == 45);
  int count = 0;
  check("CTLIOCGCOUNT: there are kernel controls", !ask(control, REQ(OUT, 'N', 2, 4), &count) && count > 0);
  struct { uint32_t code; char name[200]; } vendor = {0, "com.example.none"};
  check("SIOCGKEVVENDOR of a name nobody registered: ENOENT", ask(event, REQ(IN | OUT, 'e', 4, 204), &vendor) == ENOENT);
  int fds[] = {inet, inet6, local, event, control, listener};
  for (int i = 0; i < 6; ++i) close(fds[i]);
}

static void terminals(void) {
  int master = posix_openpt(O_RDWR | O_NOCTTY);
  grantpt(master);
  unlockpt(master);
  int tty = open(ptsname(master), O_RDWR | O_NOCTTY), zero = 0, one = 1, v = -1;
  struct { char ispeed, ospeed, erase, kill; short flags; } sg, back;
  char c[6], set[6] = {3, 28, 17, 19, 4, -1};
  struct termios t;
  puts("terminals");
  const unsigned long getp = REQ(OUT, 't', 8, 6), setp = REQ(IN, 't', 9, 6), setn = REQ(IN, 't', 10, 6);
  tcgetattr(tty, &t);
  cfsetspeed(&t, 9600);
  t.c_lflag |= ICANON | ECHO | ISIG;
  t.c_iflag |= ICRNL;
  tcsetattr(tty, TCSANOW, &t);
  check("TIOCGETP: 9600 is 13, ECHO and CRMOD", !ask(tty, getp, &sg) && sg.ispeed == 13 && sg.ospeed == 13 && (sg.flags & 0x18) == 0x18);
  check("no CBREAK or RAW", !(sg.flags & 0x22));
  check("its erase and kill are termios's", (cc_t)sg.erase == t.c_cc[VERASE] && (cc_t)sg.kill == t.c_cc[VKILL]);
  sg.flags = (sg.flags & ~8) | 2;
  sg.ospeed = 15;
  sg.kill = 'k';
  check("TIOCSETN: CBREAK, no ECHO, 38400",
        !ask(tty, setn, &sg) && !tcgetattr(tty, &t) && !(t.c_lflag & (ICANON | ECHO)) && (t.c_lflag & ISIG) &&
            cfgetospeed(&t) == 38400 && t.c_cc[VKILL] == 'k');
  check("and TIOCGETP reads it back", !ask(tty, getp, &back) && (back.flags & 0x3a) == (sg.flags & 0x3a) && back.ospeed == 15);
  sg.flags = 0x20;
  check("TIOCSETP RAW: no ISIG, no OPOST", !ask(tty, setp, &sg) && !tcgetattr(tty, &t) && !(t.c_lflag & (ICANON | ISIG)) && !(t.c_oflag & OPOST));
  check("RAW reads back", !ask(tty, getp, &back) && (back.flags & 0x22) == 0x20);
  sg.ispeed = 18;
  check("a speed there is not: EINVAL", ask(tty, setn, &sg) == EINVAL);
  check("TIOCSETC, TIOCGETC", !ask(tty, REQ(IN, 't', 17, 6), set) && !ask(tty, REQ(OUT, 't', 18, 6), c) && !memcmp(c, set, 6));
  check("no t_brkc: no VEOL", !tcgetattr(tty, &t) && t.c_cc[VEOL] == 0xff && t.c_cc[VEOL2] == 0xff);
  check("TIOCGLTC: VSUSP first, VLNEXT last", !ask(tty, REQ(OUT, 't', 116, 6), c) && (cc_t)c[0] == t.c_cc[VSUSP] && (cc_t)c[5] == t.c_cc[VLNEXT]);
  c[0] = 'z';
  check("TIOCSLTC", !ask(tty, REQ(IN, 't', 117, 6), c) && !tcgetattr(tty, &t) && t.c_cc[VSUSP] == 'z');
  int tostop = 0x40, local = 0;
  check("TIOCLBIS sets TOSTOP", !ask(tty, REQ(IN, 't', 127, 4), &tostop) && !tcgetattr(tty, &t) && (t.c_lflag & TOSTOP));
  check("TIOCLGET shows it", !ask(tty, REQ(OUT, 't', 124, 4), &local) && (local & 0x40));
  check("TIOCLBIC clears it", !ask(tty, REQ(IN, 't', 126, 4), &tostop) && !tcgetattr(tty, &t) && !(t.c_lflag & TOSTOP));
  local = 0x4 | 0x40;  // CRTERA, TOSTOP
  check("TIOCLSET", !ask(tty, REQ(IN, 't', 125, 4), &local) && !tcgetattr(tty, &t) && (t.c_lflag & (ECHOE | TOSTOP)) == (ECHOE | TOSTOP) && !(t.c_lflag & ECHOCTL));
  local = 0;
  ask(tty, REQ(IN, 't', 125, 4), &local);
  t.c_cflag &= ~HUPCL;
  tcsetattr(tty, TCSANOW, &t);
  check("TIOCHPCL", !ask(tty, REQ(NONE, 't', 2, 0), NULL) && !tcgetattr(tty, &t) && (t.c_cflag & HUPCL));
  t.c_iflag |= IXOFF;
  tcsetattr(tty, TCSANOW, &t);
  char flow[4] = {0};
  check("TIOCIXOFF, TIOCIXON", !ask(tty, REQ(NONE, 't', 128, 0), NULL) && !ask(tty, REQ(NONE, 't', 129, 0), NULL));
  for (int i = 0; i < 100 && (ask(master, FIONREAD, &v) || v < 2); ++i) usleep(10000);
  check("send VSTOP, then VSTART", v == 2 && read(master, flow, sizeof flow) == 2 && flow[0] == 19 && flow[1] == 17);
  t.c_iflag &= ~IXOFF;
  tcsetattr(tty, TCSANOW, &t);
  ask(tty, REQ(NONE, 't', 128, 0), NULL);
  usleep(100000);
  check("and nothing without IXOFF", !ask(master, FIONREAD, &v) && v == 0);
  const int root = geteuid() == 0;
  check("TIOCCONS 0: nothing to stop", !ask(tty, REQ(IN, 't', 98, 4), &zero));
  check("TIOCCONS 1, TIOCSDRAINWAIT: root's",
        ask(tty, REQ(IN, 't', 98, 4), &one) == (root ? 0 : EPERM) && ask(tty, REQ(IN, 't', 87, 4), &one) == (root ? 0 : EPERM));
  check("TIOCGDRAINWAIT: 0", !ask(tty, REQ(OUT, 't', 86, 4), &v) && v == 0);
  check("TIOCREVOKE: ENOTTY", ask(tty, REQ(NONE, 't', 81, 0), NULL) == ENOTTY);
  int null = open("/dev/null", O_RDWR);
  check("TIOCGETP of /dev/null fails", ask(null, getp, &sg) != 0);
  close(null);
  close(tty);
  close(master);
}

static void events(void) {
  int device = open("/dev/fsevents", O_RDONLY), watcher = -1, dev = 1;
  int8_t report[2] = {1, 1};
  struct { int8_t* list; int32_t count, depth; int32_t* fd; } clone = {report, 0, 10, &watcher};
#pragma pack(push, 4)
  struct { uint32_t count; int32_t* devices; } filter = {1, &dev};
#pragma pack(pop)
  const unsigned long make = REQ(IN, 's', 1, 24), only = REQ(IN, 's', 100, 12);
  puts("fsevents");
  check("FSEVENTS_CLONE of no events, of too many: EINVAL", ask(device, make, &clone) == EINVAL && (clone.count = 4097, ask(device, make, &clone) == EINVAL));
  clone.count = 2;
  clone.list = NULL;
  check("of no list: EFAULT", ask(device, make, &clone) == EFAULT);
  clone.list = report;
  check("a watcher", !ask(device, make, &clone) && watcher >= 0);
  check("FSEVENTS_WANT_COMPACT_EVENTS, _EXTENDED_INFO", !ask(watcher, REQ(NONE, 's', 101, 0), NULL) && !ask(watcher, REQ(NONE, 's', 102, 0), NULL));
  check("FSEVENTS_DEVICE_FILTER", !ask(watcher, only, &filter));
  filter.devices = NULL;
  check("of no devices' address: EFAULT", ask(watcher, only, &filter) == EFAULT);
  filter.count = 257;
  check("of too many: EINVAL", ask(watcher, only, &filter) == EINVAL);
  filter.count = 0;
  check("of none", !ask(watcher, only, &filter));
  check("FSEVENTS_UNMOUNT_PENDING_ACK with no unmount: EINVAL", ask(watcher, REQ(IN, 's', 104, 4), &dev) == EINVAL);
  check("another request: EINVAL", ask(watcher, REQ(NONE, 'z', 1, 0), NULL) == EINVAL);
  close(watcher);
  close(device);
}

static void disks(void) {
  int disk = open("/dev/rdisk0s1", O_RDONLY);
  puts("disks");
  if (disk < 0) {
    printf("(no disk here: errno %d)\n", errno);
    return;
  }
  uint32_t v = 9, size = 512;
  uint64_t most = 9;
  struct { uint64_t offset, length; uint32_t options, reserved; } range = {0, 4096, 0, 0};
  check("DKIOCISFORMATTED, DKIOCISWRITABLE: 1", !ask(disk, REQ(OUT, 'd', 23, 4), &v) && v == 1 && (v = 9, !ask(disk, REQ(OUT, 'd', 29, 4), &v)) && v == 1);
  check("DKIOCISVIRTUAL: 0", !ask(disk, REQ(OUT, 'd', 72, 4), &v) && v == 0);
  int wrong = 0;
  static const int limits[] = {33, 64, 65, 66, 67, 68, 69, 70, 71, 73, 74, 75, 94};
  for (unsigned i = 0; i < sizeof limits / sizeof *limits; ++i) {
    most = 9;
    wrong += ask(disk, REQ(OUT, 'd', limits[i], 8), &most) != 0 || most != 0;
  }
  check("no limits on its requests: 0", !wrong);
  check("DKIOCSYNCHRONIZE", !ask(disk, REQ(IN, 'd', 22, 24), &range));
  range.reserved = 1;
  check("with a reserved byte set: EINVAL", ask(disk, REQ(IN, 'd', 22, 24), &range) == EINVAL);
  check("DKIOCSETBLOCKSIZE: EPERM", ask(disk, REQ(IN, 'd', 24, 4), &size) == EPERM);
  check("DKIOCEJECT of a partition: ENOTTY", ask(disk, REQ(NONE, 'd', 21, 0), NULL) == ENOTTY);
  close(disk);
}

static int ask_fcntl(int fd, int cmd, void* arg) {
  errno = 0;
  return fcntl(fd, cmd, arg) == -1 ? errno : 0;
}

// Memory that is not there, or cannot be written, is EFAULT and never a crash. A request that
// only gives an answer looks at its descriptor first; one that takes an argument, last.
static void pointers(int file) {
  const size_t page = (size_t)getpagesize();
  void* gone = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  struct { uint32_t flags; int32_t mode; int64_t offset, length, got; }* fixed =
      mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  char path[] = "/tmp/fdioctl-XXXXXX";
  int tmp = mkstemp(path), p[2], device = open("/dev/fsevents", O_RDONLY), watcher = -1;
  int null = open("/dev/null", O_RDWR), event = socket(32, SOCK_RAW, 1), master = posix_openpt(O_RDWR | O_NOCTTY);
  grantpt(master);
  unlockpt(master);
  int tty = open(ptsname(master), O_RDWR | O_NOCTTY);
  pipe(p);
  puts("pointers");
  fixed->mode = 3;  // F_PEOFPOSMODE
  fixed->length = 4096;
  mprotect(fixed, page, PROT_READ);
  check("F_SETSIZE: EFAULT", ask_fcntl(tmp, 43, gone) == EFAULT);
  check("F_PREALLOCATE: EFAULT", ask_fcntl(tmp, 42, gone) == EFAULT);
  check("with an answer that cannot be written: EFAULT", ask_fcntl(tmp, 42, fixed) == EFAULT);
  check("F_ADDFILESIGS_RETURN: EFAULT",
        ask_fcntl(file, 97, gone) == EFAULT && ask_fcntl(file, 97, fixed) == EFAULT && ask_fcntl(file, 97, NULL) == EFAULT);
  check("of a pipe: EBADF", ask_fcntl(p[0], 97, gone) == EBADF);

  const unsigned long outq = REQ(OUT, 't', 115, 4), geta = REQ(OUT, 't', 19, 72), type = REQ(OUT, 'f', 122, 4);
  check("TIOCOUTQ: EFAULT", ask(tty, outq, gone) == EFAULT && ask(tty, outq, fixed) == EFAULT);
  check("FIODTYPE: EFAULT", ask(null, type, gone) == EFAULT && ask(null, type, fixed) == EFAULT);
  check("TIOCFLUSH, TIOCPKT: EFAULT", ask(tty, REQ(IN, 't', 16, 4), gone) == EFAULT && ask(master, REQ(IN, 't', 112, 4), gone) == EFAULT);
  check("an answer's descriptor comes first: EBADF",
        ask(-1, outq, gone) == EBADF && ask(-1, geta, NULL) == EBADF && ask(-1, type, NULL) == EBADF);
  check("and ENOTTY", ask(null, geta, NULL) == ENOTTY && ask(null, REQ(OUT, 't', 119, 4), NULL) == ENOTTY);
  check("an argument comes before it: EFAULT", ask(-1, REQ(IN, 't', 16, 4), gone) == EFAULT && ask(-1, REQ(IN, 'z', 1, 4), gone) == EFAULT);
  pid_t child = fork();
  if (!child) {  // TIOCGSID and TIOCSTI want the caller's own terminal
    setsid();
    if (ask(tty, REQ(NONE, 't', 97, 0), NULL)) _exit(1);
    if (ask(tty, REQ(OUT, 't', 99, 4), gone) != EFAULT || ask(tty, REQ(OUT, 't', 99, 4), fixed) != EFAULT) _exit(2);
    _exit(ask(tty, REQ(IN, 't', 114, 1), gone) == EFAULT ? 0 : 3);
  }
  const int status = wait_status(child);
  check("TIOCGSID, TIOCSTI: EFAULT", status == 0);
  if (status) printf("(status %#x)\n", status);

  check("SIOCSKEVFILT: EFAULT", ask(event, REQ(IN, 'e', 2, 12), gone) == EFAULT);
  int8_t report = 1;
  struct { void* list; int32_t count, depth; int32_t* fd; } clone = {gone, 1, 10, &watcher};
  check("FSEVENTS_CLONE's list: EFAULT", ask(device, REQ(IN, 's', 1, 24), &clone) == EFAULT);
  clone.list = &report;
  ask(device, REQ(IN, 's', 1, 24), &clone);
#pragma pack(push, 4)
  struct { uint32_t count; void* devices; } filter = {1, gone};
#pragma pack(pop)
  check("FSEVENTS_DEVICE_FILTER's: EFAULT", ask(watcher, REQ(IN, 's', 100, 12), &filter) == EFAULT);
  unlink(path);
  int fds[] = {tmp, p[0], p[1], device, watcher, null, event, master, tty};
  for (int i = 0; i < 9; ++i) close(fds[i]);
  munmap(gone, page);
  munmap(fixed, page);
}

int main(void) {
  int file = open("/usr/lib/dyld", O_RDONLY);
  owners(file);
  files(file);
  sockets();
  terminals();
  events();
  disks();
  pointers(file);
  close(file);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
