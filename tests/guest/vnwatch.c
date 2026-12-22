// SPDX-License-Identifier: GPL-3.0-or-later

// EVFILT_VNODE: what a kqueue hears of a file or a directory it watches, by the hints XNU's file
// calls post (bsd/vfs/kpi_vfs.c post_event_if_success, bsd/vfs/vfs_vnops.c filt_vnode_common); and
// EVFILT_READ and EVFILT_WRITE of a file.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern int syscall(int, ...);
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
extern int kevent_qos(int kq, const struct event* in, int nin, struct event* out, int nout, void* data, size_t* left,
                      unsigned flags);
enum { SYS_unlink = 10, SYS_flock = 131, SYS_rename = 128, SYS_mkdir = 136, SYS_rmdir = 137, SYS_utimes = 138,
       SYS_lseek = 199, SYS_fchmod = 124, SYS_ftruncate = 201, SYS_symlink = 57, SYS_setxattr = 236, SYS_kqueue = 362 };
enum { EV_ADD = 1, EV_DELETE = 2, EV_ENABLE = 4, EV_CLEAR = 0x20, EV_DISPATCH = 0x80, EV_ERROR = 0x4000 };
enum { READ = -1, WRITE = -2, VNODE = -4 };
enum { N_DELETE = 1, N_WRITE = 2, N_EXTEND = 4, N_ATTRIB = 8, N_LINK = 0x10, N_RENAME = 0x20, N_FUNLOCK = 0x100,
       N_ALL = 0x17f };
#define DIR_ "/tmp/vnwatch"

static int bad, kq;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
// Changes one note; 0, or the error it was given.
static int change(int fd, int filter, int flags, unsigned notes) {
  struct event in = {.ident = (uint64_t)fd, .filter = (int16_t)filter, .flags = (uint16_t)flags, .fflags = notes}, out = {0};
  const int r = kevent_qos(kq, &in, 1, &out, 1, NULL, NULL, 1u | 2u /*KEVENT_FLAG_ERROR_EVENTS*/);
  return r < 0 ? errno : r == 1 && (out.flags & EV_ERROR) ? (int)out.data : 0;
}
static int collect(struct event* out, int n) {
  return kevent_qos(kq, NULL, 0, out, n, NULL, NULL, 1u /*KEVENT_FLAG_IMMEDIATE*/);
}
// The notes of the one event there is, 0 for none.
static unsigned heard(void) {
  struct event ev[4];
  const int n = collect(ev, 4);
  return n == 1 && ev[0].filter == VNODE && ev[0].data == 0 ? ev[0].fflags : n ? ~0u : 0;
}
static void expect(const char* what, unsigned want) {
  const unsigned got = heard();
  check(what, got == want);
  if (got != want) printf("  notes %#x, not %#x\n", got, want);
}
static int make(const char* name, const char* text) {
  const int fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0644);
  if (fd >= 0 && *text) write(fd, text, strlen(text));
  return fd;
}
static int watch(int fd) { return change(fd, VNODE, EV_ADD | EV_CLEAR, N_ALL); }

static void files(void) {
  const int fd = make(DIR_ "/a", "some"), other = open(DIR_ "/a", O_RDWR);
  check("a file is watched", fd >= 0 && other >= 0 && watch(fd) == 0);
  expect("what was done before is not heard", 0);
  write(other, "SOME", 4);
  expect("a write over it", N_WRITE);
  expect("EV_CLEAR starts again", 0);
  write(other, "more", 4);
  expect("a write past its end", N_WRITE | N_EXTEND);
  char back[8];
  read(fd, back, 8);
  close(open(DIR_ "/a", O_RDONLY));
  struct stat st;
  stat(DIR_ "/a", &st);
  expect("open, read, stat and close are nothing", 0);
  syscall(SYS_fchmod, other, 0600);
  expect("chmod", N_ATTRIB);
  syscall(SYS_setxattr, DIR_ "/a", "vnwatch", "v", (size_t)1, 0, 0);
  expect("setxattr", N_ATTRIB);
  struct { int64_t sec; int32_t usec, pad; } times[2] = {{1000, 0, 0}, {1000, 0, 0}};
  syscall(SYS_utimes, DIR_ "/a", times);
  expect("utimes", N_ATTRIB);
  syscall(SYS_ftruncate, other, (int64_t)2);
  check("a truncation changes its attributes", (heard() & (N_ATTRIB | N_EXTEND)) == N_ATTRIB);
  syscall(SYS_rename, DIR_ "/a", DIR_ "/b");
  expect("rename", N_RENAME);
  syscall(SYS_flock, other, 2 /*LOCK_EX*/);
  expect("flock locks in silence", 0);
  syscall(SYS_flock, other, 8 /*LOCK_UN*/);
  expect("and unlocks aloud", N_FUNLOCK);

  const pid_t pid = fork();
  if (!pid) {
    write(other, "from a child", 12);
    _exit(0);
  }
  waitpid(pid, NULL, 0);
  check("another process's write", heard() & N_WRITE);

  check("changed to deletions only", change(fd, VNODE, EV_ADD, N_DELETE) == 0);
  write(other, "x", 1);
  expect("a write is not heard then", 0);
  close(make(DIR_ "/c", ""));
  syscall(SYS_rename, DIR_ "/c", DIR_ "/b");
  check("renamed over", heard() & N_DELETE);
  check("deleted twice: ENOENT", change(fd, VNODE, EV_DELETE, 0) == 0 && change(fd, VNODE, EV_DELETE, 0) == ENOENT);
  close(other);
  close(fd);

  // Without EV_CLEAR what happened stays; two notes on one file each hear it.
  const int one = make(DIR_ "/a", ""), two = open(DIR_ "/a", O_RDONLY);
  check("two notes on one file", change(one, VNODE, EV_ADD, N_WRITE) == 0 && change(two, VNODE, EV_ADD, N_DELETE) == 0);
  write(one, "x", 1);
  expect("one hears a write", N_WRITE);
  expect("and again without EV_CLEAR", N_WRITE);
  close(one);
  expect("a closed descriptor's note is gone", 0);
  syscall(SYS_unlink, DIR_ "/a");
  expect("the other hears the unlink, with all it brought", N_DELETE | N_LINK);
  close(two);
}

static void directories(void) {
  const int dir = open(DIR_, O_RDONLY);
  check("a directory is watched", dir >= 0 && watch(dir) == 0);
  const int fd = make(DIR_ "/a", "text");
  expect("a file made in it", N_WRITE);
  syscall(SYS_fchmod, fd, 0600);
  write(fd, "text", 4);
  expect("a change of the file is not the directory's", 0);
  syscall(SYS_rename, DIR_ "/a", DIR_ "/b");
  expect("a file renamed in it", N_WRITE);
  syscall(SYS_symlink, "b", DIR_ "/l");
  expect("a symlink", N_WRITE);
  syscall(SYS_unlink, DIR_ "/l");
  syscall(SYS_unlink, DIR_ "/b");
  expect("files removed", N_WRITE);
  syscall(SYS_mkdir, DIR_ "/sub", 0755);
  expect("a directory made in it", N_WRITE | N_LINK);
  const int sub = open(DIR_ "/sub", O_RDONLY);
  check("which is watched alone", change(dir, VNODE, EV_DELETE, 0) == 0 && watch(sub) == 0);
  syscall(SYS_fchmod, sub, 0700);
  expect("a directory's chmod", N_ATTRIB);
  syscall(SYS_rename, DIR_ "/sub", DIR_ "/sub2");
  expect("a directory's rename", N_RENAME);
  syscall(SYS_rmdir, DIR_ "/sub2");
  expect("a directory's rmdir", N_DELETE | N_LINK);
  close(sub);
  close(fd);
  close(dir);
}

static void data(void) {
  struct event ev[2];
  const int fd = make(DIR_ "/a", "0123456789");
  check("a read filter on a file at its end", change(fd, READ, EV_ADD, 0) == 0 && collect(ev, 2) == 0);
  syscall(SYS_lseek, fd, (int64_t)4, 0);
  check("hears a seek back, with what is left", collect(ev, 2) == 1 && ev[0].filter == READ && ev[0].data == 6);
  char back[8];
  check("again until it is read", collect(ev, 2) == 1 && read(fd, back, 6) == 6 && collect(ev, 2) == 0);
  const int other = open(DIR_ "/a", O_WRONLY);
  syscall(SYS_lseek, other, (int64_t)0, 2);
  write(other, "abc", 3);
  check("hears the file grow", collect(ev, 2) == 1 && ev[0].data == 3 && change(fd, READ, EV_DELETE, 0) == 0);
  // libdispatch's way: off once delivered, looked at again when enabled.
  check("EV_DISPATCH delivers once", change(fd, READ, EV_ADD | EV_DISPATCH, 0) == 0 && collect(ev, 2) == 1 && collect(ev, 2) == 0);
  check("and again once enabled", change(fd, READ, EV_ENABLE, 0) == 0 && collect(ev, 2) == 1 && ev[0].data == 3 &&
                                      change(fd, READ, EV_DELETE, 0) == 0);
  check("a file can always be written", change(fd, WRITE, EV_ADD | EV_CLEAR, 0) == 0 && collect(ev, 2) == 1 &&
                                            ev[0].filter == WRITE && ev[0].data == 1 && collect(ev, 2) == 0);
  close(fd);
  close(other);
  const int dir = open(DIR_, O_RDONLY), sock = socket(AF_INET, SOCK_STREAM, 0);
  int ends[2];
  pipe(ends);
  check("a directory cannot be read: EINVAL", change(dir, READ, EV_ADD, 0) == EINVAL);
  check("a pipe and a socket are no vnodes: EINVAL", watch(ends[0]) == EINVAL && watch(sock) == EINVAL);
  check("nor is a number that is not open: EBADF", watch(200) == EBADF);
  close(dir);
  close(sock);
  close(ends[0]);
  close(ends[1]);
}

// A waiter is woken, and a program that closes every number does not end the watch.
static void waiting(void) {
  const int fd = make(DIR_ "/a", "");
  watch(fd);
  for (int i = 1023; i > 800; --i) close(i);
  const pid_t pid = fork();
  if (!pid) {
    usleep(100000);
    write(fd, "late", 4);
    _exit(0);
  }
  struct event ev = {0};
  alarm(10);
  const int n = kevent_qos(kq, NULL, 0, &ev, 1, NULL, NULL, 0);
  alarm(0);
  check("a wait ends with the write", n == 1 && ev.ident == (uint64_t)fd && (ev.fflags & (N_WRITE | N_EXTEND)));
  waitpid(pid, NULL, 0);
  close(fd);
  syscall(SYS_unlink, DIR_ "/a");
}

int main(void) {
  syscall(SYS_mkdir, DIR_, 0755);
  kq = syscall(SYS_kqueue);
  files();
  directories();
  data();
  waiting();
  syscall(SYS_rmdir, DIR_);
  printf("vnwatch: %d failed\n", bad);
  if (!bad) puts("done");  // scripts/test-guest.sh looks for it
  return bad != 0;
}
