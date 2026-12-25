// SPDX-License-Identifier: GPL-3.0-or-later

// The fcntl commands only private headers name (XNU bsd/sys/fcntl_private.h), and what their
// answers rest on: close-on-fork and confined descriptors, a file's protection class, and the
// lock query that names a process. Answers from bsd/kern/kern_descrip.c.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

enum { kOpenFrom = 56, kUnlinkFrom = 57, kCheckOpenEvt = 58, kMarkDependency = 60, kGetClass = 63, kSetClass = 64,
       kGetLkPid = 66, kMoveData = 69, kNoSigPipe = 73, kGetNoSigPipe = 74, kDefaultClass = 79, kMakeCompressed = 80,
       kGreedy = 81, kIoType = 82, kRecycle = 84, kOfdGetLkPid = 94, kSetConfined = 95, kGetConfined = 96,
       kCheckLv = 98, kSpeculative = 101, kFileSuppl = 104, kAssertBg = 108, kReleaseBg = 109,
       kTrim = 100, kTransfer = 110, kTag = 111 };
extern int proc_pidfdinfo(int pid, int fd, int flavor, void* buffer, int size);
extern int fileport_makeport(int fd, unsigned* port);
extern int __fcntl(int fd, int cmd, void* arg);
#define CLOFORK 0x08000000  // O_CLOFORK

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int fails(int err, int r) {
  if (r == -1 && errno == err) return 1;
  printf("  answer %d, errno %d\n", r, errno);
  return 0;
}

static void from_folder(int dir, int fd, const int* pp) {
  struct { unsigned flags; mode_t mode; const char* path; } f = {O_CREAT | O_EXCL | O_RDWR, 0640, "made"};
  int made = fcntl(dir, kOpenFrom, &f);
  struct stat st;
  check("F_OPENFROM makes a file in the folder", made >= 0 && write(made, "x", 1) == 1 && fstat(made, &st) == 0 &&
                                                     (st.st_mode & 0777) == 0640);
  check("F_OPENFROM again is EEXIST", fails(EEXIST, fcntl(dir, kOpenFrom, &f)));
  check("F_OPENFROM reads its struct", fails(EFAULT, fcntl(dir, kOpenFrom, 8)));
  check("F_OPENFROM of a file is ENOTDIR", fails(ENOTDIR, fcntl(fd, kOpenFrom, &f)));
  check("F_OPENFROM of a pipe is EBADF", fails(EBADF, fcntl(pp[0], kOpenFrom, &f)));
  close(made);
  check("F_UNLINKFROM", fcntl(dir, kUnlinkFrom, "made") == 0);
  check("F_UNLINKFROM again is ENOENT", fails(ENOENT, fcntl(dir, kUnlinkFrom, "made")));
  check("F_UNLINKFROM of a file is ENOTDIR", fails(ENOTDIR, fcntl(fd, kUnlinkFrom, "made")));
}

static void vnode_ones(int fd, int dir, const int* pp) {
  int again = open(".", O_RDONLY), other = dup(fd);
  check("F_CHECK_OPENEVT starts clear", fcntl(fd, kCheckOpenEvt, 1) == 0);
  check("F_CHECK_OPENEVT was set", fcntl(other, kCheckOpenEvt, 0) == 1);
  check("F_CHECK_OPENEVT is clear again", fcntl(fd, kCheckOpenEvt, 0) == 0);
  check("F_GLOBAL_NOCACHE is the file's", fcntl(dir, F_GLOBAL_NOCACHE, 1) == 0 && fcntl(again, F_GLOBAL_NOCACHE, 0) == 1 &&
                                              fcntl(dir, F_GLOBAL_NOCACHE, 0) == 0);
  check("F_CHECK_OPENEVT of a pipe is EBADF", fails(EBADF, fcntl(pp[0], kCheckOpenEvt, 1)));
  close(again), close(other);

  check("F_GETDEFAULTPROTLEVEL is a class", fcntl(fd, kDefaultClass, 0) > 0);
  check("F_GETPROTECTIONCLASS", fcntl(fd, kGetClass, 0) == 4);
  check("F_SETPROTECTIONCLASS is kept", fcntl(fd, kSetClass, 1) == 0 && fcntl(fd, kGetClass, 0) == 1);
  check("F_SETPROTECTIONCLASS of no class is EINVAL", fails(EINVAL, fcntl(fd, kSetClass, 8)));
  struct attrlist al = {.bitmapcount = 5, .commonattr = 0x40000000 /* ATTR_CMN_DATA_PROTECT_FLAGS */};
  uint32_t class = 2;
  struct { uint32_t length, class; } got = {0};
  check("setattrlist sets the same class", setattrlist("file", &al, &class, 4, 0) == 0 && fcntl(fd, kGetClass, 0) == 2 &&
                                               getattrlist("file", &al, &got, sizeof got, 0) == 0 && got.class == 2);
  check("F_GETPROTECTIONCLASS of a pipe is EBADF", fails(EBADF, fcntl(pp[0], kGetClass, 0)));

  check("F_SETIOTYPE of no kind is EINVAL", fails(EINVAL, fcntl(fd, kIoType, 0)) && fails(EINVAL, fcntl(pp[0], kIoType, 2)));
  check("F_SETIOTYPE isochronous", fcntl(fd, kIoType, 1) == 0);
  check("F_SET_GREEDY_MODE", fcntl(fd, kGreedy, 1) == 0 && fails(EBADF, fcntl(pp[0], kGreedy, 1)));
  check("F_MAKECOMPRESSED of a folder is EBADF", fails(EBADF, fcntl(dir, kMakeCompressed, 0)));
  check("F_RECYCLE without its entitlement is EPERM", fails(EPERM, fcntl(fd, kRecycle, 0)));
  if (geteuid()) check("F_MOVEDATAEXTENTS as a user is EPERM", fails(EPERM, fcntl(fd, kMoveData, fd)));
  else check("F_MOVEDATAEXTENTS to itself is EINVAL", fails(EINVAL, fcntl(fd, kMoveData, fd)));
  struct { unsigned flags, reserved; uint64_t ttl; } bg = {0, 0, 1000000000};
  int r = fcntl(fd, kAssertBg, &bg);
  check("F_ASSERT_BG_ACCESS is a system program's",
        r == 0 ? fcntl(fd, kReleaseBg, 0) == 0 && fails(EINVAL, fcntl(dir, kAssertBg, &bg))
               : fails(EPERM, fcntl(fd, kReleaseBg, 0)));
  check("F_MARKDEPENDENCY is EINVAL", fails(EINVAL, fcntl(fd, kMarkDependency, 1)));

  struct { unsigned flags, reserved; int64_t offset, length; } ahead = {0, 0, 0, 100};
  check("F_SPECULATIVE_READ", fcntl(fd, kSpeculative, &ahead) == 0);
  ahead.offset = -1;
  check("F_SPECULATIVE_READ from before the start is EINVAL", fails(EINVAL, fcntl(fd, kSpeculative, &ahead)));
  ahead.offset = 100, ahead.length = INT64_MAX;
  check("F_SPECULATIVE_READ past any end is EOVERFLOW", fails(EOVERFLOW, fcntl(fd, kSpeculative, &ahead)));
  check("F_RDADVISE reads its struct", fails(EFAULT, fcntl(fd, F_RDADVISE, 8)));
  check("F_FREEZE_FS of a pipe is EBADF", fails(EBADF, fcntl(pp[0], F_FREEZE_FS, 0)));
  check("F_CHECK_LV reads its struct", fails(EFAULT, fcntl(fd, kCheckLv, 8)) && fails(EBADF, fcntl(pp[0], kCheckLv, 8)));
  struct { int64_t start, blob; uint64_t size; int orig; } suppl = {0, 0, 0, 999};
  check("F_ADDFILESUPPL of no original is EBADF", fails(EBADF, fcntl(fd, kFileSuppl, &suppl)));
}

static void tags_and_space(int fd) {
  struct { uint32_t flags; uint64_t hash; char name[255]; } tag = {4}, back = {4};
  check("F_QUERY_TAG with no tag is ENOATTR", fails(ENOATTR, fcntl(fd, kTag, &tag)));
  tag.flags = 1;
  check("F_CREATE_TAG of no name is EINVAL", fails(EINVAL, fcntl(fd, kTag, &tag)));
  strcpy(tag.name, "someone");
  check("F_CREATE_TAG", fcntl(fd, kTag, &tag) == 0 && tag.hash);
  check("F_QUERY_TAG", fcntl(fd, kTag, &back) == 0 && !strcmp(back.name, "someone") && back.hash == tag.hash);
  check("no xattr shows it", listxattr("file", NULL, 0, 0) == 0);
  tag.flags = 2;
  check("F_DELETE_TAG", fcntl(fd, kTag, &tag) == 0 && fails(ENOATTR, fcntl(fd, kTag, &back)));

  int to = open("other", O_CREAT | O_RDWR, 0644);
  struct { uint32_t flags; int mode; int64_t offset, length, got; } room = {0, 3 /* F_PEOFPOSMODE */, 0, 1 << 20, 0};
  struct stat from, was, now;
  fstat(to, &was);
  check("F_PREALLOCATE", fcntl(fd, F_PREALLOCATE, &room) == 0);
  check("F_TRANSFEREXTENTS", fcntl(fd, kTransfer, to) == 0 && fstat(to, &now) == 0 && fstat(fd, &from) == 0);
  check("hands the space over", now.st_blocks - was.st_blocks >= 2048 && from.st_blocks < 2048);
  check("and leaves the sizes", now.st_size == 0 && from.st_size == 0);
  close(to);
  unlink("other");
  char page[8192], read_[8192];
  memset(page, 7, sizeof page);
  pwrite(fd, page, sizeof page, 0);
  struct { int64_t offset, length; } trim = {4096, 4096};
  if (geteuid()) {
    check("F_TRIM_ACTIVE_FILE as a user is EACCES", fails(EACCES, fcntl(fd, kTrim, &trim)));
  } else {
    check("F_TRIM_ACTIVE_FILE", fcntl(fd, kTrim, &trim) == 0 && pread(fd, read_, sizeof read_, 0) == 8192 &&
                                    read_[4095] == 7 && read_[4096] == 0);
  }
  ftruncate(fd, 0);
}

static void ioctls(int fd, const int* pp) {
  check("an ioctl of two kinds is EINVAL", fails(EINVAL, fcntl(fd, (int)0xa0004101, 0)));
  check("FSIOC_FIOSEEKHOLE is not for fcntl", fails(EINVAL, fcntl(fd, (int)0xc0084110, 0)));
  check("an unknown ioctl of a file is ENOTTY", fails(ENOTTY, fcntl(fd, (int)0x40045a7f, 0)));
  check("an unknown ioctl of a pipe is EBADF", fails(EBADF, fcntl(pp[0], (int)0x40045a7f, 0)));
  int tty = open("/dev/ptmx", O_RDWR);
  struct winsize ws = {.ws_row = 7};
  int r = __fcntl(tty, (int)TIOCGWINSZ, &ws);  // fcntl() cuts an argument it does not know to an int
  check("a device's ioctl works", tty >= 0 && r == 0 && ws.ws_row == 0);
  close(tty);
}

static void no_sigpipe(int fd) {
  check("F_SETNOSIGPIPE of a file", fcntl(fd, kGetNoSigPipe, 0) == 0 && fcntl(fd, kNoSigPipe, 1) == 0 &&
                                        fcntl(fd, kGetNoSigPipe, 0) == 1 && fcntl(fd, kNoSigPipe, 0) == 0);
  signal(SIGPIPE, SIG_DFL);
  if (mkfifo("fifo", 0600)) return check("mkfifo", 0);
  int r = open("fifo", O_RDWR), w = open("fifo", O_WRONLY);
  fcntl(w, kNoSigPipe, 1);
  close(r);
  check("a named pipe's writer is spared SIGPIPE", fails(EPIPE, (int)write(w, "x", 1)));
  close(w);
  unlink("fifo");
}

static int open_in_child(int fd) {
  int st;
  pid_t pid = fork();
  if (!pid) _exit(fcntl(fd, F_GETFD) < 0);
  return waitpid(pid, &st, 0) == pid && WEXITSTATUS(st) == 0;
}

static void clofork(int fd) {
  int f = open("file", O_RDWR | CLOFORK), q = kqueue();
  check("O_CLOFORK shows in F_GETFD", fcntl(f, F_GETFD) == 2 && fcntl(fd, F_GETFD) == 0);
  check("a kqueue is close-on-fork", (fcntl(q, F_GETFD) & 2) && fcntl(q, kGetConfined, 0) == 1);
  check("a child has not the one but the other", !open_in_child(f) && open_in_child(fd));
  uint32_t info[44] = {0};  // struct vnode_fdinfo; its second word is fi_status, PROC_FP_CLFORK 4
  check("a process listing says so", proc_pidfdinfo(getpid(), f, 1, info, sizeof info) > 0 && (info[1] & 4));
  int both[2];
  check("F_SETFD takes FD_CLOEXEC and FD_CLOFORK together",
        fcntl(fd, F_SETFD, 3) == 0 && fcntl(fd, F_GETFD) == 3);
  check("F_SETFD takes FD_CLOFORK alone", fcntl(fd, F_SETFD, 2) == 0 && fcntl(fd, F_GETFD) == 2);
  check("F_SETFD ignores flags it does not know", fcntl(fd, F_SETFD, 0x101) == 0 && fcntl(fd, F_GETFD) == 1);
  check("F_SETFD clears both", fcntl(fd, F_SETFD, 0) == 0 && fcntl(fd, F_GETFD) == 0);
  check("pipe2 with O_CLOFORK marks both ends",
        pipe2(both, CLOFORK) == 0 && fcntl(both[0], F_GETFD) == 2 && fcntl(both[1], F_GETFD) == 2);
  close(both[0]), close(both[1]);
  int copy = dup(f);
  check("a dup is not close-on-fork", fcntl(copy, F_GETFD) == 0 && open_in_child(copy));
  close(copy);
  copy = dup(f);
  check("F_SETCONFINED with a duplicate is EAGAIN", fails(EAGAIN, fcntl(f, kSetConfined, 1)));
  close(copy);
  check("F_SETCONFINED 0 is EPERM", fails(EPERM, fcntl(f, kSetConfined, 0)));
  check("F_SETCONFINED needs close-on-fork", fails(EBADF, fcntl(fd, kSetConfined, 1)) && fcntl(fd, kGetConfined, 0) == 0);
  check("F_SETCONFINED", fcntl(f, kGetConfined, 0) == 0 && fcntl(f, kSetConfined, 1) == 0 && fcntl(f, kGetConfined, 0) == 1);
  copy = dup(f);
  check("a confined file's dup is close-on-fork", fcntl(copy, F_GETFD) == 2 && !open_in_child(copy));
  close(copy);
  int sock[2];
  unsigned port;
  struct iovec iov = {"x", 1};
  struct { struct cmsghdr h; int fd; } right = {{sizeof right, SOL_SOCKET, SCM_RIGHTS}, f};
  struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = &right, .msg_controllen = sizeof right};
  check("a confined file is not sent", socketpair(AF_UNIX, SOCK_STREAM, 0, sock) == 0 &&
                                           fails(EINVAL, (int)sendmsg(sock[0], &msg, 0)) &&
                                           fails(EINVAL, fileport_makeport(f, &port)));
  right.fd = fd;
  check("another is", sendmsg(sock[0], &msg, 0) == 1);
  close(sock[0]), close(sock[1]), close(f), close(q);
  f = open("file", O_RDWR);
  check("the number is clean when it is used again",
        fcntl(f, F_GETFD) == 0 && fcntl(f, kGetConfined, 0) == 0 && open_in_child(f));
  close(f);
}

static void locks(int fd, const int* pp) {
  int go[2], ready[2];
  if (pipe(go) || pipe(ready)) return check("pipe", 0);
  pid_t kids[2];
  for (int i = 0; i < 2; ++i) {  // the first locks bytes 0-9, the second 20-29
    if ((kids[i] = fork())) {
      char c;
      if (read(ready[0], &c, 1) != 1) return check("child", 0);
      continue;
    }
    struct flock own = {.l_start = i * 20, .l_len = 10, .l_type = F_WRLCK, .l_whence = SEEK_SET};
    char c = 0;
    if (fcntl(fd, F_SETLK, &own)) _exit(1);
    write(ready[1], &c, 1);
    close(go[1]);
    read(go[0], &c, 1);
    _exit(0);
  }
  struct flock q = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_pid = kids[1]};
  check("F_GETLKPID finds the process's lock past another's",
        fcntl(fd, kGetLkPid, &q) == 0 && q.l_type == F_WRLCK && q.l_pid == kids[1] && q.l_start == 20 && q.l_len == 10);
  q = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_pid = kids[0]};
  check("F_OFD_GETLKPID too", fcntl(fd, kOfdGetLkPid, &q) == 0 && q.l_pid == kids[0] && q.l_start == 0);
  q = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_pid = getpid()};
  check("a process with no lock has none", fcntl(fd, kGetLkPid, &q) == 0 && q.l_type == F_UNLCK && q.l_pid == getpid());
  lseek(fd, 12, SEEK_SET);
  q = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_CUR, .l_start = 1, .l_len = 2, .l_pid = 5};
  check("a free range comes back counted from the start",
        fcntl(fd, F_GETLK, &q) == 0 && q.l_type == F_UNLCK && q.l_start == 13 && q.l_len == 2 && q.l_pid == 5);
  check("a pipe has no locks", fails(EBADF, fcntl(pp[1], F_SETLK, &q)));
  close(go[1]);
  for (int i = 0; i < 2; ++i) waitpid(kids[i], NULL, 0);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  char folder[] = "/tmp/fcntlprivateXXXXXX";
  if (!mkdtemp(folder) || chdir(folder)) return 1;
  int fd = open("file", O_CREAT | O_RDWR, 0644), dir = open(".", O_RDONLY), pp[2];
  if (fd < 0 || dir < 0 || pipe(pp)) return 1;
  from_folder(dir, fd, pp);
  vnode_ones(fd, dir, pp);
  tags_and_space(fd);
  ioctls(fd, pp);
  no_sigpipe(fd);
  clofork(fd);
  locks(fd, pp);
  check("UF_APPEND", fchflags(fd, UF_APPEND) == 0);
  int app = open("file", O_WRONLY | O_APPEND);
  check("an append-only file keeps O_APPEND", app >= 0 && fails(EPERM, fcntl(app, F_SETFL, 0)));
  fchflags(fd, 0);
  check("and an ordinary one does not", fcntl(app, F_SETFL, 0) == 0);
  unlink("file");
  chdir("/");
  rmdir(folder);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
