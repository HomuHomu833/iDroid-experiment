// SPDX-License-Identifier: GPL-3.0-or-later

// The fcntl commands that only a program with an entitlement may use (fcntlentitled.entitlements):
// a folder's seek to a name, the extensions of packages, macOS's file leases, and fsctl's slowed disk.
// Answers from XNU bsd/kern/kern_descrip.c, bsd/vfs/vfs_subr.c and bsd/vfs/vfs_disk_conditioner.c.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

enum { kPackageCheck = 52, kSetLease = 106, kGetLease = 107, kDirSeek = 114 };
enum { kReadLease = 1, kNoLease = 2, kWriteLease = 3 };           // F_RDLCK, F_UNLCK, F_WRLCK
enum { kDowngrade = 0x200, kRelease = 0x400 };                    // NOTE_LEASE_*
enum { kMaterialize = 3 };  // IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: who may break a lease by reading
extern int setiopolicy_np(int type, int scope, int policy);
extern int fsctl(const char* path, unsigned long request, void* data, unsigned options);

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

static void folder_seek(void) {
  char name[32];
  for (int i = 0; i < 300; ++i) {
    snprintf(name, sizeof name, "entry%d", i);
    close(open(name, O_CREAT | O_RDWR, 0644));
  }
  DIR* dir = opendir(".");
  int ok = 1, seen = 0;
  for (int i = 0; i < 300; i += 23) {
    snprintf(name, sizeof name, "entry%d", i);
    struct { const char* name; uint32_t flags; int64_t offset; } seek = {name, 0, -1};
    if (fcntl(dirfd(dir), kDirSeek, &seek)) { ok = 0; break; }
    DIR* from = fdopendir(dup(dirfd(dir)));
    struct dirent* e = readdir(from);
    ok &= seek.offset >= 0 && e && !strcmp(e->d_name, name);
    ++seen;
    closedir(from);
  }
  check("F_DIRLSEEK: the folder is read from that name on", ok && seen);
  struct { const char* name; uint32_t flags; int64_t offset; } seek = {"nothing", 0, 0};
  check("F_DIRLSEEK to no entry is ENOENT", fails(ENOENT, fcntl(dirfd(dir), kDirSeek, &seek)));
  seek.name = "a/b";
  check("F_DIRLSEEK to a path is EINVAL", fails(EINVAL, fcntl(dirfd(dir), kDirSeek, &seek)));
  closedir(dir);
  for (int i = 0; i < 300; ++i) {
    snprintf(name, sizeof name, "entry%d", i);
    unlink(name);
  }
}

static void packages(int fd) {
  char names[2][8] = {"bundle", "app"};
  struct { const void* names; uint32_t count, width; } exts = {names, 2, sizeof names[0]};
  const unsigned long set = 0x80104102;  // FSIOC_SET_PACKAGE_EXTS
  exts.width = 256;
  check("FSIOC_SET_PACKAGE_EXTS checks its widths", fails(EINVAL, fsctl("/", set, &exts, 0)));
  exts.width = sizeof names[0];
  check("FSIOC_SET_PACKAGE_EXTS", fsctl("/", set, &exts, 0) == 0);
  check("F_PATHPKG_CHECK: which part is a package", fcntl(fd, kPackageCheck, "/a/b.d/Foo.APP/c.bundle") == 2);
  check("F_PATHPKG_CHECK: a longer extension is none", fcntl(fd, kPackageCheck, "/Foo.apps/x") == -1);
  check("F_PATHPKG_CHECK: nor is a name that starts with a dot", fcntl(fd, kPackageCheck, "/.x.app") == -1);
}

// What the queue tells of the file within `ms`.
static unsigned hears(int q, int ms) {
  struct kevent k;
  struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
  return kevent(q, NULL, 0, &k, 1, &t) == 1 ? k.fflags : 0;
}
static double now(void) {
  struct timeval t;
  gettimeofday(&t, NULL);
  return t.tv_sec + t.tv_usec / 1e6;
}
static int ends_well(pid_t pid) {
  int st;
  return waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
static int runs_on(pid_t pid) {
  usleep(150000);
  return waitpid(pid, NULL, WNOHANG) == 0;
}

static void slow_disk(int fd) {
  struct { int on; uint64_t access_usec, read_mbps, write_mbps; int ssd; uint32_t limits[5]; } want = {1, 60000, 0, 0, 1, {0}}, got;
  const unsigned long get = 0x40384112, set = 0x80384113;  // DISK_CONDITIONER_IOC_GET, _SET
  if (geteuid()) {
    check("DISK_CONDITIONER_IOC_SET as a user is EPERM", fails(EPERM, fsctl(".", set, &want, 0)));
    return;
  }
  check("DISK_CONDITIONER_IOC_SET", fsctl(".", set, &want, 0) == 0 && fsctl(".", get, &got, 0) == 0);
  check("is kept, with the device's limits", got.on == 1 && got.access_usec == 60000 && got.ssd == 1 && got.limits[0] == 32);
  double from = now();
  pwrite(fd, "x", 1, 0);
  check("a write takes as long", now() - from >= 0.06);
  want.on = 0;
  int off = fsctl(".", set, &want, 0);
  from = now();
  pwrite(fd, "x", 1, 0);
  check("until it is off", off == 0 && now() - from < 0.05);
}

static pid_t opener(int flags, int policy) {
  pid_t pid = fork();
  if (pid) return pid;
  setiopolicy_np(kMaterialize, 0, policy);
  int f = open("file", flags);
  _exit(f < 0 ? errno : 0);
}

static void leases(void) {
  int fd = open("file", O_RDONLY), other = open("file", O_RDONLY), q = kqueue();
  check("no lease at first", fcntl(fd, kGetLease) == kNoLease && fails(ENOLCK, fcntl(fd, kSetLease, kNoLease)));
  check("a write lease of a file open twice is EAGAIN", fails(EAGAIN, fcntl(fd, kSetLease, kWriteLease)));
  check("unless two opens are expected", fcntl(fd, kSetLease, kWriteLease | 2 << 2) == 0 && fcntl(other, kGetLease) == kWriteLease);
  check("another open file does not give it back", fails(ENOLCK, fcntl(other, kSetLease, kNoLease)));
  int copy = dup(fd);
  check("a duplicate does", fcntl(copy, kSetLease, kNoLease) == 0 && fcntl(fd, kGetLease) == kNoLease);
  close(copy), close(other);

  struct kevent k;
  EV_SET(&k, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, kDowngrade | kRelease, 0, 0);
  check("the notes of leases", kevent(q, &k, 1, NULL, 0, NULL) == 0 && fcntl(fd, kSetLease, kWriteLease) == 0);
  close(open("file", O_RDONLY));
  check("the holder's own open breaks nothing", hears(q, 50) == 0 && fcntl(fd, kGetLease) == kWriteLease);
  check("nor a reader's that takes dataless files as they are", ends_well(opener(O_RDONLY, 1)) && hears(q, 50) == 0);

  pid_t pid = opener(O_RDONLY, 2);
  check("a reader has the holder told NOTE_LEASE_DOWNGRADE", hears(q, 2000) == kDowngrade);
  check("and waits", runs_on(pid));
  check("until it is one for reading", fcntl(fd, kSetLease, kReadLease | 8 << 2) == 0 && ends_well(pid));

  int st;
  pid = opener(O_WRONLY | O_NONBLOCK, 2);
  waitpid(pid, &st, 0);
  check("a writer that will not wait has EWOULDBLOCK", WEXITSTATUS(st) == EWOULDBLOCK);
  check("and the holder is told NOTE_LEASE_RELEASE", hears(q, 2000) == kRelease);
  pid = opener(O_RDWR, 2);
  check("a writer waits", runs_on(pid));
  check("until the lease is given back", fcntl(fd, kSetLease, kNoLease) == 0 && ends_well(pid));

  fcntl(fd, kSetLease, kWriteLease);
  if (!(pid = fork())) {
    close(fd);  // else the lease would go on with the child's copy
    _exit(truncate("file", 5));
  }
  check("truncate breaks it as well", hears(q, 2000) == kRelease && runs_on(pid));
  close(q);
  close(fd);
  check("and a close ends it", ends_well(pid));

  // A holder that is killed.
  int ready[2];
  pipe(ready);
  if (!(pid = fork())) {
    int f = open("file", O_RDONLY), r = fcntl(f, kSetLease, kWriteLease);
    write(ready[1], &r, 4);
    pause();
  }
  int placed = -1;
  read(ready[0], &placed, 4);
  fd = open("file", O_RDONLY);
  check("another process's lease", placed == 0 && fcntl(fd, kGetLease) == kWriteLease);
  kill(pid, SIGKILL);
  double from = now();
  int w = open("file", O_RDWR);
  check("goes with it", w >= 0 && now() - from < 5);
  waitpid(pid, NULL, 0);
  check("a file open for writing gets no read lease", fails(EAGAIN, fcntl(fd, kSetLease, kReadLease)));
  close(w), close(fd);

  // A folder's: every change of what is in it.
  int dir = open(".", O_RDONLY);
  check("a folder gets no write lease", fails(ENOTSUP, fcntl(dir, kSetLease, kWriteLease)));
  q = kqueue();
  EV_SET(&k, dir, EVFILT_VNODE, EV_ADD | EV_CLEAR, kRelease, 0, 0);
  kevent(q, &k, 1, NULL, 0, NULL);
  static const char* const kWhat[] = {"mkdir", "rename", "rmdir", "chmod", "write"};
  for (int i = 0; i < 5; ++i) {
    char what[64];
    int placed_ = fcntl(dir, kSetLease, kReadLease);
    if (!(pid = fork())) {
      int f = i == 4 ? open("file", O_WRONLY) : -1;
      _exit(i == 0 ? mkdir("made", 0755) : i == 1 ? rename("made", "moved") : i == 2 ? rmdir("moved")
            : i == 3 ? chmod("file", 0600) : write(f, "x", 1) != 1);
    }
    int told = hears(q, 2000) == kRelease;
    snprintf(what, sizeof what, "%s breaks the folder's read lease", kWhat[i]);
    check(what, placed_ == 0 && told && runs_on(pid) && fcntl(dir, kSetLease, kNoLease) == 0 && ends_well(pid));
  }
  close(q), close(dir);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  char folder[] = "/tmp/fcntlentitledXXXXXX";
  if (!mkdtemp(folder) || chdir(folder)) return 1;
  int fd = open("file", O_CREAT | O_RDWR, 0644);
  if (fd < 0) return 1;
  folder_seek();
  packages(fd);
  slow_disk(fd);
  errno = 0;
  int none = fcntl(fd, kGetLease) == -1;
  close(fd);
  if (none) check("an iOS kernel has no leases", errno == ENOTTY);
  else leases();
  unlink("file");
  chdir("/");
  rmdir(folder);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
