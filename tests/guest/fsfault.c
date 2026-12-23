// SPDX-License-Identifier: GPL-3.0-or-later

// Filesystem, poll/select, and advisory-lock calls in kernel/bsd_fs.cpp and kernel/bsd_lock.cpp
// given unmapped (PROT_NONE) or read-only (PROT_READ) guest pointers answer EFAULT, as XNU's
// copyin/copyout do, without faulting the kernel. Valid pointers keep their normal behavior.
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>

// Origin of these BSD system call numbers: kernel/gen/trap_names.inc (generated from
// XNU's system call table by tools/gen_trap_names.py). Calling them via syscall(2) avoids
// libc wrappers standing between the invalid pointer and the kernel's EFAULT.
#define BSD_getlogin 49
#define BSD_fcntl 92
#define BSD_select 93
#define BSD_utimes 138
#define BSD_futimes 139
#define BSD_poll 230
#define BSD_statfs64 345
#define BSD_fstatfs64 346
#define BSD_getfsstat64 347
#define BSD_pselect 394

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static long bsd(int number, long a, long b, long c, long d, long e, long f) {
  return syscall(number, a, b, c, d, e, f);
}
#pragma clang diagnostic pop

static void check_statfs(void* bad, void* ro) {
  struct statfs sfs;
  assert(bsd(BSD_statfs64, (long)"/", (long)&sfs, 0, 0, 0, 0) == 0);
  errno = 0;
  assert(bsd(BSD_statfs64, (long)"/", (long)bad, 0, 0, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_statfs64, (long)"/", (long)ro, 0, 0, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_statfs64, (long)bad, 0, 0, 0, 0, 0) == -1 && errno == EFAULT);

  int fd = open("/", O_RDONLY);
  assert(fd >= 0);
  assert(bsd(BSD_fstatfs64, fd, (long)&sfs, 0, 0, 0, 0) == 0);
  errno = 0;
  assert(bsd(BSD_fstatfs64, fd, (long)bad, 0, 0, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_fstatfs64, fd, (long)ro, 0, 0, 0, 0) == -1 && errno == EFAULT);
  close(fd);

  long n = bsd(BSD_getfsstat64, 0, 0, MNT_NOWAIT, 0, 0, 0);
  assert(n > 0);
  assert(bsd(BSD_getfsstat64, (long)&sfs, sizeof sfs, MNT_NOWAIT, 0, 0, 0) == 1);
  errno = 0;
  assert(bsd(BSD_getfsstat64, (long)bad, sizeof sfs, MNT_NOWAIT, 0, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_getfsstat64, (long)ro, sizeof sfs, MNT_NOWAIT, 0, 0, 0) == -1 && errno == EFAULT);
}

static void check_utimes_and_locks(void* bad, void* ro) {
  char path[] = "/tmp/idroid-fsfault-XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0);

  struct timeval tv[2] = {{1700000000, 0}, {1700000000, 0}};
  assert(bsd(BSD_utimes, (long)path, (long)tv, 0, 0, 0, 0) == 0);
  errno = 0;
  assert(bsd(BSD_utimes, (long)path, (long)bad, 0, 0, 0, 0) == -1 && errno == EFAULT);

  assert(bsd(BSD_futimes, fd, (long)tv, 0, 0, 0, 0) == 0);
  errno = 0;
  assert(bsd(BSD_futimes, fd, (long)bad, 0, 0, 0, 0) == -1 && errno == EFAULT);

  struct flock fl;
  memset(&fl, 0, sizeof fl);
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  assert(bsd(BSD_fcntl, fd, F_GETLK, (long)&fl, 0, 0, 0) == 0);
  errno = 0;
  assert(bsd(BSD_fcntl, fd, F_GETLK, (long)bad, 0, 0, 0) == -1 && errno == EFAULT);
  // Seed a valid flock into a page before making it read-only so F_GETLK passes
  // l_type validation and exercises the EFAULT path on copyout.
  void* ro_fl = mmap(NULL, (size_t)getpagesize(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(ro_fl != MAP_FAILED);
  memcpy(ro_fl, &fl, sizeof fl);
  assert(mprotect(ro_fl, (size_t)getpagesize(), PROT_READ) == 0);
  errno = 0;
  assert(bsd(BSD_fcntl, fd, F_GETLK, (long)ro_fl, 0, 0, 0) == -1 && errno == EFAULT);
  assert(munmap(ro_fl, (size_t)getpagesize()) == 0);
  (void)ro;
  errno = 0;
  assert(bsd(BSD_fcntl, fd, F_SETLK, (long)bad, 0, 0, 0) == -1 && errno == EFAULT);

  close(fd);
  unlink(path);
}

static void check_poll_and_select(void* bad, void* ro) {
  assert(bsd(BSD_poll, 0, 0, 0, 0, 0, 0) == 0);

  int pfd[2];
  assert(pipe(pfd) == 0);

  struct pollfd p = {pfd[1], POLLOUT, 0};
  assert(bsd(BSD_poll, (long)&p, 1, 0, 0, 0, 0) == 1);
  errno = 0;
  assert(bsd(BSD_poll, (long)bad, 1, 0, 0, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_poll, (long)ro, 1, 0, 0, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_poll, 0, 1, 0, 0, 0, 0) == -1 && errno == EFAULT);

  fd_set rfds;
  FD_ZERO(&rfds);
  FD_SET(pfd[0], &rfds);
  struct timeval tv = {0, 0};
  assert(bsd(BSD_select, pfd[0] + 1, (long)&rfds, 0, 0, (long)&tv, 0) == 0);
  errno = 0;
  assert(bsd(BSD_select, pfd[0] + 1, (long)bad, 0, 0, (long)&tv, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_select, pfd[0] + 1, (long)ro, 0, 0, (long)&tv, 0) == -1 && errno == EFAULT);
  FD_ZERO(&rfds);
  FD_SET(pfd[0], &rfds);
  errno = 0;
  assert(bsd(BSD_select, pfd[0] + 1, (long)&rfds, 0, 0, (long)bad, 0) == -1 && errno == EFAULT);

  struct timespec ts = {0, 0};
  FD_ZERO(&rfds);
  FD_SET(pfd[0], &rfds);
  assert(bsd(BSD_pselect, pfd[0] + 1, (long)&rfds, 0, 0, (long)&ts, 0) == 0);
  errno = 0;
  assert(bsd(BSD_pselect, pfd[0] + 1, (long)bad, 0, 0, (long)&ts, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_pselect, pfd[0] + 1, (long)ro, 0, 0, (long)&ts, 0) == -1 && errno == EFAULT);
  FD_ZERO(&rfds);
  FD_SET(pfd[0], &rfds);
  errno = 0;
  assert(bsd(BSD_pselect, pfd[0] + 1, (long)&rfds, 0, 0, (long)bad, 0) == -1 && errno == EFAULT);

  close(pfd[0]);
  close(pfd[1]);
}

static void check_getlogin(void* bad, void* ro) {
  char name[64] = {0};
  assert(bsd(BSD_getlogin, (long)name, sizeof name, 0, 0, 0, 0) == 0);
  assert(name[0] != '\0');
  errno = 0;
  assert(bsd(BSD_getlogin, (long)bad, 32, 0, 0, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_getlogin, (long)ro, 32, 0, 0, 0, 0) == -1 && errno == EFAULT);
}

static void check_getattrlistbulk_partial(void) {
  char dir[] = "/tmp/idroid-fsfault-dir-XXXXXX";
  assert(mkdtemp(dir) != NULL);
  for (int i = 0; i < 6; ++i) {
    char p[256];
    snprintf(p, sizeof p, "%s/file_%02d_longname", dir, i);
    int f = open(p, O_CREAT | O_RDWR, 0600);
    assert(f >= 0);
    close(f);
  }
  size_t page = (size_t)getpagesize();
  char* mem = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(mem != MAP_FAILED);
  assert(mprotect(mem + page, page, PROT_NONE) == 0);
  int dfd = open(dir, O_RDONLY);
  assert(dfd >= 0);
  struct attrlist al;
  memset(&al, 0, sizeof al);
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME;

  char* buf = mem + page - 80;
  errno = 0;
  int r1 = getattrlistbulk(dfd, &al, buf, 4096, 0);
  assert(r1 >= 1 && r1 < 6);
  char okbuf[4096];
  int r2 = getattrlistbulk(dfd, &al, okbuf, sizeof okbuf, 0);
  assert(r1 + r2 == 6);

  close(dfd);
  munmap(mem, 2 * page);
  for (int i = 0; i < 6; ++i) {
    char p[256];
    snprintf(p, sizeof p, "%s/file_%02d_longname", dir, i);
    unlink(p);
  }
  rmdir(dir);
}

int main(void) {
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  void* ro = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(bad != MAP_FAILED && ro != MAP_FAILED);

  check_statfs(bad, ro);
  check_utimes_and_locks(bad, ro);
  check_poll_and_select(bad, ro);
  check_getlogin(bad, ro);
  check_getattrlistbulk_partial();

  assert(munmap(bad, page) == 0);
  assert(munmap(ro, page) == 0);
  puts("done");
}
