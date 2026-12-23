// SPDX-License-Identifier: GPL-3.0-or-later

// Folder listings, files by number and pthread's registration, given memory that is not there
// or cannot be written: EFAULT, no crash, and no entry lost. Behavior: XNU
// bsd/vfs/vfs_syscalls.c (getdirentries64, openbyid_np, fsgetpath), libpthread
// kern/kern_support.c (_bsdthread_register).
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

// XNU bsd/kern/syscalls.master, by kernel/gen/trap_names.inc.
enum { GETDIRENTRIES = 196, GETDIRENTRIES64 = 344, BSDTHREAD_REGISTER = 366, FSGETPATH = 427, OPENBYID = 479 };
enum { FILES = 40 };

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static long call(int number, long a, long b, long c, long d, long e, long f, long g) {
  errno = 0;
  return syscall(number, a, b, c, d, e, f, g);
}
#pragma clang diagnostic pop
#define FAILS(error, ...) (call(__VA_ARGS__) == -1 && errno == (error))

// Reads what is left of a folder, and how many of its entries are file_N.
static int rest(int fd, char* buf, size_t size, int* total, uint32_t* last_flags) {
  int64_t at;
  int files = 0;
  long n;
  *total = 0;
  while (memset(buf + size - 4, 0xff, 4), (n = call(GETDIRENTRIES64, fd, (long)buf, (long)size, (long)&at, 0, 0, 0)) > 0) {
    for (long i = 0; i < n;) {
      uint16_t length;
      memcpy(&length, buf + i + 16, 2);
      files += !strncmp(buf + i + 21, "file_", 5);
      ++*total;
      i += length;
    }
  }
  memcpy(last_flags, buf + size - 4, 4);
  return n < 0 ? -1 : files;
}

int main(void) {
  const size_t page = (size_t)getpagesize();
  char* gone = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  char* fixed = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  char* edge = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  mprotect(edge + page, page, PROT_NONE);
  static char buf[4096];
  char dir[] = "/tmp/dirfault-XXXXXX", path[128];
  mkdtemp(dir);
  for (int i = 0; i < FILES; ++i) {
    snprintf(path, sizeof path, "%s/file_%02d", dir, i);
    close(open(path, O_CREAT | O_RDWR, 0600));
  }
  int64_t at = 0;
  int total = 0;
  uint32_t flags = 0;
  int fd = open(dir, O_RDONLY);
  check("getdirentries64: EFAULT",
        FAILS(EFAULT, GETDIRENTRIES64, fd, (long)gone, 4096, (long)&at, 0, 0, 0) &&
            FAILS(EFAULT, GETDIRENTRIES64, fd, (long)fixed, 4096, (long)&at, 0, 0, 0) &&
            FAILS(EFAULT, GETDIRENTRIES64, fd, (long)(edge + page - 40), 512, (long)&at, 0, 0, 0));
  check("getdirentries: EFAULT", FAILS(EFAULT, GETDIRENTRIES, fd, (long)gone, 4096, (long)&at, 0, 0, 0) &&
                                     FAILS(EFAULT, GETDIRENTRIES, fd, (long)fixed, 4096, (long)&at, 0, 0, 0));
  check("no descriptor comes first: EBADF", FAILS(EBADF, GETDIRENTRIES64, -1, (long)gone, 4096, (long)&at, 0, 0, 0));
  check("and no entry is lost", rest(fd, buf, sizeof buf, &total, &flags) == FILES && total == FILES + 2);
  check("the end sets GETDIRENTRIES64_EOF", flags == 1);
  lseek(fd, 0, SEEK_SET);
  check("a small buffer lists them all too", rest(fd, buf, 1024, &total, &flags) == FILES && total == FILES + 2 && flags == 1);
  lseek(fd, 0, SEEK_SET);
  memset(buf, 0xff, sizeof buf);
  check("entries keep off the flags", call(GETDIRENTRIES64, fd, (long)buf, 1024, (long)&at, 0, 0, 0) > 0 &&
                                          (memcpy(&flags, buf + 1020, 4), flags <= 1));
  memset(buf, 0x55, sizeof buf);
  lseek(fd, 0, SEEK_SET);
  check("a buffer under 1024 has none", call(GETDIRENTRIES64, fd, (long)buf, 1023, (long)&at, 0, 0, 0) > 0 && buf[1023] == 0x55);
  lseek(fd, 0, SEEK_SET);
  check("*position: EFAULT", FAILS(EFAULT, GETDIRENTRIES64, fd, (long)buf, 512, (long)fixed, 0, 0, 0) &&
                                 FAILS(EFAULT, GETDIRENTRIES64, fd, (long)buf, 512, 0, 0, 0, 0));
  close(fd);

  // /dev ends in names that are made up here: its two halves go back as one.
  int whole = 0, after = 0;
  int master = posix_openpt(O_RDWR | O_NOCTTY), dev = open("/dev", O_RDONLY);
  grantpt(master);
  unlockpt(master);
  int tty = open(ptsname(master), O_RDWR | O_NOCTTY);
  rest(dev, buf, sizeof buf, &whole, &flags);
  close(dev);
  dev = open("/dev", O_RDONLY);
  int faults = 0;
  for (;;) {
    if (FAILS(EFAULT, GETDIRENTRIES64, dev, (long)gone, 512, (long)&at, 0, 0, 0)) ++faults;
    long n = call(GETDIRENTRIES64, dev, (long)buf, 512, (long)&at, 0, 0, 0);
    if (n <= 0) break;
    for (long i = 0; i < n; ++after) {
      uint16_t length;
      memcpy(&length, buf + i + 16, 2);
      i += length;
    }
  }
  check("/dev, with a bad read before each good one", whole > 2 && after == whole && faults > 1);
  if (after != whole) printf("(%d of %d, %d faults)\n", after, whole, faults);
  close(dev);
  close(tty);
  close(master);

  struct stat st;
  snprintf(path, sizeof path, "%s/file_00", dir);
  stat(path, &st);
  int32_t fsid[2] = {st.st_dev, 0};
  uint64_t number = st.st_ino;
  fd = (int)call(OPENBYID, (long)fsid, (long)&number, O_RDONLY, 0, 0, 0, 0);
  check("openbyid_np", fd >= 0);
  close(fd);
  check("its pointers: EFAULT", FAILS(EFAULT, OPENBYID, (long)gone, (long)&number, O_RDONLY, 0, 0, 0, 0) &&
                                    FAILS(EFAULT, OPENBYID, (long)fsid, (long)gone, O_RDONLY, 0, 0, 0, 0));
  check("fsgetpath", call(FSGETPATH, (long)buf, 1024, (long)fsid, (long)number, 0, 0, 0) > 0 && strstr(buf, "file_00"));
  check("its pointers: EFAULT", FAILS(EFAULT, FSGETPATH, (long)gone, 1024, (long)fsid, (long)number, 0, 0, 0) &&
                                    FAILS(EFAULT, FSGETPATH, (long)fixed, 1024, (long)fsid, (long)number, 0, 0, 0) &&
                                    FAILS(EFAULT, FSGETPATH, (long)buf, 1024, (long)gone, (long)number, 0, 0, 0));
  pid_t child = fork();
  if (!child) {  // no thread is made after it
    _exit(FAILS(EFAULT, BSDTHREAD_REGISTER, 0, 0, 0, (long)gone, 56, 0, 0) &&
                  FAILS(EINVAL, BSDTHREAD_REGISTER, 0, 0, 0, (long)fixed, 56, 0, 0)
              ? 0
              : 1);
  }
  int status = -1;
  waitpid(child, &status, 0);
  check("bsdthread_register: EFAULT, EINVAL where it cannot answer", status == 0);

  for (int i = 0; i < FILES; ++i) {
    snprintf(path, sizeof path, "%s/file_%02d", dir, i);
    unlink(path);
  }
  rmdir(dir);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
