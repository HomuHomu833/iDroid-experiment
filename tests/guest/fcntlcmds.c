// SPDX-License-Identifier: GPL-3.0-or-later

// fcntl commands as XNU bsd/kern/kern_descrip.c answers them: the file-only ones are EBADF of a
// pipe, F_PREALLOCATE checks its position mode and writes back what it allocated, F_SETSIZE
// needs a writable descriptor, and a pipe reads its F_SETOWN owner back negated.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// Commands whose numbers or structs only private or recent headers have (XNU bsd/sys/fcntl.h).
struct l2p { unsigned int flags; long long contig, dev; } __attribute__((packed, aligned(4)));
struct sigsinfo { long long start; int request, platform; };
struct fsigs { long long start; void* blob; unsigned long blob_size, size; unsigned char cdhash[20]; int type; };
struct dirseek { const char* name; unsigned int flags; long long offset; };
static int fails(int err, int r) { return r == -1 && errno == err; }

static void rest(const char* self, int fd, const int* p) {
  struct stat st;
  char buf[8192], got[1024];
  memset(buf, 'x', sizeof buf);
  check("write two blocks", pwrite(fd, buf, sizeof buf, 0) == sizeof buf && ftruncate(fd, 65536) == 0);
  struct l2p l = {7, 4096, 4096};
  int r = fcntl(fd, 65, &l);
  check("F_LOG2PHYS_EXT: a device offset and the run asked for", r == 0 && l.dev > 0 && l.contig == 4096 && !l.flags);
  if (r) printf("  errno %d\n", errno);
  l = (struct l2p){0, 1 << 20, 32768};
  check("F_LOG2PHYS_EXT of a hole is -1, to the end", fcntl(fd, 65, &l) == 0 && l.dev == -1 && l.contig == 32768);
  l = (struct l2p){0, -1, 0};
  check("F_LOG2PHYS_EXT of less than nothing is EINVAL", fails(EINVAL, fcntl(fd, 65, &l)));
  check("F_LOG2PHYS_EXT of a pipe is EBADF", fails(EBADF, fcntl(p[0], 65, &l)));
  check("F_LOG2PHYS_EXT reads its struct first", fails(EFAULT, fcntl(p[0], 65, 8)));
  lseek(fd, 0, SEEK_SET);
  check("F_LOG2PHYS at the file's position", fcntl(fd, 49, &l) == 0 && l.dev > 0 && l.contig == 0);

  check("F_CHKCLEAN of a file", fcntl(fd, 41) == 0);
  check("F_CHKCLEAN of a pipe is EBADF", fails(EBADF, fcntl(p[0], 41)));
  check("F_PATHPKG_CHECK needs a full path", fails(EINVAL, fcntl(fd, 52, "a/b")));
  errno = 0;
  check("F_PATHPKG_CHECK with no package is -1, no error", fcntl(fd, 52, "/a/b") == -1 && errno == 0);
  check("F_SETBACKINGSTORE off HFS is EINVAL", fails(EINVAL, fcntl(fd, 70, 1)));
  check("F_GETCODEDIR is ENOTSUP", fails(ENOTSUP, fcntl(fd, 72, 0)));
  check("F_FINDSIGS is ENOTSUP", fails(ENOTSUP, fcntl(fd, 78, 0)));
  check("F_FINDSIGS of no descriptor is EBADF", fails(EBADF, fcntl(999, 78, 0)));
  check("F_GETPROTECTIONLEVEL is a version", fcntl(fd, 77) > 0);
  check("F_TRANSCODEKEY with no key is ENOTSUP", fails(ENOTSUP, fcntl(fd, 75, buf)));
  if (geteuid() != 0) check("F_TRIM_ACTIVE_FILE as a user is EACCES", fails(EACCES, fcntl(fd, 100, buf)));
  check("F_ATTRIBUTION_TAG reads its struct", fails(EFAULT, fcntl(fd, 111, 8)));

  int dir = open("/tmp", O_RDONLY), exe = open(self, O_RDONLY);
  check("F_TRANSFEREXTENTS to itself is EINVAL", fails(EINVAL, fcntl(fd, 110, fd)));
  check("F_TRANSFEREXTENTS to -1 is EINVAL", fails(EINVAL, fcntl(fd, 110, -1)));
  check("F_TRANSFEREXTENTS to a pipe is EBADF", fails(EBADF, fcntl(fd, 110, p[1])));
  check("F_TRANSFEREXTENTS to a directory is EINVAL", fails(EINVAL, fcntl(fd, 110, dir)));

  struct dirseek ds = {"x", 0, 0};
  check("F_DIRLSEEK without its entitlement is EPERM", fails(EPERM, fcntl(dir, 114, &ds)));
  // CONFIG_FILE_LEASES is macOS's: on iOS the commands are unknown, ENOTTY from the file system.
  check("F_SETLEASE is unknown to iOS", fails(ENOTTY, fcntl(fd, 106, 1)));
  check("F_GETLEASE is unknown to iOS", fails(ENOTTY, fcntl(fd, 107)));
  check("F_ADDSIGS_MAIN_BINARY is unknown to a release kernel", fails(ENOTTY, fcntl(fd, 113, buf)));
  check("an unknown command of a pipe is EBADF", fails(EBADF, fcntl(p[0], 113, buf)));

  struct sigsinfo si = {0, 1, -1};
  check("F_GETSIGSINFO of this program", fcntl(exe, 105, &si) == 0 && (si.platform == 0 || si.platform == 1));
  si.request = 2;
  check("F_GETSIGSINFO of another request is EINVAL", fails(EINVAL, fcntl(exe, 105, &si)));
  check("F_GETSIGSINFO of an unsigned file is ENOENT", fails(ENOENT, fcntl(fd, 105, &si)));
  struct fsigs fs = {.size = sizeof fs};
  unsigned char none[20] = {0};
  check("F_ADDFILESIGS_INFO gives the CDHash", fcntl(exe, 103, &fs) == 0 && fs.type == 2 && fs.start > 0 &&
                                                  memcmp(fs.cdhash, none, sizeof none) != 0);
  struct fsigs small = {.size = 32};
  check("F_ADDFILESIGS_INFO keeps to a smaller struct", fcntl(exe, 103, &small) == 0 && small.type == 0 &&
                                                            memcmp(small.cdhash, none, sizeof none) == 0);
  check("F_GETPATH_MTMINFO is the path", fcntl(exe, 71, got) == 0 && strstr(got, "fcntlcmds") != NULL);
  check("fstat after all that", fstat(fd, &st) == 0 && st.st_size == 65536);
}

int main(int argc, char** argv) {
  (void)argc;
  char path[] = "/tmp/fcntlcmdsXXXXXX";
  int fd = mkstemp(path);
  if (fd < 0) return 1;
  unlink(path);
  int p[2];
  if (pipe(p) != 0) return 1;

  check("F_FLUSH_DATA of a file", fcntl(fd, F_FLUSH_DATA) == 0);
  check("F_FLUSH_DATA of a pipe is EBADF", fcntl(p[0], F_FLUSH_DATA) == -1 && errno == EBADF);
  check("F_NODIRECT of a file", fcntl(fd, F_NODIRECT, 1) == 0);
  check("F_NOCACHE_EXT of a pipe is EBADF", fcntl(p[1], F_NOCACHE_EXT, 1) == -1 && errno == EBADF);
  check("F_SINGLE_WRITER of a file", fcntl(fd, F_SINGLE_WRITER, 1) == 0);

  fstore_t fs = {F_ALLOCATEALL, F_PEOFPOSMODE, 0, 65536, -1};
  check("F_PREALLOCATE past the end", fcntl(fd, F_PREALLOCATE, &fs) == 0 && fs.fst_bytesalloc >= 65536);
  struct stat st;
  check("F_PREALLOCATE keeps the size", fstat(fd, &st) == 0 && st.st_size == 0);
  fstore_t bad_mode = {0, F_PEOFPOSMODE, 4096, 4096, 0};
  check("F_PEOFPOSMODE with an offset is EINVAL", fcntl(fd, F_PREALLOCATE, &bad_mode) == -1 && errno == EINVAL);
  fstore_t bad_vol = {0, F_VOLPOSMODE, 0, 4096, 0};
  check("F_VOLPOSMODE at 0 is EINVAL", fcntl(fd, F_PREALLOCATE, &bad_vol) == -1 && errno == EINVAL);
  check("F_PREALLOCATE of a pipe is EBADF", fcntl(p[1], F_PREALLOCATE, &fs) == -1 && errno == EBADF);

  int ro = open("/dev/null", O_RDONLY);
  off_t size = 4096;
  check("F_SETSIZE of a read-only descriptor is EBADF", fcntl(ro, F_SETSIZE, &size) == -1 && errno == EBADF);
  if (geteuid() == 0)
    check("F_SETSIZE as root", fcntl(fd, F_SETSIZE, &size) == 0 && fstat(fd, &st) == 0 && st.st_size == 4096);
  else
    check("F_SETSIZE as a user is EACCES", fcntl(fd, F_SETSIZE, &size) == -1 && errno == EACCES);

  check("F_SETOWN of a pipe", fcntl(p[0], F_SETOWN, getpid()) == 0);
  check("F_GETOWN of a pipe reads back negated", fcntl(p[0], F_GETOWN) == -getpid());
  check("F_GETOWN of a file is ENOTTY", fcntl(fd, F_GETOWN) == -1 && errno == ENOTTY);

  struct flock fl = {.l_start = 0, .l_len = 0, .l_pid = getpid(), .l_type = F_WRLCK, .l_whence = SEEK_SET};
  check("F_GETLKPID with no lock says unlocked", fcntl(fd, F_GETLKPID, &fl) == 0 && fl.l_type == F_UNLCK);

  rest(argv[0], fd, p);

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
