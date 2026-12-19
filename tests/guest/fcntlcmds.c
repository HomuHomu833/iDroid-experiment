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

int main(void) {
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

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
