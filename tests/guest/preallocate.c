// SPDX-License-Identifier: GPL-3.0-or-later

// fcntl(F_PREALLOCATE): room for a file past its end, which stays where it is, also in a
// file with a hole; what was allocated is written back, also when the request failed;
// XNU's order of refusals. And
// F_SINGLE_WRITER, a hint that is taken of a file and of nothing else.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failed;
#define CHECK(what, cond) \
  do { \
    if (!(cond)) { printf("FAIL %s (line %d, errno %d)\n", what, __LINE__, errno); failed = 1; } \
  } while (0)

// The request, with a sign of its own where the answer goes: a call that writes nothing
// back leaves it.
static int ask(int fd, unsigned flags, int posmode, off_t offset, off_t length, off_t* got) {
  fstore_t store = {flags, posmode, offset, length, 77};
  errno = 0;
  int r = fcntl(fd, F_PREALLOCATE, &store);
  *got = store.fst_bytesalloc;
  return r;
}

int main(void) {
  char name[] = "/tmp/prealloc.XXXXXX";
  int fd = mkstemp(name);
  CHECK("a file to work on", fd >= 0 && write(fd, "hello", 5) == 5);
  struct stat before, after;
  off_t got;
  CHECK("its size", fstat(fd, &before) == 0 && before.st_size == 5);

  // Room past the end: all of it, the length as it was, the blocks more.
  CHECK("from the end", ask(fd, F_ALLOCATEALL, F_PEOFPOSMODE, 0, 100000, &got) == 0);
  CHECK("from the end: no less than asked for, in whole blocks", got >= 100000 && got % 4096 == 0);
  CHECK("from the end: the length stays", fstat(fd, &after) == 0 && after.st_size == 5);
  CHECK("from the end: the blocks are the file's", (after.st_blocks - before.st_blocks) * 512 >= 100000);

  // What programs do with it: the length set afterwards, and the file written and read.
  char back[6] = "";
  CHECK("then grown and written", ftruncate(fd, 150000) == 0 && pwrite(fd, "world", 5, 149995) == 5);
  CHECK("what was there is there", pread(fd, back, 5, 0) == 5 && memcmp(back, "hello", 5) == 0);
  CHECK("what was written is there", pread(fd, back, 5, 149995) == 5 && memcmp(back, "world", 5) == 0);
  CHECK("its length", fstat(fd, &after) == 0 && after.st_size == 150000);

  // A file with a hole, and a request that is not in whole blocks.
  CHECK("a hole", ftruncate(fd, 0) == 0 && ftruncate(fd, 1 << 20) == 0 && fstat(fd, &before) == 0);
  CHECK("behind a hole", ask(fd, F_ALLOCATEALL, F_PEOFPOSMODE, 0, 70000, &got) == 0 && got >= 70000 && got % 4096 == 0 &&
                             fstat(fd, &after) == 0 && after.st_size == 1 << 20 &&
                             (after.st_blocks - before.st_blocks) * 512 >= got);

  // The file grows into its room: nothing new is taken for that.
  before = after;
  static char block[65536];
  CHECK("written behind the end", pwrite(fd, block, sizeof block, 1 << 20) == sizeof block);
  CHECK("written behind the end: into the room", fstat(fd, &after) == 0 && after.st_blocks == before.st_blocks);

  // Cut, it has no room any more, and gets new room.
  CHECK("cut", ftruncate(fd, 4096) == 0 && fstat(fd, &before) == 0);
  CHECK("cut: room anew", ask(fd, F_ALLOCATEALL, F_PEOFPOSMODE, 0, 65536, &got) == 0 && fstat(fd, &after) == 0 &&
                              (after.st_blocks - before.st_blocks) * 512 >= 65536);

  // More than the volume has: refused, and nothing taken.
  before = after;
  CHECK("more than there is", ask(fd, 0, F_PEOFPOSMODE, 0, (off_t)1 << 60, &got) == -1 && errno == ENOSPC && got == 0);
  CHECK("more than there is: nothing taken", fstat(fd, &after) == 0 && after.st_blocks == before.st_blocks);

  // Nothing asked for is nothing done.
  CHECK("no length", ask(fd, 0, F_PEOFPOSMODE, 0, 0, &got) == 0 && got == 0);

  // Near a place on the volume: taken, with an offset.
  CHECK("near a place on the volume", ask(fd, 0, F_VOLPOSMODE, 4096, 8192, &got) == 0 && got >= 8192);

  // Refused for how it is asked, before anything is written back.
  CHECK("from the end with an offset", ask(fd, 0, F_PEOFPOSMODE, 1, 4096, &got) == -1 && errno == EINVAL && got == 77);
  CHECK("on the volume without an offset", ask(fd, 0, F_VOLPOSMODE, 0, 4096, &got) == -1 && errno == EINVAL && got == 77);
  CHECK("from nowhere", ask(fd, 0, 0, 0, 4096, &got) == -1 && errno == EINVAL && got == 77);
  errno = 0;
  CHECK("no request", fcntl(fd, F_PREALLOCATE, (void*)0) == -1 && errno == EFAULT);

  // Refused by the file system: the answer is written back, and is nothing.
  CHECK("less than nothing", ask(fd, 0, F_PEOFPOSMODE, 0, -4096, &got) == -1 && errno == EINVAL && got == 0);

  int null = open("/dev/null", O_WRONLY);
  CHECK("a device", null >= 0 && ask(null, 0, F_PEOFPOSMODE, 0, 4096, &got) == -1 && errno == ENOTSUP && got == 0);

  // Refused for what the descriptor is, before the request is read.
  int rd = open(name, O_RDONLY);
  CHECK("open for reading only", rd >= 0 && ask(rd, 0, F_PEOFPOSMODE, 0, 4096, &got) == -1 && errno == EBADF && got == 77);
  int dir = open("/tmp", O_RDONLY);
  CHECK("a directory, which is open for reading only", dir >= 0 && ask(dir, 0, F_PEOFPOSMODE, 0, 4096, &got) == -1 && errno == EBADF);
  int ends[2];
  CHECK("a pipe", pipe(ends) == 0 && ask(ends[1], 0, F_PEOFPOSMODE, 0, 4096, &got) == -1 && errno == EBADF && got == 77);
  errno = 0;
  CHECK("a pipe, with no request", fcntl(ends[1], F_PREALLOCATE, (void*)0) == -1 && errno == EBADF);
  int closed = dup(fd);
  CHECK("a closed descriptor", closed >= 0 && close(closed) == 0 && ask(closed, 0, F_PEOFPOSMODE, 0, 4096, &got) == -1 && errno == EBADF);

  // F_SINGLE_WRITER: on and off, of a file however it is open; not of a pipe.
  errno = 0;
  CHECK("single writer on", fcntl(fd, F_SINGLE_WRITER, 1) == 0);
  CHECK("single writer off", fcntl(fd, F_SINGLE_WRITER, 0) == 0);
  CHECK("single writer, of a file open for reading", fcntl(rd, F_SINGLE_WRITER, 1) == 0);
  errno = 0;
  CHECK("single writer, of a pipe", fcntl(ends[0], F_SINGLE_WRITER, 1) == -1 && errno == EBADF);
  errno = 0;
  CHECK("single writer, of a closed descriptor", fcntl(closed, F_SINGLE_WRITER, 1) == -1 && errno == EBADF);

  close(null);
  close(rd);
  close(dir);
  close(ends[0]);
  close(ends[1]);
  close(fd);
  unlink(name);
  if (failed) return 1;
  puts("done");
  return 0;
}
