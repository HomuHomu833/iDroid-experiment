// SPDX-License-Identifier: GPL-3.0-or-later

// searchfs in macOS mode (CONFIG_SEARCHFS is macOS's alone; iOS answers ENOTSUP, checked by
// fixedcalls): XNU vfs_syscalls.c's argument checks and what searchfs(2) has the volume do,
// matching by name (exact or in part), by kind and by a size range, matches packed as
// getattrlist packs them, EAGAIN at maxmatches and a resume, ENOBUFS when the first match
// does not fit. Run in macOS mode, as tests/guest/sendfile.c says.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++failures;
}

struct alist { unsigned short count, reserved; unsigned common, vol, dir, file, fork; };
struct block {
  struct alist* returnattrs;
  void* returnbuffer;
  unsigned long returnbuffersize, maxmatches;
  long tv_sec;
  int tv_usec, pad;
  void* params1;
  unsigned long size1;
  void* params2;
  unsigned long size2;
  struct alist searchattrs;
};
struct state { unsigned flags, layer; unsigned char fs[548]; } __attribute__((packed));

enum { START = 1, PARTIAL = 2, DIRS = 4, FILES = 8, NAME = 1, DATALENGTH = 0x200 };
static struct alist ret_name = {5, 0, NAME, 0, 0, 0, 0};
static struct state st;
static char out[8192];

static long sfs(const char* path, struct block* b, unsigned long* n, unsigned options) {
  return syscall(225, path, b, n, 0x08000103, options, &st);
}

// Parameters for a name, and optionally a data length range: { length, name reference,
// [data length], name }.
static unsigned long params(unsigned char* p, const char* name, long long len) {
  unsigned off = len >= 0 ? 16 : 8, n = (unsigned)strlen(name) + 1;
  int ref[2] = {(int)off, (int)n};
  memcpy(p + 4, ref, 8);
  if (len >= 0) memcpy(p + 12, &len, 8);
  memcpy(p + 4 + off, name, n);
  unsigned total = 4 + off + n;
  memcpy(p, &total, 4);
  return total;
}

// Searches the whole volume, resuming after EAGAIN, and counts the matches whose name holds
// `tag`; the last call's result is in *last.
static int search_all(const char* path, struct block* b, unsigned options, long* last, int* calls) {
  int found = 0;
  unsigned long n = 0;
  *calls = 0;
  for (unsigned opt = options | START;; opt = options) {
    errno = 0;
    *last = sfs(path, b, &n, opt);
    ++*calls;
    char* r = out;
    for (unsigned long i = 0; i < n; ++i) {
      unsigned len;
      int ref[2];
      memcpy(&len, r, 4);
      memcpy(ref, r + 4, 8);  // { length, name reference, name }
      if (strstr(r + 4 + ref[0], "sfsneedle")) ++found;
      r += len;
    }
    if (!(*last == -1 && errno == EAGAIN) || *calls > 500) return found;
  }
}

static char dir[128], path[256];
static const char* files[] = {"sfsneedle-a.txt", "sfsneedle-b.txt", "other"};
static void clean(void) {
  for (int i = 0; i < 3; ++i) {
    snprintf(path, sizeof path, "%s/%s", dir, files[i]);
    unlink(path);
  }
  snprintf(path, sizeof path, "%s/sfsneedle-dir", dir);
  rmdir(path);
  rmdir(dir);
}

int main(void) {
  snprintf(dir, sizeof dir, "/private/tmp/idroid-sfs-%d", getpid());
  clean();  // what a run that died left
  check("tree", mkdir(dir, 0755) == 0);
  static char big[5000];
  const int sizes[] = {100, 5000, 10};
  for (int i = 0; i < 3; ++i) {
    snprintf(path, sizeof path, "%s/%s", dir, files[i]);
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    write(fd, big, sizes[i]);
    close(fd);
  }
  snprintf(path, sizeof path, "%s/sfsneedle-dir", dir);
  mkdir(path, 0755);

  static unsigned char p1[4096], p2[4096];
  struct block b = {&ret_name, out, sizeof out, 1000, 0, 0, 0, p1, 0, p2, 0, {5, 0, NAME, 0, 0, 0, 0}};
  long last;
  int calls;
  b.size1 = params(p1, "sfsneedle", -1);
  int found = search_all(dir, &b, PARTIAL | FILES, &last, &calls);
  check("part of a name, files: both files", found == 2 && last == 0);
  found = search_all(dir, &b, PARTIAL | FILES | DIRS, &last, &calls);
  check("part of a name, files and directories: three", found == 3 && last == 0);
  b.size1 = params(p1, "sfsneedle-dir", -1);
  found = search_all(dir, &b, DIRS, &last, &calls);
  check("a whole name, directories: the directory", found == 1 && last == 0);
  found = search_all(dir, &b, FILES, &last, &calls);
  check("a directory's name, files alone: none", found == 0 && last == 0);

  b.searchattrs.file = DATALENGTH;
  b.size1 = params(p1, "sfsneedle", 1000);
  b.size2 = params(p2, "", 10000);
  found = search_all(dir, &b, PARTIAL | FILES, &last, &calls);
  check("a data length from 1000 to 10000: the larger file", found == 1 && last == 0);
  b.searchattrs.file = 0;
  b.size2 = 0;

  b.size1 = params(p1, "sfsneedle", -1);
  b.maxmatches = 1;
  found = search_all(dir, &b, PARTIAL | FILES, &last, &calls);
  check("one match a call: EAGAIN, resumed to both", found == 2 && last == 0 && calls >= 3);
  b.maxmatches = 1000;

  unsigned long n = 7;
  b.returnbuffersize = 8;
  long r;
  unsigned opt = START | PARTIAL | FILES;
  do {  // pages that end before the first match are EAGAIN with none
    errno = 0;
    r = sfs(dir, &b, &n, opt);
    opt = PARTIAL | FILES;
  } while (r == -1 && errno == EAGAIN && n == 0);
  check("no room for the first match: ENOBUFS, none", r == -1 && errno == ENOBUFS && n == 0);
  b.returnbuffersize = sizeof out;

  n = 7;
  b.maxmatches = 0;
  check("maxmatches 0: done, none", sfs(dir, &b, &n, START | FILES) == 0 && n == 0);
  b.maxmatches = 1000;
  errno = 0;
  check("an unknown option: EINVAL", sfs(dir, &b, &n, START | FILES | 0x400) == -1 && errno == EINVAL);
  b.size1 = 4097;
  errno = 0;
  check("search parameters over 4096 bytes: EINVAL", sfs(dir, &b, &n, START | FILES) == -1 && errno == EINVAL);
  b.size1 = params(p1, "sfsneedle", -1);
  struct alist vol = {5, 0, NAME, 1, 0, 0, 0};
  b.returnattrs = &vol;
  errno = 0;
  check("volume attributes asked back: EINVAL", sfs(dir, &b, &n, START | FILES) == -1 && errno == EINVAL);
  b.returnattrs = &ret_name;
  int ref[2] = {4000, 10};
  memcpy(p1 + 4, ref, 8);
  errno = 0;
  check("a name past its buffer: EINVAL", sfs(dir, &b, &n, START | FILES) == -1 && errno == EINVAL);
  b.size1 = params(p1, "sfsneedle", -1);
  errno = 0;
  check("no such path: ENOENT", sfs("/private/tmp/idroid-sfs-none/x", &b, &n, START | FILES) == -1 && errno == ENOENT);

  clean();
  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
