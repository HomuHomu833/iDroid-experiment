// SPDX-License-Identifier: GPL-3.0-or-later

// Every call that takes a path or a name, given one that is not there: EFAULT, no crash. A path
// that ends right before unmapped memory is read whole, one that runs into it is EFAULT, and one
// with no end in 1024 bytes is ENAMETOOLONG, as are names over their own limits. Behavior: XNU
// bsd/vfs/vfs_lookup.c (namei), vfs_syscalls.c, bsd/kern/posix_sem.c, posix_shm.c.
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// The numbers are XNU bsd/kern/syscalls.master's (kernel/gen/trap_names.inc).
enum { OPEN = 5, UNLINK = 10, CHDIR = 12, MOUNT = 167, UNMOUNT = 159, GETXATTR = 234, SETXATTR = 236,
       REMOVEXATTR = 238, SHM_OPEN = 266, SHM_UNLINK = 267, SEM_OPEN = 268, SEM_CLOSE = 269, SEM_UNLINK = 270,
       STAT64 = 338 };
#define CWD (-2L)
#define P 0x7001L   // the bad path
#define G 0x7002L   // a good path
#define B 0x7003L   // a good buffer
static const struct {
  const char* name;
  int number;
  long a[6];
} calls[] = {
    {"open", 5, {P}}, {"link", 9, {P, G}}, {"link, to", 9, {G, P}}, {"unlink", 10, {P}},
    {"chdir", 12, {P}}, {"chmod", 15, {P, 0644}}, {"chown", 16, {P, -1, -1}},
    {"access", 33, {P}}, {"chflags", 34, {P}}, {"revoke", 56, {P}}, {"symlink, target", 57, {P, G}},
    {"symlink", 57, {G, P}}, {"readlink", 58, {P, B, 64}}, {"execve", 59, {P}}, {"rename", 128, {P, G}},
    {"rename, to", 128, {G, P}}, {"mkfifo", 132, {P, 0600}}, {"mkdir", 136, {P, 0700}}, {"rmdir", 137, {P}},
    {"utimes", 138, {P}}, {"unmount", 159, {P}}, {"mount, type", 167, {P, G}}, {"mount", 167, {G, P}},
    {"pathconf", 191, {P, 4}}, {"truncate", 200, {P}}, {"getattrlist", 220, {P, B, B, 64}},
    {"setattrlist", 221, {P, B, B, 64}}, {"copyfile", 227, {P, G}}, {"copyfile, to", 227, {G, P}},
    {"getxattr", 234, {P, G, B, 64}}, {"getxattr, name", 234, {G, P, B, 64}},
    {"setxattr", 236, {P, G, B, 1}}, {"setxattr, name", 236, {G, P, B, 1}}, {"removexattr", 238, {P, G}},
    {"removexattr, name", 238, {G, P}}, {"listxattr", 240, {P, B, 64}}, {"shm_open", 266, {P}},
    {"shm_unlink", 267, {P}}, {"sem_open", 268, {P}}, {"sem_unlink", 270, {P}}, {"stat64", 338, {P, B}},
    {"lstat64", 340, {P, B}}, {"statfs64", 345, {P, B}}, {"lchown", 364, {P, -1, -1}},
    {"openat", 463, {CWD, P}}, {"renameat", 465, {CWD, P, CWD, G}}, {"renameat, to", 465, {CWD, G, CWD, P}},
    {"faccessat", 466, {CWD, P}}, {"fchmodat", 467, {CWD, P, 0644}}, {"fchownat", 468, {CWD, P, -1, -1}},
    {"fstatat64", 470, {CWD, P, B}}, {"linkat", 471, {CWD, P, CWD, G}}, {"unlinkat", 472, {CWD, P}},
    {"readlinkat", 473, {CWD, P, B, 64}}, {"symlinkat, target", 474, {P, CWD, G}},
    {"symlinkat", 474, {G, CWD, P}}, {"mkdirat", 475, {CWD, P, 0700}}, {"getattrlistat", 476, {CWD, P, B, B, 64}},
    {"clonefileat", 462, {CWD, P, CWD, G}}, {"clonefileat, to", 462, {CWD, G, CWD, P}},
    {"setattrlistat", 524, {CWD, P, B, B, 64}},
};

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static long call(int number, long a, long b, long c, long d, long e, long f) {
  errno = 0;
  return syscall(number, a, b, c, d, e, f);
}
#pragma clang diagnostic pop

// The errno of a call made in a child of its own (0: it worked), or 1000 and the signal it died of.
static int answer(unsigned i, const char* path, const char* good) {
  static char buffer[4096];
  int status;
  fflush(stdout);
  const pid_t child = fork();
  if (child == 0) {
    long a[6];
    for (int k = 0; k < 6; ++k)
      a[k] = calls[i].a[k] == P ? (long)path : calls[i].a[k] == G ? (long)good
           : calls[i].a[k] == B ? (long)buffer : calls[i].a[k];
    _exit(call(calls[i].number, a[0], a[1], a[2], a[3], a[4], a[5]) == -1 ? errno : 0);
  }
  if (waitpid(child, &status, 0) != child) return -1;
  return WIFSIGNALED(status) ? 1000 + WTERMSIG(status) : WEXITSTATUS(status);
}

int main(void) {
  const size_t page = (size_t)getpagesize();
  char* gone = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  char* edge = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (gone == MAP_FAILED || edge == MAP_FAILED || mprotect(edge + page, page, PROT_NONE)) return 1;
  char* end = edge + page;

  char file[64], none[64], line[80];
  snprintf(file, sizeof file, "/tmp/pathfault.%d", getpid());
  snprintf(none, sizeof none, "/tmp/pathfault.%d.none", getpid());
  const int fd = open(file, O_CREAT | O_RDWR | O_TRUNC, 0600);
  check("a file to work on", fd >= 0);
  close(fd);

  for (unsigned i = 0; i < sizeof calls / sizeof *calls; ++i) {
    // The other path names a file that is there where the bad one is looked at second.
    const int first = calls[i].a[0] == P || (calls[i].a[0] == CWD && calls[i].a[1] == P);
    const char* good = first ? none : file;
    if (calls[i].number == MOUNT) good = "apfs";
    const int nowhere = answer(i, gone, good), null = answer(i, NULL, good);
    snprintf(line, sizeof line, "%s: unmapped, NULL", calls[i].name);
    check(line, nowhere == EFAULT && null == EFAULT);
    if (nowhere != EFAULT || null != EFAULT) printf("  %d %d\n", nowhere, null);
  }

  // The reason a process gives for ending itself is text too, and only left out.
  int status = 0;
  fflush(stdout);
  const pid_t child = fork();
  if (child == 0) {
    call(521 /*abort_with_payload*/, 11 /*OS_REASON_LIBSYSTEM*/, 1, 0, 0, (long)gone, 0);
    _exit(0);
  }
  check("abort_with_payload: an unmapped reason still aborts", waitpid(child, &status, 0) == child &&
        WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);

  // Right up to the end of what is mapped, and past it.
  const size_t length = strlen(file) + 1;
  char* last = end - length;
  memcpy(last, file, length);
  struct stat st;
  const int at_end = open(last, O_RDONLY);
  check("a path that ends before unmapped memory", at_end >= 0 && !stat(last, &st) && !access(last, R_OK));
  close(at_end);
  memset(end - 8, 'a', 8);
  end[-8] = '/';
  check("one that runs into it is EFAULT", call(OPEN, (long)(end - 8), 0, 0, 0, 0, 0) == -1 && errno == EFAULT);
  check("  stat64", call(STAT64, (long)(end - 8), (long)&st, 0, 0, 0, 0) == -1 && errno == EFAULT);
  check("  chdir", call(CHDIR, (long)(end - 8), 0, 0, 0, 0, 0) == -1 && errno == EFAULT);
  check("  unlink", call(UNLINK, (long)(end - 8), 0, 0, 0, 0, 0) == -1 && errno == EFAULT);

  // MAXPATHLEN, its NUL included.
  char path[1100];
  memset(path, '/', sizeof path);
  memcpy(path + 1023 - (length - 1), file, length);
  check("a path of 1023 bytes", stat(path, &st) == 0);
  memset(path, '/', sizeof path);
  memcpy(path + 1024 - (length - 1), file, length);
  check("one of 1024 is ENAMETOOLONG", stat(path, &st) == -1 && errno == ENAMETOOLONG);
  check("  open", open(path, O_RDONLY) == -1 && errno == ENAMETOOLONG);
  check("  unlink", unlink(path) == -1 && errno == ENAMETOOLONG);

  // The names that are no paths.
  char name[200];
  memset(name, 'n', sizeof name);
  name[127] = 0;
  check("an attribute name of 127 bytes", call(SETXATTR, (long)file, (long)name, (long)"v", 1, 0, 0) == 0 &&
        call(GETXATTR, (long)file, (long)name, (long)path, 8, 0, 0) == 1 && path[0] == 'v' &&
        call(REMOVEXATTR, (long)file, (long)name, 0, 0, 0, 0) == 0);
  name[127] = 'n', name[128] = 0;
  check("one of 128 is ENAMETOOLONG", call(SETXATTR, (long)file, (long)name, (long)"v", 1, 0, 0) == -1 &&
        errno == ENAMETOOLONG);
  snprintf(name, sizeof name, "/pathfault%d", getpid());
  const size_t used = strlen(name);
  memset(name + used, 'n', sizeof name - used);
  name[31] = 0;
  const long shm = call(SHM_OPEN, (long)name, O_CREAT | O_RDWR, 0600, 0, 0, 0);
  check("a shared memory name of 31 bytes", shm >= 0 && call(SHM_UNLINK, (long)name, 0, 0, 0, 0, 0) == 0);
  check("a semaphore's is ENAMETOOLONG", call(SEM_OPEN, (long)name, O_CREAT, 0600, 1, 0, 0) == -1 &&
        errno == ENAMETOOLONG);
  name[31] = 'n', name[32] = 0;
  check("a shared memory name of 32 is too", call(SHM_OPEN, (long)name, O_CREAT | O_RDWR, 0600, 0, 0, 0) == -1 &&
        errno == ENAMETOOLONG);
  name[30] = 0;
  const long sem = call(SEM_OPEN, (long)name, O_CREAT, 0600, 1, 0, 0);
  check("a semaphore name of 30 bytes", sem != -1 && call(SEM_UNLINK, (long)name, 0, 0, 0, 0, 0) == 0);

  unlink(file);
  unlink(none);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
