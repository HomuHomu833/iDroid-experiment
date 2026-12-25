// SPDX-License-Identifier: GPL-3.0-or-later

// The older file calls as XNU answers them: getdirentries' plain records (a 32-bit d_ino,
// 4-byte aligned), getdirentriesattr's packed groups, count and end flag, exchangedata and
// copyfile's checks before APFS's ENOTSUP, revoke's device rule, and acct and chroot's
// root-only checks.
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

enum { SYS_acct = 51, SYS_revoke = 56, SYS_chroot = 61, SYS_getdirentries = 196,
       SYS_getdirentriesattr = 222, SYS_exchangedata = 223, SYS_copyfile = 227 };
struct alist { unsigned short count, reserved; unsigned common, vol, dir, file, fork; };
// Through libc's wrapper: syscall() passes seven arguments, and this call has eight.
// *basep takes 8 bytes (XNU copies out an off_t).
// (The SDK's prototype has its own types.)
int old_getdirentriesattr(int, struct alist*, void*, unsigned long, unsigned*, unsigned long*, unsigned*,
                          unsigned) __asm__("_getdirentriesattr");

static char dir[96] = "-", a_path[128] = "-", b_path[128] = "-", sub[128] = "-";

static void clean(void) {
  unlink(a_path), unlink(b_path), rmdir(sub), rmdir(dir);
}

int main(void) {
  snprintf(dir, sizeof dir, "/tmp/idroid-oldfs-%d", getpid());
  snprintf(a_path, sizeof a_path, "%s/alpha", dir);
  snprintf(b_path, sizeof b_path, "%s/beta", dir);
  snprintf(sub, sizeof sub, "%s/gamma", dir);
  clean();
  mkdir(dir, 0755);
  close(open(a_path, O_RDWR | O_CREAT, 0644));
  close(open(b_path, O_RDWR | O_CREAT, 0644));
  mkdir(sub, 0755);

  // getdirentries
  int fd = open(dir, O_RDONLY);
  char buf[4096];
  long base = -1;
  long n = syscall(SYS_getdirentries, fd, buf, sizeof buf, &base);
  int names = 0, aligned = 1;
  for (long i = 0; i < n;) {
    unsigned short reclen;
    memcpy(&reclen, buf + i + 4, 2);
    unsigned char namlen = (unsigned char)buf[i + 7];
    if (reclen != ((8 + namlen + 1 + 3) & ~3) || buf[i + 8 + namlen]) aligned = 0;
    if (!strcmp(buf + i + 8, "alpha") || !strcmp(buf + i + 8, "beta") || !strcmp(buf + i + 8, "gamma")) ++names;
    if (!reclen) break;
    i += reclen;
  }
  check("getdirentries: the three names", n > 0 && names == 3);
  check("getdirentries: plain records, 4-byte aligned", aligned);
  check("getdirentries: *basep the offset it started at", base == 0);
  check("getdirentries: then nothing", syscall(SYS_getdirentries, fd, buf, sizeof buf, &base) == 0 && base > 0);
  int file = open(a_path, O_RDONLY);
  errno = 0;
  check("getdirentries: a file EINVAL", syscall(SYS_getdirentries, file, buf, sizeof buf, &base) == -1 && errno == EINVAL);

  // getdirentriesattr
  lseek(fd, 0, SEEK_SET);
  struct alist al = {5, 0, 0x1 /*NAME*/ | 0x8 /*OBJTYPE*/, 0, 0, 0, 0};
  unsigned count = 2, state = 0;
  unsigned long attr_base = 7;
  long r = old_getdirentriesattr(fd, &al, buf, sizeof buf, &count, &attr_base, &state, 0);
  int first = (int)count;
  check("getdirentriesattr: two asked, two given, not the end", r == 0 && count == 2 && attr_base == 0);
  int found = 0;
  long total = 0;
  for (int pass = 0; pass < 2; ++pass) {
    char* p = buf;
    for (unsigned i = 0; i < count; ++i) {
      unsigned len;
      int ref[2];
      unsigned type;
      memcpy(&len, p, 4), memcpy(ref, p + 4, 8), memcpy(&type, p + 12, 4);
      const char* nm = p + 4 + ref[0];
      if ((!strcmp(nm, "gamma") && type == 2) || ((!strcmp(nm, "alpha") || !strcmp(nm, "beta")) && type == 1)) ++found;
      if (len % 4) found = -100;
      p += len;
    }
    total += count;
    if (pass == 0) {
      count = 10;
      r = old_getdirentriesattr(fd, &al, buf, sizeof buf, &count, &attr_base, &state, 0);
    }
  }
  check("getdirentriesattr: the rest, and the end (1)", r == 1 && first + (int)count == 3);
  check("getdirentriesattr: names and types, groups 4-byte aligned", found == 3 && total == 3);
  struct alist vol = {5, 0, 0x1, 0x1, 0, 0, 0};
  count = 10;
  errno = 0;
  check("getdirentriesattr: volume attributes EINVAL",
        old_getdirentriesattr(fd, &vol, buf, sizeof buf, &count, &attr_base, &state, 0) == -1 && errno == EINVAL);
  errno = 0;
  check("getdirentriesattr: a file EINVAL",
        old_getdirentriesattr(file, &al, buf, sizeof buf, &count, &attr_base, &state, 0) == -1 && errno == EINVAL);
  close(file);
  close(fd);

  // exchangedata and copyfile
  errno = 0;
  check("exchangedata: APFS has none, ENOTSUP", syscall(SYS_exchangedata, a_path, b_path, 0) == -1 && errno == ENOTSUP);
  errno = 0;
  check("exchangedata: one file twice EINVAL", syscall(SYS_exchangedata, a_path, a_path, 0) == -1 && errno == EINVAL);
  errno = 0;
  check("exchangedata: a directory EINVAL", syscall(SYS_exchangedata, a_path, sub, 0) == -1 && errno == EINVAL);
  errno = 0;
  check("exchangedata: no such file ENOENT", syscall(SYS_exchangedata, a_path, "/tmp/idroid-none", 0) == -1 && errno == ENOENT);
  errno = 0;
  check("copyfile: an unknown flag EINVAL", syscall(SYS_copyfile, a_path, b_path, 0644, 4) == -1 && errno == EINVAL);
  errno = 0;
  check("copyfile: an existing target EEXIST", syscall(SYS_copyfile, a_path, b_path, 0644, 0) == -1 && errno == EEXIST);
  errno = 0;
  check("copyfile: a directory EISDIR", syscall(SYS_copyfile, sub, "/tmp/idroid-oldfs-x", 0644, 0) == -1 && errno == EISDIR);
  errno = 0;
  check("copyfile: overwrite allowed, APFS has none, ENOTSUP", syscall(SYS_copyfile, a_path, b_path, 0644, 1) == -1 && errno == ENOTSUP);

  // revoke, acct, chroot
  errno = 0;
  check("revoke: a regular file ENOTSUP", syscall(SYS_revoke, a_path) == -1 && errno == ENOTSUP);
  if (geteuid() == 0) {
    check("revoke: a device, as root", syscall(SYS_revoke, "/dev/null") == 0);
    check("acct: off", syscall(SYS_acct, NULL) == 0);
    errno = 0;
    check("acct: a directory EISDIR", syscall(SYS_acct, sub) == -1 && errno == EISDIR);
    check("acct: a regular file", syscall(SYS_acct, a_path) == 0 && syscall(SYS_acct, NULL) == 0);
    check("chroot: the root itself", syscall(SYS_chroot, "/") == 0);
    errno = 0;
    check("chroot: a file ENOTDIR", syscall(SYS_chroot, a_path) == -1 && errno == ENOTDIR);
    errno = 0;
    check("chroot: nothing there ENOENT", syscall(SYS_chroot, "/tmp/idroid-none/x") == -1 && errno == ENOENT);
    check("seteuid 501", seteuid(501) == 0);
  }
  errno = 0;
  check("acct: not root EPERM", syscall(SYS_acct, NULL) == -1 && errno == EPERM);
  errno = 0;
  check("chroot: not root EPERM", syscall(SYS_chroot, "/") == -1 && errno == EPERM);
  errno = 0;
  check("revoke: another's device, not root EPERM", syscall(SYS_revoke, "/dev/null") == -1 && errno == EPERM);
  seteuid(0);

  clean();
  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
