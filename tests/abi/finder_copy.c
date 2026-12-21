// SPDX-License-Identifier: GPL-3.0-or-later

// What Finder's copy (DesktopServicesHelper, copyfile) asks of the kernel besides
// mkdir_extended (extended.c): accessx_np's read rights (_RATTR_OK, _REXT_OK, _RPERM_OK) are
// read rights, granted on a folder its owner cannot write; and a symbolic link opened with
// O_SYMLINK is on the same device lstat names, which copyfile checks before it copies the link.
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

static void rec_access(const char* key, const char* path, int flags) {
  char buf[PATH_MAX + 64];
  memset(buf, 0, sizeof buf);
  struct accessx_descriptor* d = (struct accessx_descriptor*)buf;
  size_t n = strlen(path) + 1;
  d->ad_name_offset = sizeof *d;
  d->ad_flags = flags;
  memcpy(buf + sizeof *d, path, n);
  int result = -1;
  int r = accessx_np(d, sizeof *d + n, &result, geteuid());
  REC(key, "r=%d result=%d", r, r ? -1 : result);
}

int main(void) {
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;
  umask(022);

  char raw_dir[] = "/tmp/abi-finder-copy-XXXXXX";
  if (!mkdtemp(raw_dir)) return 1;
  char dir[PATH_MAX];
  if (!realpath(raw_dir, dir)) return 1;

  // A folder its owner may read and search but not write.
  char ro[PATH_MAX];
  snprintf(ro, sizeof ro, "%s/ro", dir);
  if (mkdir(ro, 0755) != 0 || chmod(ro, 0555) != 0) return 1;
  rec_access("access read", ro, _READ_OK);
  rec_access("access rattr", ro, _RATTR_OK);
  rec_access("access rext", ro, _REXT_OK);
  rec_access("access rperm", ro, _RPERM_OK);
  rec_access("access read rattr rext rperm", ro, _READ_OK | _RATTR_OK | _REXT_OK | _RPERM_OK);
  rec_access("access write", ro, _WRITE_OK);

  // A symbolic link: fstat of its O_SYMLINK descriptor and lstat of its name agree.
  char lnk[PATH_MAX];
  snprintf(lnk, sizeof lnk, "%s/lnk", dir);
  if (symlink("ro", lnk) != 0) return 1;
  struct stat by_name, by_fd;
  int lr = lstat(lnk, &by_name);
  int fd = open(lnk, O_RDONLY | O_SYMLINK);
  int fr = fd >= 0 ? fstat(fd, &by_fd) : -1;
  REC("symlink fstat", "lstat=%d open=%d fstat=%d link=%d same_dev=%d same_ino=%d", lr, fd >= 0, fr,
      fr == 0 && S_ISLNK(by_fd.st_mode), lr == 0 && fr == 0 && by_name.st_dev == by_fd.st_dev,
      lr == 0 && fr == 0 && by_name.st_ino == by_fd.st_ino);
  if (fd >= 0) close(fd);

  unlink(lnk);
  chmod(ro, 0755);
  rmdir(ro);
  rmdir(dir);
  ABI_END();
  return 0;
}
