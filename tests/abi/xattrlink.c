// SPDX-License-Identifier: GPL-3.0-or-later
// A symbolic link has no extended attribute of its own here: asking to remove one that is
// not there answers ENOATTR, as reading it does (Squirrel's ShipIt clears the quarantine
// attribute that way from every item of an update, its links included, before installing it).
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/xattr.h>

#include "abi.h"

static void result(const char *key, int ret) {
  REC(key, "result %d errno %d", ret, ret < 0 ? errno : 0);
}

int main(void) {
  char dir[] = "/tmp/xattrlink.XXXXXX";
  if (!mkdtemp(dir)) return 1;
  char file[64], link[64], dangling[64];
  snprintf(file, sizeof file, "%s/file", dir);
  snprintf(link, sizeof link, "%s/link", dir);
  snprintf(dangling, sizeof dangling, "%s/dangling", dir);
  int fd = open(file, O_CREAT | O_WRONLY, 0644);
  if (fd < 0) return 1;
  close(fd);
  if (symlink("file", link) || symlink("nothing", dangling)) return 1;
  const char *name = "com.apple.quarantine";
  char value[16];

  result("link remove", removexattr(link, name, XATTR_NOFOLLOW));
  result("link get", (int)getxattr(link, name, value, sizeof value, 0, XATTR_NOFOLLOW));
  result("dangling remove", removexattr(dangling, name, XATTR_NOFOLLOW));
  result("followed remove", removexattr(link, name, 0));
  int lfd = open(link, O_RDONLY | O_SYMLINK);
  if (lfd < 0) return 1;
  result("link fd remove", fremovexattr(lfd, name, 0));
  close(lfd);

  unlink(dangling);
  unlink(link);
  unlink(file);
  rmdir(dir);
  ABI_END();
  return 0;
}
