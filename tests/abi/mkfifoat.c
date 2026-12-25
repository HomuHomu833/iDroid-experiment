// SPDX-License-Identifier: GPL-3.0-or-later

// mkfifoat(2): mkfifo(2) with the name looked up from a directory's descriptor. What it
// makes is a FIFO with the mode asked for less the umask; a relative name is the
// descriptor's, AT_FDCWD's is the working directory's, and an absolute one leaves the
// descriptor unread.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

static void rec(const char* key, int r) {
  REC(key, "r=%d errno=%d", r, r ? errno : 0);
}

// What a name in `dirfd` is: whether it is a FIFO, and its permission bits.
static void rec_made(const char* key, int dirfd, const char* name) {
  struct stat st;
  if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW)) REC(key, "absent errno=%d", errno);
  else REC(key, "fifo=%d mode=%o", S_ISFIFO(st.st_mode), (unsigned)(st.st_mode & 07777));
}

int main(void) {
  char dir[] = "/tmp/mkfifoat.XXXXXX";
  if (!mkdtemp(dir)) return 1;
  int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
  if (dirfd < 0) return 1;
  int file = openat(dirfd, "file", O_CREAT | O_WRONLY, 0644);
  if (file < 0 || mkdirat(dirfd, "sub", 0755)) return 1;
  umask(022);

  rec("in the descriptor's directory", mkfifoat(dirfd, "fifo", 0666));
  rec_made("what it made", dirfd, "fifo");
  rec("the same name again", mkfifoat(dirfd, "fifo", 0666));
  rec("over a file", mkfifoat(dirfd, "file", 0666));
  rec("below the descriptor", mkfifoat(dirfd, "sub/fifo", 0600));
  rec_made("what it made below", dirfd, "sub/fifo");
  rec("in a directory that is absent", mkfifoat(dirfd, "absent/fifo", 0666));

  umask(027);
  rec("with another umask", mkfifoat(dirfd, "masked", 0666));
  rec_made("what the umask left", dirfd, "masked");
  umask(022);

  // The descriptor: one that is not open, one that is no directory, and AT_FDCWD.
  rec("a descriptor that is not open", mkfifoat(-1, "nofd", 0666));
  rec("a descriptor that is a file", mkfifoat(file, "nodir", 0666));
  if (chdir(dir)) return 1;
  rec("AT_FDCWD", mkfifoat(AT_FDCWD, "cwd", 0666));
  rec_made("what AT_FDCWD made", dirfd, "cwd");
  chdir("/");

  // An absolute name is looked up from the root, whatever the descriptor is.
  char path[128];
  snprintf(path, sizeof path, "%s/absolute", dir);
  rec("an absolute name, no descriptor", mkfifoat(-1, path, 0666));
  rec_made("what the absolute name made", dirfd, "absolute");

  rec("a NULL name", mkfifoat(dirfd, NULL, 0666));

  static const char* const made[] = {"fifo", "sub/fifo", "masked", "cwd", "absolute", "file"};
  for (unsigned i = 0; i < sizeof made / sizeof *made; i++) unlinkat(dirfd, made[i], 0);
  unlinkat(dirfd, "sub", AT_REMOVEDIR);
  close(file);
  close(dirfd);
  rmdir(dir);
  ABI_END();
  return 0;
}
