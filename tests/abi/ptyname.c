// SPDX-License-Identifier: GPL-3.0-or-later

// A pseudo-terminal's far end as openpty() and sshd find it: its name (ptsname, TIOCPTYGNAME)
// is /dev/ttysNNN, ttyname() of the far end gives that name back (it reads /dev and matches
// st_rdev), and grantpt() makes it the caller's, group tty.
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "abi.h"

int main(void) {
  int m = posix_openpt(O_RDWR | O_NOCTTY);
  REC("posix_openpt", "%s", m >= 0 ? "a descriptor" : "failed");
  if (m < 0) return 1;
  REC("grantpt", "%d", grantpt(m));
  REC("unlockpt", "%d", unlockpt(m));
  const char* name = ptsname(m);
  char saved[128] = "";
  if (name) snprintf(saved, sizeof saved, "%s", name);
  size_t digits = 0;
  if (!strncmp(saved, "/dev/ttys", 9))
    while (saved[9 + digits] >= '0' && saved[9 + digits] <= '9') ++digits;
  REC("ptsname", "%s, %s digits", !strncmp(saved, "/dev/ttys", 9) ? "/dev/ttys" : saved,
      digits >= 3 && !saved[9 + digits] ? "three or more" : "not");
  int s = open(saved, O_RDWR | O_NOCTTY);
  REC("open far end", "%s", s >= 0 ? "a descriptor" : "failed");
  if (s < 0) return 1;
  REC("isatty", "%d", isatty(s));
  const char* tn = ttyname(s);
  REC("ttyname", "%s", tn && !strcmp(tn, saved) ? "the name" : tn ? "another" : "none");
  struct stat fs, ps;
  REC("fstat", "%d", fstat(s, &fs));
  REC("stat name", "%d", stat(saved, &ps));
  REC("character device", "%d", S_ISCHR(fs.st_mode) ? 1 : 0);
  REC("same device", "%d", fs.st_rdev == ps.st_rdev ? 1 : 0);
  REC("owner", "%s", fs.st_uid == getuid() ? "the caller" : fs.st_uid == 0 ? "root" : "another");
  REC("group", "%s", fs.st_gid == 4 ? "tty" : "another");
  int listed = 0;
  DIR* d = opendir("/dev");
  if (d) {
    struct dirent* e;
    while ((e = readdir(d)))
      if (!strcmp(e->d_name, saved + 5)) listed = 1;
    closedir(d);
  }
  REC("listed in /dev", "%d", listed);
  ABI_END();
  return 0;
}
