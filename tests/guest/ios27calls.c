// SPDX-License-Identifier: GPL-3.0-or-later

// Calls iOS 27 added in numbers XNU 26.5 leaves empty (fw/kernel_census.py stubs):
// getumask (215) and fchflagsat (214), as their man pages in the 27 SDK describe them.
// Called by number: the test builds against whichever SDK the runner has.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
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
  const mode_t before = umask(027);
  check("getumask reads the mask", syscall(215) == 027);
  check("getumask leaves it as it was", umask(before) == 027);

  char dir[] = "/tmp/ios27calls.XXXXXX";
  if (!mkdtemp(dir)) return 1;
  int dfd = open(dir, O_RDONLY | O_DIRECTORY);
  char file[64];
  snprintf(file, sizeof file, "%s/f", dir);
  close(open(file, O_CREAT | O_WRONLY, 0644));
  struct stat st;
  check("fchflagsat sets UF_HIDDEN relative to a directory",
        syscall(214, dfd, "f", UF_HIDDEN, 0) == 0 && stat(file, &st) == 0 && (st.st_flags & UF_HIDDEN));
  check("fchflagsat clears it again", syscall(214, dfd, "f", 0, 0) == 0 && stat(file, &st) == 0 &&
                                          !(st.st_flags & UF_HIDDEN));
  errno = 0;
  check("fchflagsat refuses an unknown flag bit", syscall(214, dfd, "f", 0, 0x10) == -1 && errno == EINVAL);
  errno = 0;
  check("fchflagsat: a missing name is ENOENT", syscall(214, dfd, "nope", 0, 0) == -1 && errno == ENOENT);
  errno = 0;
  check("fchflagsat: a relative name needs a directory fd", syscall(214, -1, "f", 0, 0) == -1 && errno == EBADF);

  unlink(file);
  close(dfd);
  rmdir(dir);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
