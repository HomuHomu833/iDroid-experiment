// SPDX-License-Identifier: GPL-3.0-or-later

// setgroups/getgroups as XNU's (bsd/kern/kern_prot.c setgroups1, setgroups_internal,
// getgroups; kern_credential.c kauth_cred_model_setgroups): the list is kept as given, its
// first entry is the effective group, an empty list is {0}, a change taints the process,
// and only root may call it. kern.proc's e_ucred carries the whole list (kern_sysctl.c
// fill_user64_eproc). Offsets: struct kinfo_proc, XNU bsd/sys/sysctl.h (LP64).
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

int main(void) {
  if (geteuid() != 0) { puts("groups: not root, skipped"); return 0; }
  const gid_t list[] = {80, 20, 20, 12};
  check("setgroups as root", setgroups(4, list) == 0);
  gid_t got[16];
  int n = getgroups(16, got);
  check("getgroups gives the list as given, repeats included",
        n == 4 && got[0] == 80 && got[1] == 20 && got[2] == 20 && got[3] == 12);
  check("the first entry is the effective group", getegid() == 80);
  check("a changed list taints the process", issetugid() == 1);
  check("getgroups with 0 counts", getgroups(0, NULL) == 4);
  errno = 0;
  check("getgroups with too small a size is EINVAL", getgroups(3, got) == -1 && errno == EINVAL);
  errno = 0;
  check("getgroups with a negative size is EINVAL", getgroups(-1, got) == -1 && errno == EINVAL);
  gid_t many[17] = {0};
  errno = 0;
  check("setgroups of 17 is EINVAL", setgroups(17, many) == -1 && errno == EINVAL);

  unsigned char kp[648];
  size_t len = sizeof kp;
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  memset(kp, 0, sizeof kp);
  short ngroups = 0;
  uint32_t g0 = 0, g3 = 0;
  if (sysctl(mib, 4, kp, &len, NULL, 0) == 0) {
    memcpy(&ngroups, kp + 424, 2);  // e_ucred.cr_ngroups
    memcpy(&g0, kp + 428, 4);       // e_ucred.cr_groups[0]
    memcpy(&g3, kp + 440, 4);       // e_ucred.cr_groups[3]
  }
  check("kern.proc carries the whole group list", ngroups == 4 && g0 == 80 && g3 == 12);

  check("an empty list is {0}", setgroups(0, NULL) == 0 && getgroups(16, got) == 1 && got[0] == 0 &&
                                    getegid() == 0);

  pid_t child = fork();
  if (child == 0) {
    if (setuid(501) != 0) _exit(2);
    errno = 0;
    _exit(setgroups(1, list) == -1 && errno == EPERM ? 0 : 1);
  }
  int status = -1;
  waitpid(child, &status, 0);
  check("setgroups by a non-root process is EPERM", WIFEXITED(status) && WEXITSTATUS(status) == 0);

  printf("groups: %s\n", bad ? "FAILED" : "all ok");
  if (!bad) puts("done");  // scripts/test-guest.sh looks for it
  return bad != 0;
}
