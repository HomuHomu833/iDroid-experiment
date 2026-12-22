// SPDX-License-Identifier: GPL-3.0-or-later

// posix_spawn's credentials as XNU's (bsd/kern/kern_exec.c posix_spawn,
// spawn_posix_cred_adopt; kern_credential.c kauth_cred_model_setuidgid):
// POSIX_SPAWN_RESETIDS gives the child the parent's real ids and no other groups, and
// posix_spawnattr_set_{uid,gid,groups}_np set the child's gid, then its groups (the first
// the egid), then its uid. Only root may ask for them, and not with POSIX_SPAWN_SETEXEC.
// posix_spawnattr_setexceptionports_np's port action (PSPA_EXCEPTION) sets the child task's
// exception port.
#include <errno.h>
#include <mach/mach.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

// From libsystem_kernel's spawn_private.h.
int posix_spawnattr_set_uid_np(const posix_spawnattr_t*, uid_t);
int posix_spawnattr_set_gid_np(const posix_spawnattr_t*, gid_t);
int posix_spawnattr_set_groups_np(const posix_spawnattr_t*, int, gid_t*, uid_t);
int posix_spawnattr_setexceptionports_np(posix_spawnattr_t*, exception_mask_t, mach_port_t,
                                         exception_behavior_t, thread_state_flavor_t);

#define EXC_BEHAVIOR (EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES)

#define SELF "/usr/local/bin/spawncred"

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// The child: exits 0 when its ids are those argv names (uid, euid, gid, egid, then the
// whole getgroups list).
static int probe(int argc, char** argv) {
  if (!strcmp(argv[1], "exc")) {
    exception_mask_t masks[EXC_TYPES_COUNT];
    mach_msg_type_number_t count = EXC_TYPES_COUNT;
    mach_port_t ports[EXC_TYPES_COUNT];
    exception_behavior_t behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t flavors[EXC_TYPES_COUNT];
    if (task_get_exception_ports(mach_task_self(), EXC_MASK_CRASH, masks, &count, ports, behaviors, flavors))
      return 8;
    return count == 1 && masks[0] == EXC_MASK_CRASH && ports[0] != MACH_PORT_NULL &&
                   behaviors[0] == EXC_BEHAVIOR && flavors[0] == ARM_THREAD_STATE64
               ? 0 : 9;
  }
  if (argc < 6) return 3;
  if (getuid() != (uid_t)atoi(argv[2]) || geteuid() != (uid_t)atoi(argv[3])) return 4;
  if (getgid() != (gid_t)atoi(argv[4]) || getegid() != (gid_t)atoi(argv[5])) return 5;
  gid_t g[16];
  int n = getgroups(16, g);
  if (n != argc - 6) return 6;
  for (int i = 0; i < n; ++i)
    if (g[i] != (gid_t)atoi(argv[6 + i])) return 7;
  return 0;
}

// Spawns the probe (mode) with attr and returns its exit status, or -errno when posix_spawn
// fails.
static int run_mode(const char* mode, posix_spawnattr_t* attr, char** want) {
  char* argv[24] = {SELF, (char*)mode};
  for (int i = 0; want[i]; ++i) argv[2 + i] = want[i];
  pid_t pid;
  int e = posix_spawn(&pid, SELF, NULL, attr, argv, NULL);
  if (e) return -e;
  int status = 0;
  if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 100;
  return WEXITSTATUS(status);
}
static int run(posix_spawnattr_t* attr, char** want) { return run_mode("probe", attr, want); }

int main(int argc, char** argv) {
  if (argc > 1 && (!strcmp(argv[1], "probe") || !strcmp(argv[1], "exc"))) return probe(argc, argv);
  if (geteuid() != 0) { puts("spawncred: not root, skipped"); return 0; }

  // RESETIDS from a parent whose real uid is 501 and effective uid root.
  pid_t helper = fork();
  if (helper == 0) {
    gid_t groups[] = {20, 80};
    if (setgid(20) != 0 || setgroups(2, groups) != 0 || setreuid(501, 0) != 0) _exit(10);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_RESETIDS);
    char* want[] = {"501", "501", "20", "20", "20", NULL};
    _exit(run(&attr, want));
  }
  int status = -1;
  waitpid(helper, &status, 0);
  check("RESETIDS: real ids, one group", WIFEXITED(status) && WEXITSTATUS(status) == 0);

  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  gid_t groups[] = {80, 12};
  posix_spawnattr_set_gid_np(&attr, 502);
  posix_spawnattr_set_groups_np(&attr, 2, groups, 501);
  posix_spawnattr_set_uid_np(&attr, 501);
  char* want[] = {"501", "501", "502", "80", "80", "12", NULL};
  check("set_{gid,groups,uid}_np: gid, then groups, then uid", run(&attr, want) == 0);

  posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETEXEC);
  check("posix_cred_info with SETEXEC is ENOTSUP", run(&attr, want) == -ENOTSUP);
  posix_spawnattr_setflags(&attr, 0);

  helper = fork();
  if (helper == 0) {
    if (setuid(501) != 0) _exit(10);
    _exit(run(&attr, want) == -EPERM ? 0 : 1);
  }
  waitpid(helper, &status, 0);
  check("posix_cred_info from a non-root parent is EPERM", WIFEXITED(status) && WEXITSTATUS(status) == 0);

  mach_port_t exc = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &exc);
  mach_port_insert_right(mach_task_self(), exc, exc, MACH_MSG_TYPE_MAKE_SEND);
  posix_spawnattr_t eattr;
  posix_spawnattr_init(&eattr);
  posix_spawnattr_setexceptionports_np(&eattr, EXC_MASK_CRASH, exc, EXC_BEHAVIOR, ARM_THREAD_STATE64);
  char* none[] = {NULL};
  check("setexceptionports_np sets the child's exception port", run_mode("exc", &eattr, none) == 0);

  printf("spawncred: %s\n", bad ? "FAILED" : "all ok");
  if (!bad) puts("done");  // scripts/test-guest.sh looks for it
  return bad != 0;
}
