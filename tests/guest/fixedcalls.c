// SPDX-License-Identifier: GPL-3.0-or-later

// Syscalls XNU answers the same way every time: mlockall and munlockall (ENOSYS,
// bsd/kern/kern_mman.c), the supplementary and whiteout group sets (ENOTSUP, kern_prot.c),
// undelete (ENOTSUP, vfs_syscalls.c), swapon (ENOTSUP, bsd/vm/vm_unix.c), proc_trace_log
// (kern_proc.c: EPERM unless root, ENOENT for a pid and unique id that are not a process,
// else EINVAL from task_send_trace_memory), delete (the Carbon unlink),
// __mach_bridge_remote_time (0 with no bridge coprocessor), peeloff (0),
// net_qos_guideline (default, 0, for a 16-byte net_qos_param), and panic_with_data and
// oslog_coproc{,_reg}, pivot_root, graftdmg, ungraftdmg, fs_snapshot and tracker_action
// (EPERM without their entitlements; pivot_root also for any process but launchd).
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef O_CREAT
#define O_CREAT 0x200
#endif
#ifndef O_WRONLY
#define O_WRONLY 1
#endif
#ifndef F_OK
#define F_OK 0
#endif

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static int fails(long r, int e) { return r == -1 && errno == e; }

int main(void) {
  errno = 0;
  check("mlockall: ENOSYS", fails(syscall(324, 3), ENOSYS));
  errno = 0;
  check("munlockall: ENOSYS", fails(syscall(325, 0), ENOSYS));
  static const int notsup[] = {287, 288, 289, 290, 205, 85};
  for (unsigned i = 0; i < sizeof notsup / sizeof notsup[0]; ++i) {
    char what[64];
    snprintf(what, sizeof what, "syscall %d: ENOTSUP", notsup[i]);
    errno = 0;
    check(what, fails(syscall(notsup[i], 0, 0), ENOTSUP));
  }

  check("__mach_bridge_remote_time: 0", syscall(531, (uint64_t)12345) == 0);
  check("peeloff: 0", syscall(449, 0, 0) == 0);
  uint64_t qos[2] = {1 << 20, 0};
  check("net_qos_guideline: the default", syscall(525, qos, sizeof qos) == 0);
  errno = 0;
  check("net_qos_guideline: another size EINVAL", fails(syscall(525, qos, 8), EINVAL));
  errno = 0;
  check("net_qos_guideline: no param EINVAL", fails(syscall(525, 0, sizeof qos), EINVAL));
  errno = 0;
  check("panic_with_data: EPERM unentitled", fails(syscall(185, 0, 0, 0, 0, 0), EPERM));
  errno = 0;
  check("oslog_coproc_reg: EPERM unentitled", fails(syscall(67, 0, 0, 0), EPERM));
  errno = 0;
  check("oslog_coproc: EPERM unentitled", fails(syscall(68, 0, 0, 0, 0, 0, 0, 0), EPERM));

  static const struct { int n; const char* what; } gated[] = {
      {537, "pivot_root"}, {549, "graftdmg"}, {555, "ungraftdmg"}, {518, "fs_snapshot"}, {546, "tracker_action"}};
  for (unsigned i = 0; i < sizeof gated / sizeof gated[0]; ++i) {
    char what[64];
    snprintf(what, sizeof what, "%s: EPERM unentitled", gated[i].what);
    errno = 0;
    check(what, fails(syscall(gated[i].n, 0, 0, 0, 0, 0), EPERM));
  }

  if (geteuid() == 0) {
    const int self = getpid();
    errno = 0;
    check("proc_trace_log: a live process, EINVAL", fails(syscall(477, self, (uint64_t)self), EINVAL));
    errno = 0;
    check("proc_trace_log: another unique id, ENOENT", fails(syscall(477, self, (uint64_t)self + 1), ENOENT));
    errno = 0;
    check("proc_trace_log: no such pid, ENOENT", fails(syscall(477, 99999, (uint64_t)99999), ENOENT));
    pid_t child = fork();
    if (child == 0) {
      if (setuid(501)) _exit(2);
      errno = 0;
      _exit(fails(syscall(477, getpid(), (uint64_t)getpid()), EPERM) ? 0 : 1);
    }
    int st = -1;
    waitpid(child, &st, 0);
    check("proc_trace_log: EPERM unless root", WIFEXITED(st) && WEXITSTATUS(st) == 0);
  }

  const char* path = "/tmp/fixedcalls.delete";
  int fd = open(path, O_CREAT | O_WRONLY, 0644);
  close(fd);
  check("delete: removes the name", fd >= 0 && syscall(226, path) == 0 && access(path, F_OK) != 0);
  errno = 0;
  check("delete: a missing name is ENOENT", fails(syscall(226, path), ENOENT));

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
