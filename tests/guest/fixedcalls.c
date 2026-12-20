// SPDX-License-Identifier: GPL-3.0-or-later

// Syscalls XNU answers the same way every time: mlockall and munlockall (ENOSYS,
// bsd/kern/kern_mman.c), the supplementary and whiteout group sets (ENOTSUP, kern_prot.c),
// undelete (ENOTSUP, vfs_syscalls.c), swapon (ENOTSUP, bsd/vm/vm_unix.c), proc_trace_log
// (kern_proc.c: EPERM unless root, ENOENT for a pid and unique id that are not a process,
// else EINVAL from task_send_trace_memory), delete (the Carbon unlink),
// __mach_bridge_remote_time (0 with no bridge coprocessor), peeloff (0),
// net_qos_guideline (default, 0, for a 16-byte net_qos_param), and panic_with_data and
// oslog_coproc{,_reg}, pivot_root, graftdmg, ungraftdmg, fs_snapshot and tracker_action
// (EPERM without their entitlements; pivot_root also for any process but launchd), and the
// NTP calls of a clock nothing disciplines (kern_ntptime.c: STA_UNSYNC, so TIME_ERROR), and
// socket_delegate (root, else EACCES; ESRCH for an effective pid that is no process), and
// the audit calls, ENOSYS stubs in an iOS kernel (no CONFIG_AUDIT); and a local stream
// socket whose peer closed with data unread reads the end of the stream, not ECONNRESET
// (uipc_usrreq.c; Linux resets it, and sudo took that for a failed exec).
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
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

  int64_t ntv[6] = {0};
  long state = syscall(528, ntv);
  check("ntp_gettime: TIME_ERROR, unsynchronized", state == 5 && ntv[5] == 5);
  check("ntp_gettime: the time, MAXPHASE estimate, growing maximum error",
        ntv[0] > 1700000000 && ntv[1] >= 0 && ntv[1] < 1000000000 && ntv[3] == 500000 &&
            ntv[2] >= 500000 + 500 * (ntv[0] - 1) && ntv[2] <= 500000 + 500 * (ntv[0] + 1) && ntv[4] == 0);
  int64_t tx[17] = {0};
  state = syscall(527, tx);
  check("ntp_adjtime: reads STA_UNSYNC, the tolerance", state == 5 && tx[0] == 0 && tx[5] == 0x40 &&
            tx[4] == 500000 && tx[8] == 500000 * 65 && tx[1] == 0 && tx[2] == 0);

  uint64_t kas = 8;
  errno = 0;
  check("kas_info: ENOTSUP (no CONFIG_KAS_INFO)", fails(syscall(439, 0, &kas, &kas), ENOTSUP));
  errno = 0;
  check("searchfs: ENOTSUP (no CONFIG_SEARCHFS)", fails(syscall(225, "/", 0, 0, 0, 0, 0), ENOTSUP));
  errno = 0;
  check("quotactl: EOPNOTSUPP (no QUOTA)", fails(syscall(165, "/", 0x300, 0, &kas), EOPNOTSUPP));
  int sp[2];
  if (socketpair(1 /*AF_UNIX*/, 1 /*SOCK_STREAM*/, 0, sp) == 0) {
    char c = 'x', got = 0;
    // sp[0] holds a byte it never reads when it closes.
    check("local stream: the closing end has data unread", write(sp[1], &c, 1) == 1 && close(sp[0]) == 0);
    errno = 0;
    check("local stream: peer closed with data unread, recv(MSG_PEEK) is EOF", recv(sp[1], &got, 1, 2) == 0);
    errno = 0;
    check("local stream: peer closed with data unread, read is EOF", read(sp[1], &got, 1) == 0);
    close(sp[1]);
  }
  static const int audit_calls[] = {350, 351, 353, 354, 357, 358, 359, 428, 429, 432};
  for (unsigned i = 0; i < sizeof audit_calls / sizeof audit_calls[0]; ++i) {
    char what[64];
    snprintf(what, sizeof what, "audit call %d: ENOSYS (no CONFIG_AUDIT)", audit_calls[i]);
    uint64_t scratch[16] = {0};
    errno = 0;
    check(what, fails(syscall(audit_calls[i], scratch, sizeof scratch, 0), ENOSYS));
  }

  if (geteuid() == 0) {
    int64_t delta[2] = {0, 0}, old[2] = {-1, -1};
    check("adjtime: root, no delta outstanding", syscall(140, delta, old) == 0 && old[0] == 0 && old[1] == 0);
    pid_t setter = fork();
    if (setter == 0) {
      if (setuid(501)) _exit(2);
      int64_t mod[17] = {0x10 /*MOD_STATUS*/};
      errno = 0;
      if (!fails(syscall(527, mod), EPERM)) _exit(3);
      errno = 0;
      if (!fails(syscall(122, 0, 0), EPERM)) _exit(5);  // settimeofday
      errno = 0;
      _exit(fails(syscall(140, delta, old), EPERM) ? 0 : 4);
    }
    int sst = -1;
    waitpid(setter, &sst, 0);
    check("adjtime, ntp_adjtime's modes, settimeofday: EPERM unless root", WIFEXITED(sst) && WEXITSTATUS(sst) == 0);
    const int self = getpid();
    long sd = syscall(450, 2 /*AF_INET*/, 2 /*SOCK_DGRAM*/, 0, self);
    check("socket_delegate: a socket for root", sd >= 0);
    if (sd >= 0) close((int)sd);
    errno = 0;
    check("socket_delegate: no such effective pid ESRCH", fails(syscall(450, 2, 2, 0, 99999), ESRCH));
    pid_t deleg = fork();
    if (deleg == 0) {
      if (setuid(501)) _exit(2);
      errno = 0;
      _exit(fails(syscall(450, 2, 2, 0, getpid()), EACCES) ? 0 : 1);
    }
    int dst = -1;
    waitpid(deleg, &dst, 0);
    check("socket_delegate: EACCES unless root", WIFEXITED(dst) && WEXITSTATUS(dst) == 0);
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
