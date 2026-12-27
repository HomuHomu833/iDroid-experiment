// SPDX-License-Identifier: GPL-3.0-or-later

// proc_info's calls that name their process by audit token instead of pid (libproc's
// proc_signal_with_audittoken, proc_terminate_with_audittoken and their delegate forms, with
// which launchd ends the jobs it boots out). A token names one process, not whoever has its
// pid later: one with another idversion is nobody's. The delegate calls are for a program
// with an entitlement of Apple's, which this one lacks.
//
// Which signal a terminate call sends is the kernel's choice (kernel/bsd_proc.cpp): recorded
// is that the call returns the one the process ended by.
#include "abi.h"
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <string.h>

extern int __proc_info(int callnum, int pid, uint32_t flavor, uint64_t arg, void* buffer, int buffersize);

enum { kSignal = 0x11, kTerminate = 0x12, kDelegateSignal = 0x13, kDelegateTerminate = 0x14 };

static void rec(const char* key, int r) {
  REC(key, "r=%d errno=%d", r, r < 0 ? errno : 0);
}

static int call(int num, int sig, void* tokens, int size) {
  errno = 0;
  return __proc_info(num, 0, sig, 0, tokens, size);
}

static audit_token_t own(void) {
  audit_token_t t;
  mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
  if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&t, &n)) _exit(9);
  return t;
}

// A child that waits for its end, and its token.
static pid_t start(audit_token_t* token) {
  int p[2];
  if (pipe(p)) _exit(1);
  fflush(stdout);
  pid_t pid = fork();
  if (pid < 0) _exit(2);
  if (!pid) {
    signal(SIGUSR1, SIG_DFL);
    audit_token_t t = own();
    if (write(p[1], &t, sizeof t) != sizeof t) _exit(3);
    for (;;) pause();
  }
  close(p[1]);
  if (read(p[0], token, sizeof *token) != sizeof *token) _exit(4);
  close(p[0]);
  return pid;
}

int main(void) {
  audit_token_t me = own(), child;
  pid_t pid = start(&child);
  REC("a token's pid", "%d", child.val[5] == (unsigned)pid);

  rec("signal, no buffer", call(kSignal, SIGUSR1, NULL, sizeof child));
  rec("signal, a buffer too small", call(kSignal, SIGUSR1, &child, sizeof child - 1));
  audit_token_t two[2] = {child, child};
  rec("signal, a buffer too large", call(kSignal, SIGUSR1, two, sizeof two));
  rec("signal, a bad address", call(kSignal, SIGUSR1, (void*)8, sizeof child));
  rec("signal 0", call(kSignal, 0, &child, sizeof child));
  rec("signal 32", call(kSignal, 32, &child, sizeof child));
  rec("signal -1", call(kSignal, -1, &child, sizeof child));

  audit_token_t t = child;
  t.val[7] += 1;
  rec("signal, another idversion", call(kSignal, SIGUSR1, &t, sizeof t));
  rec("terminate, another idversion", call(kTerminate, 0, &t, sizeof t));
  rec("signal 0, another idversion", call(kSignal, 0, &t, sizeof t));
  t = child;
  t.val[5] = 0;
  rec("signal, pid 0", call(kSignal, SIGUSR1, &t, sizeof t));
  t.val[5] = (unsigned)-pid;
  rec("signal, a process group", call(kSignal, SIGUSR1, &t, sizeof t));
  memset(&t, 0, sizeof t);
  t.val[5] = child.val[5];
  t.val[7] = child.val[7];
  rec("signal, only pid and idversion", call(kSignal, SIGWINCH, &t, sizeof t));

  rec("terminate, no buffer", call(kTerminate, 0, NULL, sizeof child));
  rec("terminate, a buffer too small", call(kTerminate, 0, &child, sizeof child - 1));
  rec("terminate itself", call(kTerminate, 0, &me, sizeof me));

  two[0] = me;
  rec("delegate signal", call(kDelegateSignal, SIGUSR1, two, sizeof two));
  rec("delegate terminate", call(kDelegateTerminate, 0, two, sizeof two));
  rec("delegate signal, no buffer", call(kDelegateSignal, SIGUSR1, NULL, 0));

  int st = 0;
  REC("still there", "%d", waitpid(pid, &st, WNOHANG) == 0);
  rec("signal", call(kSignal, SIGUSR1, &child, sizeof child));
  waitpid(pid, &st, 0);
  REC("signalled", "signal %d", WIFSIGNALED(st) ? WTERMSIG(st) : 0);
  rec("signal, a process that is gone", call(kSignal, SIGUSR1, &child, sizeof child));
  rec("terminate, a process that is gone", call(kTerminate, 0, &child, sizeof child));

  pid = start(&child);
  int r = call(kTerminate, 0, &child, sizeof child);
  waitpid(pid, &st, 0);
  REC("terminate returns the signal it sent", "%d", r > 0 && WIFSIGNALED(st) && WTERMSIG(st) == r);

  ABI_END();
  return 0;
}
