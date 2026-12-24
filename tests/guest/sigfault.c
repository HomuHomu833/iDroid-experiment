// SPDX-License-Identifier: GPL-3.0-or-later

// sigaction, sigprocmask, sigaltstack, and sigreturn given unmapped or read-only guest
// pointers match XNU's copyin/copyout behavior without faulting inside ikernel.
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// Origin of these numbers: B_sigaction (46), B_sigprocmask (48), B_sigaltstack (53), and
// B_sigreturn (184) in kernel/gen/trap_names.inc, generated from XNU's syscall table by
// tools/gen_trap_names.py.
#define BSD_sigaction 46
#define BSD_sigprocmask 48
#define BSD_sigaltstack 53
#define BSD_sigreturn 184

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int bsd3(int number, long a, long b, long c) { return syscall(number, a, b, c); }
#pragma clang diagnostic pop

int main(void) {
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  void* ro = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(bad != MAP_FAILED && ro != MAP_FAILED);

  // sigaction: bad nsa/osa return EFAULT; failed osa copyout must not mutate the action.
  errno = 0;
  assert(bsd3(BSD_sigaction, SIGUSR1, (long)bad, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd3(BSD_sigaction, SIGUSR1, 0, (long)bad) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd3(BSD_sigaction, SIGUSR1, 0, (long)ro) == -1 && errno == EFAULT);

  struct sigaction before, ign, after;
  memset(&before, 0, sizeof before);
  memset(&ign, 0, sizeof ign);
  memset(&after, 0, sizeof after);
  assert(sigaction(SIGUSR1, NULL, &before) == 0);
  ign.sa_handler = SIG_IGN;
  errno = 0;
  assert(bsd3(BSD_sigaction, SIGUSR1, (long)&ign, (long)ro) == -1 && errno == EFAULT);
  assert(sigaction(SIGUSR1, NULL, &after) == 0 && after.sa_handler == before.sa_handler);

  // sigprocmask: bad set returns EFAULT; failed oset copyout is ignored (returns 0 on XNU).
  errno = 0;
  assert(bsd3(BSD_sigprocmask, SIG_BLOCK, (long)bad, 0) == -1 && errno == EFAULT);
  assert(bsd3(BSD_sigprocmask, SIG_BLOCK, 0, (long)bad) == 0);
  assert(bsd3(BSD_sigprocmask, SIG_BLOCK, 0, (long)ro) == 0);
  sigset_t orig = 0, cur = 0, blk = sigmask(SIGUSR1);
  assert(sigprocmask(SIG_SETMASK, NULL, &orig) == 0);
  assert(bsd3(BSD_sigprocmask, SIG_BLOCK, (long)&blk, (long)ro) == 0);
  assert(sigprocmask(SIG_SETMASK, NULL, &cur) == 0 && (cur & blk) != 0);
  assert(sigprocmask(SIG_SETMASK, &orig, NULL) == 0);

  // sigaltstack: bad nss/oss return EFAULT; failed oss copyout must not mutate altstack.
  stack_t ss, check_ss;
  memset(&ss, 0, sizeof ss);
  memset(&check_ss, 0, sizeof check_ss);
  ss.ss_flags = SS_DISABLE;
  errno = 0;
  assert(bsd3(BSD_sigaltstack, (long)bad, 0, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd3(BSD_sigaltstack, 0, (long)bad, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd3(BSD_sigaltstack, 0, (long)ro, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd3(BSD_sigaltstack, (long)&ss, (long)ro, 0) == -1 && errno == EFAULT);
  assert(sigaltstack(NULL, &check_ss) == 0);

  // sigreturn: bad uctx returns EFAULT without crashing.
  errno = 0;
  assert(bsd3(BSD_sigreturn, (long)bad, 0, 0) == -1 && errno == EFAULT);

  printf("done\n");
  return 0;
}
