// SPDX-License-Identifier: GPL-3.0-or-later

// XNU's nosys (bsd/kern/subr_xxx.c): a syscall number with no call posts SIGSYS to the
// caller and returns ENOSYS. enosys numbers, and the holes iOS 27's own stubs use, return
// ENOSYS alone. An empty Mach trap slot raises EXC_SYSCALL, which ends as SIGSYS.
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static volatile sig_atomic_t caught;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static void on_sys(int sig) { caught += sig == SIGSYS; }

// A Mach trap by number: x16 = -n, the result in x0.
static long mach_trap(long n) {
  register long x16 __asm__("x16") = -n;
  register long x0 __asm__("x0") = 0;
  __asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x16) : "memory", "x1", "x2", "x3", "cc");
  return x0;
}

static int enosys(int n) {
  errno = 0;
  return syscall(n) == -1 && errno == ENOSYS;
}

int main(void) {
  signal(SIGSYS, on_sys);
  check("nosys (63): ENOSYS", enosys(63));
  check("nosys (63): SIGSYS caught once", caught == 1);
  caught = 0;
  check("past the table (600): ENOSYS and SIGSYS", enosys(600) && caught == 1);
  caught = 0;
  check("enosys (8, old creat): ENOSYS, no signal", enosys(8) && caught == 0);
  check("a hole iOS 27 uses (249, fsctlat): ENOSYS, no signal", enosys(249) && caught == 0);
  // syscalls.master's enosys for options iOS is built without: CONFIG_CSR, PGO.
  check("csrctl (483): ENOSYS, no signal", enosys(483) && caught == 0);
  check("grab_pgo_data (493): ENOSYS, no signal", enosys(493) && caught == 0);
  // Calls an iOS kernel is built without: vfork (no configuration has CONFIG_VFORK), and
  // System V IPC (SYSV_SEM, SYSV_MSG, SYSV_SHM are macOS's), the NFS server, identitysvc
  // (CONFIG_EXT_RESOLVER) and sendfile (SENDFILE).
  static const struct { int n; const char* what; } out[] = {
      {66, "vfork (66)"}, {255, "semget (255)"}, {259, "msgget (259)"},
      {265, "shmget (265)"}, {155, "nfssvc (155)"}, {293, "identitysvc (293)"},
      {337, "sendfile (337)"}};
  for (unsigned i = 0; i < sizeof out / sizeof out[0]; ++i) {
    char what[80];
    snprintf(what, sizeof what, "%s: built without, ENOSYS and SIGSYS", out[i].what);
    caught = 0;
    check(what, enosys(out[i].n) && caught == 1);
  }

  caught = 0;
  check("empty Mach trap slot (9): SIGSYS", mach_trap(9) == 4 /*KERN_INVALID_ARGUMENT*/ && caught == 1);
  caught = 0;
  check("Mach trap past the table (120): SIGSYS", mach_trap(120) == 4 && caught == 1);
  caught = 0;
  check("Mach trap iOS 27 has a stub for (108): no signal", mach_trap(108) != 0 && caught == 0);

  signal(SIGSYS, SIG_IGN);
  check("ignored SIGSYS: ENOSYS alone", enosys(63));

  sigset_t set, old;
  sigemptyset(&set);
  sigaddset(&set, SIGSYS);
  signal(SIGSYS, on_sys);
  caught = 0;
  sigprocmask(SIG_BLOCK, &set, &old);
  check("blocked SIGSYS: ENOSYS, signal held", enosys(63) && caught == 0);
  sigprocmask(SIG_SETMASK, &old, NULL);
  getpid();  // a call to leave, where the held signal is taken
  check("blocked SIGSYS: taken once unblocked", caught == 1);

  pid_t child = fork();
  if (child == 0) {
    signal(SIGSYS, SIG_DFL);
    syscall(63);
    _exit(0);
  }
  int st = 0;
  waitpid(child, &st, 0);
  check("default SIGSYS ends the process", WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
