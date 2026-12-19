// SPDX-License-Identifier: GPL-3.0-or-later

// XNU's nosys (bsd/kern/subr_xxx.c): a syscall number with no call posts SIGSYS to the
// caller and returns ENOSYS. enosys numbers, and the holes iOS 27's own stubs use, return
// ENOSYS alone.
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
  check("a hole iOS 27 uses (214): ENOSYS, no signal", enosys(214) && caught == 0);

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
