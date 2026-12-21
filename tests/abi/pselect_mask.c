// SPDX-License-Identifier: GPL-3.0-or-later

// A console job can finish before or during the wait for SIGCHLD.
#include <errno.h>
#include <sys/select.h>
#include "abi.h"

static volatile sig_atomic_t seen;
static void caught(int sig) { seen = sig; }

static int blocked(void) {
  sigset_t current;
  sigprocmask(SIG_BLOCK, NULL, &current);
  return sigismember(&current, SIGCHLD);
}

int main(void) {
  struct sigaction action = {.sa_handler = caught, .sa_flags = SA_RESTART};
  sigemptyset(&action.sa_mask);
  sigaction(SIGCHLD, &action, NULL);
  sigset_t mask, old;
  sigemptyset(&mask);
  sigaddset(&mask, SIGCHLD);
  sigprocmask(SIG_BLOCK, &mask, &old);
  sigemptyset(&mask);

  struct timespec zero = {0}, limit = {2, 0};
  int r = pselect(0, NULL, NULL, NULL, &zero, &mask);
  REC("timeout", "result=%d blocked=%d", r, blocked());

  int p[2];
  if (pipe(p) || write(p[1], "x", 1) != 1) return 1;
  fd_set reads;
  FD_ZERO(&reads);
  FD_SET(p[0], &reads);
  r = pselect(p[0] + 1, &reads, NULL, NULL, &limit, &mask);
  REC("ready", "result=%d readable=%d blocked=%d", r, !!FD_ISSET(p[0], &reads), blocked());
  close(p[0]);
  close(p[1]);

  // Exercise the other ordering too. A blocked, already pending signal
  // stays pending with a null mask, then interrupts the unmasked wait.
  if (kill(getpid(), SIGCHLD)) return 1;
  r = pselect(0, NULL, NULL, NULL, &zero, NULL);
  REC("null mask", "result=%d caught=%d blocked=%d", r, seen == SIGCHLD, blocked());
  r = pselect(0, NULL, NULL, NULL, &limit, &mask);
  int interrupted = r == -1 && errno == EINTR;
  REC("pending", "interrupted=%d caught=%d blocked=%d", interrupted, seen == SIGCHLD, blocked());
  seen = 0;

  pid_t child = fork();
  if (child < 0) return 1;
  if (!child) {
    usleep(50000);
    _exit(0);
  }
  r = pselect(0, NULL, NULL, NULL, &limit, &mask);
  interrupted = r == -1 && errno == EINTR;
  REC("child", "interrupted=%d caught=%d blocked=%d", interrupted, seen == SIGCHLD, blocked());
  waitpid(child, NULL, 0);
  sigprocmask(SIG_SETMASK, &old, NULL);
  ABI_END();
  return 0;
}
