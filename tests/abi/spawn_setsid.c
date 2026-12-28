// SPDX-License-Identifier: GPL-3.0-or-later

// POSIX_SPAWN_SETSID (0x400, XNU bsd/sys/spawn.h): synchronous session creation before
// posix_spawn() returns, interaction with POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETEXEC,
// POSIX_SPAWN_START_SUSPENDED, and immediate process-group signalling (kill(-child, ...)).
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "abi.h"

#ifndef POSIX_SPAWN_SETSID
#define POSIX_SPAWN_SETSID 0x0400  // XNU bsd/sys/spawn.h
#endif

extern char** environ;
static char* program;

static int child_hold(int check_masked) {
  // Wait on stdin (fd 0) until parent closes the write end, so the child cannot exit
  // before the parent probes getsid(child)/getpgid(child).
  char b = 0;
  ssize_t n;
  do { n = read(STDIN_FILENO, &b, 1); } while (n < 0 && errno == EINTR);
  pid_t pid = getpid();
  if (check_masked) {
    sigset_t cur, pend;
    sigprocmask(SIG_SETMASK, NULL, &cur);
    sigpending(&pend);
    int masked = sigismember(&cur, SIGTERM) == 1;
    int pending = sigismember(&pend, SIGTERM) == 1;
    return (getsid(0) == pid && getpgrp() == pid && masked && pending) ? 44 : 45;
  }
  return (getsid(0) == pid && getpgrp() == pid) ? 42 : 43;
}

static int child_check(void) {
  pid_t pid = getpid();
  return (getsid(0) == pid && getpgrp() == pid) ? 42 : 43;
}

static int wait_bounded(pid_t child, int* st, int timeout_ms) {
  for (int ms = 0; ms < timeout_ms; ms += 5) {
    pid_t r = waitpid(child, st, WNOHANG);
    if (r == child) return 1;
    if (r < 0 && errno != EINTR) return 0;
    usleep(5000);
  }
  return 0;
}

static void reap_child(pid_t child, int* st) {
  while (waitpid(child, st, 0) < 0 && errno == EINTR) {}
}

static int spawn_hold_ext(pid_t* pid, int* write_fd, short flags, int with_pgroup, pid_t pgroup,
                          const sigset_t* sigdefault, const sigset_t* sigmask,
                          const char* extra_arg) {
  int pfd[2];
  if (pipe(pfd) != 0) return errno;
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addclose(&fa, pfd[1]);
  posix_spawn_file_actions_adddup2(&fa, pfd[0], STDIN_FILENO);
  if (pfd[0] != STDIN_FILENO) posix_spawn_file_actions_addclose(&fa, pfd[0]);

  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  if (with_pgroup) posix_spawnattr_setpgroup(&attr, pgroup);
  if (sigdefault) posix_spawnattr_setsigdefault(&attr, sigdefault);
  if (sigmask) posix_spawnattr_setsigmask(&attr, sigmask);
  posix_spawnattr_setflags(&attr, flags);

  char* args[] = {program, "--hold", (char*)extra_arg, NULL};
  int err = posix_spawn(pid, program, &fa, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  posix_spawn_file_actions_destroy(&fa);
  close(pfd[0]);
  if (err != 0) {
    close(pfd[1]);
    *write_fd = -1;
  } else {
    *write_fd = pfd[1];
  }
  return err;
}

static int spawn_hold(pid_t* pid, int* write_fd, short flags, int with_pgroup, pid_t pgroup) {
  return spawn_hold_ext(pid, write_fd, flags, with_pgroup, pgroup, NULL, NULL, NULL);
}

static int do_setexec(const char* path, short flags, int with_pgroup, pid_t pgroup) {
  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  if (with_pgroup) posix_spawnattr_setpgroup(&attr, pgroup);
  posix_spawnattr_setflags(&attr, flags);
  char* args[] = {(char*)path, "--check", NULL};
  int err = posix_spawn(NULL, path, NULL, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  return err;
}

static void setexec_nonleader(void) {
  _exit(do_setexec(program, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC, 0, 0));
}

static void setexec_pgroup_leader(void) {
  if (setpgid(0, 0) != 0) _exit(100);
  _exit(do_setexec(program, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC, 0, 0));
}

static void setexec_session_leader(void) {
  if (setsid() < 0) _exit(101);
  _exit(do_setexec(program, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC, 0, 0));
}

static void setexec_setsid_pg0(void) {
  _exit(do_setexec(program, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETEXEC, 1, 0));
}

static void setexec_setsid_pg_parent(void) {
  _exit(do_setexec(program, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETEXEC, 1,
                   getpgrp()));
}

static void setexec_setsid_pg_neg1(void) {
  _exit(do_setexec(program, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETEXEC, 1,
                   -1));
}

static void setexec_setsid_enoent_leader(void) {
  if (setpgid(0, 0) != 0) _exit(102);
  _exit(do_setexec("/nonexistent-spawn-setsid-target", POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC, 0,
                   0));
}

static void setexec_zombie_in_pgrp(void) {
  pid_t parent_pgrp = getpgrp();
  if (setpgid(0, 0) != 0) _exit(103);
  pid_t z = fork();
  if (z < 0) _exit(104);
  if (z == 0) _exit(0);
  siginfo_t si;
  memset(&si, 0, sizeof si);
  int wr;
  do { wr = waitid(P_PID, (id_t)z, &si, WEXITED | WNOWAIT); } while (wr < 0 && errno == EINTR);
  if (wr != 0) _exit(105);
  // Move self out of its own pgroup while leaving unreaped zombie z in pgroup == getpid().
  if (setpgid(0, parent_pgrp) != 0) _exit(106);
  _exit(do_setexec(program, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC, 0, 0));
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "--hold"))
    return child_hold(argc > 2 && !strcmp(argv[2], "--check-masked"));
  if (argc > 1 && !strcmp(argv[1], "--check")) return child_check();
  if (geteuid() == 0 && (setgid(501) != 0 || setuid(501) != 0)) return 1;
  program = argv[0];
  pid_t self_sid = getsid(0);

  // 1. Tight loop: zero sleep between posix_spawn() and getsid(child)/getpgid(child).
  {
    int ok_err = 0, ok_sid = 0, ok_pgid = 0, ok_new = 0, ok_child = 0;
    for (int i = 0; i < 10; ++i) {
      pid_t child = -1;
      int wfd = -1;
      int err = spawn_hold(&child, &wfd, POSIX_SPAWN_SETSID, 0, 0);
      if (err == 0 && child > 0) {
        ok_err++;
        pid_t s = getsid(child);
        pid_t g = getpgid(child);
        if (s == child) ok_sid++;
        if (g == child) ok_pgid++;
        if (s != self_sid) ok_new++;
        close(wfd);
        int st = 0;
        if (waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 42) ok_child++;
      }
    }
    REC("immediate loop", "err=%d/10 sid=%d/10 pgid=%d/10 new_sid=%d/10 child=%d/10",
        ok_err, ok_sid, ok_pgid, ok_new, ok_child);
  }

  // 2. Immediate kill(-child, SIGTERM) targeting the child's new process group (zero sleep).
  {
    int ok_kr = 0, ok_term = 0;
    for (int i = 0; i < 5; ++i) {
      pid_t child = -1;
      int wfd = -1;
      int err = spawn_hold(&child, &wfd, POSIX_SPAWN_SETSID, 0, 0);
      if (err == 0 && child > 0) {
        int kr = kill(-child, SIGTERM);
        if (kr == 0) ok_kr++;
        close(wfd);
        if (kr != 0) kill(child, SIGKILL);
        int st = 0;
        int reaped = wait_bounded(child, &st, 5000);
        if (!reaped) {
          kill(child, SIGKILL);
          reap_child(child, &st);
          reaped = 1;
        }
        if (kr == 0 && reaped && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM) ok_term++;
      }
    }
    REC("immediate kill -child", "kr=%d/5 term=%d/5", ok_kr, ok_term);
  }

  // 2b. Inherited SIG_IGN on SIGTERM + POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGDEF:
  //     SETSIGDEF must take effect before posix_spawn() returns so immediate kill(-child, SIGTERM)
  //     terminates the child rather than being ignored.
  {
    struct sigaction old_sa, ign_sa;
    memset(&ign_sa, 0, sizeof ign_sa);
    ign_sa.sa_handler = SIG_IGN;
    sigaction(SIGTERM, &ign_sa, &old_sa);

    sigset_t sigdef;
    sigemptyset(&sigdef);
    sigaddset(&sigdef, SIGTERM);

    int ok_kr = 0, ok_term = 0;
    for (int i = 0; i < 5; ++i) {
      pid_t child = -1;
      int wfd = -1;
      int err = spawn_hold_ext(&child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGDEF, 0, 0,
                               &sigdef, NULL, NULL);
      if (err == 0 && child > 0) {
        int kr = kill(-child, SIGTERM);
        if (kr == 0) ok_kr++;
        close(wfd);
        if (kr != 0) kill(child, SIGKILL);
        int st = 0;
        int reaped = wait_bounded(child, &st, 5000);
        if (!reaped) {
          kill(child, SIGKILL);
          reap_child(child, &st);
          reaped = 1;
        }
        if (kr == 0 && reaped && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM) ok_term++;
      }
    }
    sigaction(SIGTERM, &old_sa, NULL);
    REC("setsid+setsigdef kill -child", "kr=%d/5 term=%d/5", ok_kr, ok_term);
  }

  // 2c. POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK:
  //     SETSIGMASK must take effect before posix_spawn() returns so immediate kill(-child, SIGTERM)
  //     is held pending instead of terminating the child.
  {
    sigset_t sigmask;
    sigemptyset(&sigmask);
    sigaddset(&sigmask, SIGTERM);

    int ok_kr = 0, ok_masked = 0;
    for (int i = 0; i < 5; ++i) {
      pid_t child = -1;
      int wfd = -1;
      int err = spawn_hold_ext(&child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK, 0, 0,
                               NULL, &sigmask, "--check-masked");
      if (err == 0 && child > 0) {
        int kr = kill(-child, SIGTERM);
        if (kr == 0) ok_kr++;
        close(wfd);
        int st = 0;
        if (!wait_bounded(child, &st, 5000)) {
          kill(child, SIGKILL);
          reap_child(child, &st);
        } else if (WIFEXITED(st) && WEXITSTATUS(st) == 44) {
          ok_masked++;
        }
      }
    }
    REC("setsid+setsigmask kill -child", "kr=%d/5 masked=%d/5", ok_kr, ok_masked);
  }

  // 3. POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP combinations (normal spawn).
  {
    pid_t child = -1;
    int wfd = -1;
    int err = spawn_hold(&child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1, 0);
    REC("setsid+setpgroup pgroup=0", "err=%d", err);
    if (err == 0 && child > 0) {
      close(wfd);
      waitpid(child, NULL, 0);
    }

    child = -1;
    wfd = -1;
    err = spawn_hold(&child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1, getpgrp());
    int sid_ok = 0, pgid_ok = 0, child_ok = 0;
    if (err == 0 && child > 0) {
      sid_ok = getsid(child) == child;
      pgid_ok = getpgid(child) == child;
      close(wfd);
      int st = 0;
      if (waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 42) child_ok = 1;
    }
    REC("setsid+setpgroup pgroup=self", "err=%d sid=%d pgid=%d child=%d", err, sid_ok, pgid_ok,
        child_ok);

    child = -1;
    wfd = -1;
    err = spawn_hold(&child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1, -1);
    REC("setsid+setpgroup pgroup=-1", "err=%d", err);
    if (err == 0 && child > 0) {
      close(wfd);
      waitpid(child, NULL, 0);
    }

    child = -1;
    wfd = -1;
    err = spawn_hold(&child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1, 999999);
    REC("setsid+setpgroup pgroup=999999", "err=%d", err);
    if (err == 0 && child > 0) {
      close(wfd);
      waitpid(child, NULL, 0);
    }
  }

  // 4. POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC.
  abi_child("setexec non-leader", setexec_nonleader);
  abi_child("setexec pgroup leader", setexec_pgroup_leader);
  abi_child("setexec session leader", setexec_session_leader);
  abi_child("setexec setsid+setpgroup 0", setexec_setsid_pg0);
  abi_child("setexec setsid+setpgroup self", setexec_setsid_pg_parent);
  abi_child("setexec setsid+setpgroup -1", setexec_setsid_pg_neg1);
  abi_child("setexec enoent as leader", setexec_setsid_enoent_leader);
  abi_child("setexec zombie in pgrp", setexec_zombie_in_pgrp);

  // 5. POSIX_SPAWN_SETSID | POSIX_SPAWN_START_SUSPENDED.
  {
    pid_t child = -1;
    int wfd = -1;
    int err = spawn_hold(&child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_START_SUSPENDED, 0, 0);
    int sid_ok = 0, pgid_ok = 0, probe_ok = 0, cont_ok = 0, child_ok = 0;
    if (err == 0 && child > 0) {
      sid_ok = getsid(child) == child;
      pgid_ok = getpgid(child) == child;
      probe_ok = kill(-child, 0) == 0;
      cont_ok = kill(-child, SIGCONT) == 0;
      close(wfd);
      int st = 0;
      if (cont_ok && wait_bounded(child, &st, 5000)) {
        if (WIFEXITED(st) && WEXITSTATUS(st) == 42) child_ok = 1;
      } else {
        kill(child, SIGKILL);
        kill(child, SIGCONT);
        reap_child(child, &st);
      }
    }
    REC("start suspended", "err=%d sid=%d pgid=%d probe=%d cont=%d child=%d",
        err, sid_ok, pgid_ok, probe_ok, cont_ok, child_ok);
  }

  ABI_END();
  return 0;
}
