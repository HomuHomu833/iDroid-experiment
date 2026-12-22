// SPDX-License-Identifier: GPL-3.0-or-later

// Who may signal whom with kill(2), as XNU's cansignal() and killpg1() decide it
// (bsd/kern/kern_sig.c): root anyone but init; others a process whose real or saved user is
// their real or effective one, and SIGCONT within the session; a group or a broadcast
// reaches those of its processes the caller may signal.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

enum { kSetsid = -1 };

// A process that waits to be signalled: in the group `pgid` (0: one of its own, kSetsid: a
// session of its own), with the real and effective (and saved) user given, then effective
// user `now`.
static pid_t target(pid_t pgid, uid_t real, uid_t effective, uid_t now) {
  int ready[2];
  char c;
  if (pipe(ready)) return -1;
  pid_t pid = fork();
  if (pid == 0) {
    if (pgid == kSetsid ? setsid() < 0 : setpgid(0, pgid) != 0) _exit(1);
    if (setreuid(real, effective) || (now != effective && seteuid(now))) _exit(2);
    if (write(ready[1], "", 1) != 1) _exit(3);
    for (;;) pause();
  }
  close(ready[1]);
  if (pid > 0 && read(ready[0], &c, 1) != 1) pid = -1;
  close(ready[0]);
  return pid;
}

// The answer (0 or errno) of kill(pid, sig, posix) from a process with these users.
static int from(uid_t real, uid_t effective, pid_t pid, int sig, int posix) {
  pid_t sender = fork();
  int st;
  if (sender == 0) {
    if (setreuid(real, effective)) _exit(200);
    _exit(syscall(SYS_kill, pid, sig, posix) ? errno : 0);
  }
  if (sender < 0 || waitpid(sender, &st, 0) != sender) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int alive(pid_t pid) {
  int st;
  usleep(100 * 1000);
  return waitpid(pid, &st, WNOHANG) == 0;
}

static int ended_by(pid_t pid, int sig) {
  int st;
  for (int i = 0; i < 100; ++i, usleep(20 * 1000)) {
    pid_t r = waitpid(pid, &st, WNOHANG);
    if (r) return r == pid && WIFSIGNALED(st) && WTERMSIG(st) == sig;
  }
  return 0;
}

static void end(pid_t pid) {
  int st;
  if (pid > 0 && kill(pid, SIGKILL) == 0) waitpid(pid, &st, 0);
}

int main(void) {
  if (geteuid() != 0) {
    puts("killperm: needs root");
    return 1;
  }

  pid_t a = target(0, 501, 501, 501), r = target(kSetsid, 0, 0, 0);
  if (a < 0 || r < 0) {
    puts("killperm: no targets");
    return 1;
  }
  check("another user's process, signal 0: EPERM", from(502, 502, a, 0, 1) == EPERM);
  check("another user's process, SIGTERM: EPERM", from(502, 502, a, SIGTERM, 1) == EPERM);
  check("root's process, SIGKILL: EPERM", from(502, 502, r, SIGKILL, 1) == EPERM);
  check("neither got it", alive(a) && alive(r));
  check("SIGCONT within the session", from(502, 502, a, SIGCONT, 1) == 0);
  check("SIGCONT to another session: EPERM", from(502, 502, r, SIGCONT, 1) == EPERM);
  check("the sender's real user", from(501, 502, a, 0, 1) == 0);
  check("the sender's effective user", from(502, 501, a, 0, 1) == 0);
  check("a bad signal number: EINVAL, before the check", from(502, 502, a, 32, 1) == EINVAL);
  check("no such process: ESRCH", from(502, 502, 99999, 0, 1) == ESRCH);
  if (kill(1, 0) == 0 || errno != ESRCH) check("init, from root: EPERM", from(0, 0, 1, 0, 1) == EPERM);

  // The target's saved user counts, its effective one does not.
  pid_t s = target(0, 501, 503, 501);
  check("the target's saved user", from(503, 503, s, 0, 1) == 0);
  end(s);
  s = target(0, 501, 0, 504);
  check("not the target's effective user: EPERM", from(504, 504, s, 0, 1) == EPERM);
  end(s);

  // Groups.
  check("a group of others: EPERM", from(502, 502, -a, SIGTERM, 1) == EPERM);
  check("a group of others, not POSIX: ESRCH", from(502, 502, -a, SIGTERM, 0) == ESRCH);
  check("no such group: ESRCH", from(502, 502, -99999, 0, 1) == ESRCH);
  pid_t b = target(a, 502, 502, 502);
  check("a mixed group", from(502, 502, -a, SIGTERM, 1) == 0);
  check("reaches the sender's own", ended_by(b, SIGTERM));
  check("and not the other", alive(a));

  // A zombie: success to anyone, but a group does not count it.
  int go[2];
  pipe(go);
  pid_t z = fork();
  if (z == 0) {
    setpgid(0, 0);
    _exit(0);
  }
  siginfo_t info;
  waitid(P_PID, (id_t)z, &info, WEXITED | WNOWAIT);
  check("a zombie, from another user", from(502, 502, z, SIGTERM, 1) == 0);
  check("a group of zombies: EPERM", kill(-z, 0) == -1 && errno == EPERM);
  waitpid(z, NULL, 0);
  check("once reaped: ESRCH", kill(z, 0) == -1 && errno == ESRCH);

  // Broadcasts, from a user who has only what is started here.
  check("a broadcast that finds the sender alone", from(505, 505, -1, 0, 1) == 0);
  check("not POSIX, it skips the sender: ESRCH", from(505, 505, -1, 0, 0) == ESRCH);
  pid_t b1 = target(0, 505, 505, 505), b2 = target(kSetsid, 505, 505, 505);
  check("a broadcast, not POSIX", from(505, 505, -1, SIGTERM, 0) == 0);
  check("reaches all the sender may signal", ended_by(b1, SIGTERM) && ended_by(b2, SIGTERM));
  check("and no others", alive(a) && alive(r));

  // The sender is in the group it kills: the others must end too.
  pid_t leader = fork();
  if (leader == 0) {
    setpgid(0, 0);
    for (int i = 0; i < 3; ++i)
      if (fork() == 0) {
        close(go[0]);
        for (;;) pause();
      }
    kill(0, SIGKILL);
    _exit(0);
  }
  close(go[1]);
  check("SIGKILL to the sender's own group ends it", ended_by(leader, SIGKILL));
  char c;
  alarm(10);
  check("and the rest of the group", read(go[0], &c, 1) == 0);
  alarm(0);

  check("root may signal anyone", kill(a, SIGTERM) == 0 && kill(r, SIGTERM) == 0);
  check("and they end", ended_by(a, SIGTERM) && ended_by(r, SIGTERM));
  if (bad) {
    printf("killperm: %d failed\n", bad);
    return 1;
  }
  puts("done");
  return 0;
}
