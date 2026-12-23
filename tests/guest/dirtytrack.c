// SPDX-License-Identifier: GPL-3.0-or-later

// Dirty tracking: libxpc tells the kernel through proc_info(PROC_INFO_CALL_DIRTYCONTROL) when a
// daemon has work open (libproc's proc_track_dirty, proc_set_dirty, proc_get_dirty and
// proc_clear_dirty), and jetsam takes the ones that have none first. The answers are XNU's: a
// process that is not tracked cannot be set, a mark that is already so is EALREADY, a fork's
// child and an exec start untracked, and a stranger may read the state but not change it.
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int __proc_info(int callnum, int pid, uint32_t flavor, uint64_t arg, void* buffer, int buffersize);

enum { TRACK = 1, SET = 2, GET = 3, CLEAR = 4 };                                      // PROC_DIRTYCONTROL_*
enum { TRACKED = 1, IDLE_EXIT = 2, DEFER = 4, LAUNCHING = 8, DEFER_ALWAYS = 0x10 };  // PROC_DIRTY_*
enum { IS_DIRTY = 4 };

static int bad;

// The call's answer: its value, or minus its errno.
static int dirty(int pid, int flavor, uint32_t arg) {
  errno = 0;
  int r = __proc_info(8, pid, flavor, arg, NULL, 0);
  return r < 0 ? -errno : r;
}

static void expect(const char* what, int got, int want) {
  printf("%s: %d%s\n", what, got, got == want ? "" : " WRONG");
  if (got != want) {
    printf("  expected %d\n", want);
    bad = 1;
  }
}

static int ended(pid_t pid) {
  int st = 0;
  return waitpid(pid, &st, 0) == pid && WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main(int argc, char** argv) {
  const int self = getpid();
  if (argc > 1 && !strcmp(argv[1], "after-exec")) return dirty(self, GET, 0) == 0 ? 0 : 1;

  expect("get, untracked", dirty(self, GET, 0), 0);
  expect("set, untracked", dirty(self, SET, 1), -EINVAL);
  expect("clear, untracked", dirty(self, CLEAR, DEFER), -EINVAL);
  expect("track, idle exit alone", dirty(self, TRACK, IDLE_EXIT), -EINVAL);
  expect("track, defer without idle exit", dirty(self, TRACK, TRACKED | DEFER), -EINVAL);
  expect("track, both defers", dirty(self, TRACK, TRACKED | IDLE_EXIT | DEFER | DEFER_ALWAYS), -EINVAL);
  expect("get, still untracked", dirty(self, GET, 0), 0);
  expect("track", dirty(self, TRACK, TRACKED | IDLE_EXIT | DEFER), 0);
  expect("get, clean", dirty(self, GET, 0), TRACKED | IDLE_EXIT);
  expect("set clean, clean already", dirty(self, SET, 0), -EALREADY);
  expect("set dirty", dirty(self, SET, 1), 0);
  expect("set dirty, dirty already", dirty(self, SET, 1), -EALREADY);
  expect("get, dirty", dirty(self, GET, 0), TRACKED | IDLE_EXIT | IS_DIRTY);

  fflush(stdout);
  pid_t child = fork();
  if (child == 0) _exit(dirty(getpid(), GET, 0) == 0 ? 0 : 1);
  expect("a fork's child starts untracked", ended(child), 0);

  child = fork();
  if (child == 0) {
    dirty(getpid(), TRACK, TRACKED);
    dirty(getpid(), SET, 1);
    execl(argv[0], argv[0], "after-exec", (char*)NULL);
    _exit(2);
  }
  expect("an exec starts untracked", ended(child), 0);

  expect("set clean", dirty(self, SET, 0), 0);
  expect("get, clean again", dirty(self, GET, 0), TRACKED | IDLE_EXIT);
  expect("clear nothing", dirty(self, CLEAR, 0), -EINVAL);
  expect("clear defer", dirty(self, CLEAR, DEFER), 0);
  expect("get, no such process", dirty(999999, GET, 0), -ESRCH);  // above Darwin's highest pid

  // A parent may track its child, and with the right to signal it, mark it. XNU does not count
  // that mark in the child's own state.
  child = fork();
  if (child == 0) {
    for (;;) pause();
  }
  expect("track a child", dirty(child, TRACK, TRACKED | IDLE_EXIT), 0);
  expect("set a child dirty", dirty(child, SET, 1), 0);
  expect("get a child", dirty(child, GET, 0), TRACKED | IDLE_EXIT);
  if (geteuid() == 0) {
    fflush(stdout);
    pid_t other = fork();
    if (other == 0) {
      if (setgid(501) != 0 || setuid(501) != 0) _exit(2);
      expect("a stranger gets", dirty(child, GET, 0), TRACKED | IDLE_EXIT);
      expect("a stranger tracks", dirty(child, TRACK, TRACKED), -EPERM);
      expect("a stranger sets", dirty(child, SET, 1), -EPERM);
      expect("a stranger clears", dirty(child, CLEAR, DEFER), -EPERM);
      fflush(stdout);
      _exit(bad);
    }
    expect("another user's process", ended(other), 0);
  }
  kill(child, SIGKILL);
  waitpid(child, NULL, 0);

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}
