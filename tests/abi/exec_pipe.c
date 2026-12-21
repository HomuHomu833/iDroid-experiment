// SPDX-License-Identifier: GPL-3.0-or-later

// Check EOF while the replacement image is still alive. Waiting for exit
// first would hide an inherited writer.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include "abi.h"

extern char** environ;
static char* program;
enum mode { EXEC, SPAWN, CLEAR, SELF, SELF_DEFAULT, INHERIT, OTHER, FIOCLEX_MARK, DUPFD, PIPE2, DUP3 };

static int probe(const char* key, enum mode mode) {
  int p[2], sync[2];
  if (mode == PIPE2 ? pipe2(p, O_CLOEXEC) : pipe(p)) return 1;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sync)) return 1;
  int writer = p[1];
  if (mode == DUPFD || mode == DUP3) {
    writer = fcntl(p[1], mode == DUPFD ? F_DUPFD_CLOEXEC : F_DUPFD, 42);
    if (writer < 0 || (mode == DUP3 && dup3(p[1], writer, O_CLOEXEC) < 0)) return 1;
    close(p[1]);
  } else if (mode == FIOCLEX_MARK) {
    if (ioctl(writer, FIOCLEX)) return 1;
  } else if (mode != PIPE2 && fcntl(writer, F_SETFD, FD_CLOEXEC)) return 1;
  if (mode == CLEAR && fcntl(writer, F_SETFD, 0)) return 1;

  char number[24];
  snprintf(number, sizeof number, "%d", sync[1]);
  char* args[] = {program, "ready", number, NULL};
  pid_t child;
  if (mode == EXEC) {
    child = fork();
    if (child < 0) return 1;
    if (!child) {
      close(sync[0]);
      execve(program, args, environ);
      _exit(1);
    }
  } else {
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) return 1;
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) || posix_spawn_file_actions_addclose(&actions, sync[0])) return 1;
    if (mode == SELF_DEFAULT &&
        (posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
         posix_spawn_file_actions_addinherit_np(&actions, sync[1]))) return 1;
    if (mode == INHERIT && posix_spawn_file_actions_addinherit_np(&actions, writer)) return 1;
    if ((mode == SELF || mode == SELF_DEFAULT || mode == OTHER) &&
        posix_spawn_file_actions_adddup2(&actions, writer, mode == OTHER ? p[0] : writer)) return 1;
    int err = posix_spawn(&child, program, &actions, &attr, args, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    if (err) return 1;
  }
  close(sync[1]);
  close(writer);
  char byte;
  struct pollfd ready = {sync[0], POLLIN, 0};
  if (poll(&ready, 1, 5000) != 1 || read(sync[0], &byte, 1) != 1) return 1;
  if (fcntl(p[0], F_SETFL, O_NONBLOCK)) return 1;
  ssize_t n = read(p[0], &byte, 1);
  REC(key, "eof=%d wouldblock=%d", n == 0, n < 0 && errno == EAGAIN);
  close(p[0]);
  if (write(sync[0], "x", 1) != 1) return 1;
  close(sync[0]);
  int status;
  return waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status);
}

int main(int argc, char** argv) {
  if (argc == 3 && !strcmp(argv[1], "ready")) {
    int fd = atoi(argv[2]);
    char byte;
    return write(fd, "x", 1) != 1 || read(fd, &byte, 1) != 1;
  }
  program = argv[0];
  if (probe("execve", EXEC) || probe("spawn", SPAWN) || probe("cleared", CLEAR) ||
      probe("dup2 self", SELF) || probe("dup2 self with default", SELF_DEFAULT) ||
      probe("inherit", INHERIT) || probe("dup2 other", OTHER) ||
      probe("ioctl", FIOCLEX_MARK) || probe("duplicate", DUPFD) ||
      probe("pipe2", PIPE2) || probe("dup3", DUP3)) return 1;
  ABI_END();
  return 0;
}
